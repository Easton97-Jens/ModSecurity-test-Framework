// SPDX-License-Identifier: Apache-2.0
//! Bounded interoperability fixture, not a production forwardAuth controller.
#![forbid(unsafe_code)]

use modsecurity_connector_native_engine::NativeOps;
use modsecurity_connector_traefik::provenance::Provenance;
use modsecurity_core::{
    os,
    runtime::{
        connector_runtime::{CompanionRegistry, Runtime},
        http_authorization_service::{tcp, Service},
        response_companion_transport as mrc,
    },
    transaction_contract::{
        clock_now_ms, Profile, PHASE_MASK_P1, PHASE_MASK_P2, PHASE_MASK_P3, PHASE_MASK_P4,
    },
};
use std::{
    env,
    fs::{File, OpenOptions},
    net::SocketAddrV4,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn private_log(path: &Path) -> Result<File, &'static str> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "peer log setup failed")
}

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 4 {
        return Err("expected config, private root, peer binary and loopback address");
    }
    let config = PathBuf::from(&args[0]);
    let root = PathBuf::from(&args[1]);
    let peer = PathBuf::from(&args[2]);
    let address: SocketAddrV4 = args[3]
        .to_str()
        .ok_or("invalid address")?
        .parse()
        .map_err(|_| "invalid address")?;
    let mut runtime = Runtime::create(
        "traefik",
        config.to_str().ok_or("invalid config path")?,
        |_| NativeOps::new("traefik"),
    )
    .map_err(|_| "native Runtime setup failed")?;
    if !runtime.set_transaction_profile(Profile {
        profile_id: 7,
        profile_name: Some("mtp1-rust-peer"),
        connector_id: Some("traefik"),
        host_adapter_id: Some("http-forwardauth-service"),
        direct_phase_mask: PHASE_MASK_P1 | PHASE_MASK_P2,
        companion_phase_mask: PHASE_MASK_P3 | PHASE_MASK_P4,
        strict_post_commit_action: 0,
        private_default_binding: 0,
    }) || !runtime.set_event_integration_mode("http-forwardauth-service")
    {
        return Err("native profile setup failed");
    }
    let registry = CompanionRegistry::new();
    let mtp_path = root.join("mtp.sock");
    let mrc_path = root.join("mrc.sock");
    let mut binding = Provenance::bind(&registry, &mtp_path).map_err(|_| "MTP1 bind failed")?;
    let service = Service::new(&runtime, &registry, Some(&binding), None)
        .map_err(|_| "authorization setup failed")?;
    let mut authorization = tcp::Listener::bind(
        address,
        tcp::Options {
            maximum_connections: 4,
            timeout_ms: 1000,
        },
    )
    .map_err(|_| "authorization bind failed")?;
    let mut companion = mrc::Listener::bind(
        &registry,
        &mrc_path,
        mrc::Config {
            expected_peer: (os::effective_uid(), os::effective_gid()),
            io_timeout_ms: 1000,
            max_header_count: 256,
            max_header_bytes: 65536,
        },
        4,
    )
    .map_err(|_| "MRC1 bind failed")?;
    let output = private_log(&root.join("go-peer.log"))?;
    let mut child = Peer(
        Command::new(peer)
            .arg("-test.run=^TestRustMTP1Peer$")
            .arg("-test.v")
            .env("MSC_MTP_SOCKET", &mtp_path)
            .env("MSC_MRC_SOCKET", &mrc_path)
            .env("MSC_AUTH_ADDRESS", address.to_string())
            .env("MSC_OWNER_PID", std::process::id().to_string())
            .stdin(Stdio::null())
            .stdout(output.try_clone().map_err(|_| "peer log clone failed")?)
            .stderr(output)
            .spawn()
            .map_err(|_| "Go peer start failed")?,
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut authorizations = 0;
    let mut companions = 0;
    loop {
        if Instant::now() >= deadline {
            return Err("interoperability fixture deadline expired");
        }
        binding.poll().map_err(|_| "MTP1 owner poll failed")?;
        registry
            .expire(clock_now_ms())
            .map_err(|_| "registry expiry failed")?;
        if let Some(connection) = authorization
            .accept()
            .map_err(|_| "authorization accept failed")?
        {
            let report = connection
                .serve(&service, &["X-Forwarded-Uri"])
                .map_err(|_| "authorization serve failed")?;
            if report.error_code != modsecurity_core::error::ErrorCode::None
                || ![200, 403].contains(&report.status)
            {
                return Err("unexpected native authorization result");
            }
            authorizations += 1;
        }
        if let Some(mut connection) = companion.accept().map_err(|_| "MRC1 accept failed")? {
            companions += 1;
            while connection.is_open() {
                // The actual Go peer drives each bounded request/reply in order.
                // EOF after release closes the private session; the final peer
                // exit plus registry/event checks must still all pass.
                if connection.serve_next().is_err() {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err("MRC1 fixture deadline expired");
                }
            }
        }
        if let Some(exit) = child.0.try_wait().map_err(|_| "Go peer wait failed")? {
            if !exit.success() {
                return Err("actual Go peer rejected Rust interoperability");
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let private = binding.poll().map_err(|_| "final MTP1 poll failed")?;
    let stats = registry.stats().map_err(|_| "registry stats failed")?;
    if authorizations != 4 || companions != 2 || private.occupied != 0 || stats.occupied != 0 {
        return Err("interoperability lifecycle counts differ");
    }
    authorization.stop_accepting();
    companion
        .stop_accepting()
        .map_err(|_| "MRC1 cleanup failed")?;
    binding.stop().map_err(|_| "MTP1 cleanup failed")?;
    registry
        .shutdown()
        .map_err(|_| "registry shutdown failed")?;
    if mtp_path.exists()
        || mrc_path.exists()
        || authorization.active_connections() != 0
        || companion.active_connections() != 0
    {
        return Err("interoperability endpoints or reservations survived");
    }
    println!("{{\"status\":\"PASS\",\"owner_pid\":{},\"authorizations\":4,\"companion_sessions\":2,\"pending\":0,\"private_sessions\":0,\"socket_paths_removed\":true}}", std::process::id());
    Ok(())
}
fn main() {
    if let Err(message) = run() {
        eprintln!("Rust MTP1 peer fixture: {message}");
        std::process::exit(1);
    }
}

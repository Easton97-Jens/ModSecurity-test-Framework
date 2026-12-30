// SPDX-License-Identifier: Apache-2.0
//! Bounded Rust MTP1/MRC1 component peer; this is not a Traefik host.
#![forbid(unsafe_code)]

use modsecurity_connector_traefik::provenance_wire::{self as mtp, Metadata};
use modsecurity_core::{
    decision::DecisionKind,
    decision_action::DecisionAction,
    headers::Header,
    os::{self, Interest},
    request::Bytes,
    response::Response,
    runtime::response_companion_client::{Client, CompanionResult, FrameStream, IoResult},
};
use std::{
    env,
    io::{ErrorKind, Read},
    net::{SocketAddr, TcpStream},
    os::fd::AsFd,
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

type PeerResult<T> = Result<T, &'static str>;
const RUN_ID: &str = "rust-mtp1-peer";
const PRIVATE_HEADERS: [&str; 2] = [
    "x-msconnector-trusted-reservation",
    "x-msconnector-response-handle",
];

fn deadline(timeout: u64) -> PeerResult<u64> {
    let now = os::monotonic_ms()
        .filter(|now| *now != 0)
        .ok_or("monotonic clock unavailable")?;
    now.checked_add(timeout).ok_or("deadline overflow")
}

fn wait(stream: &impl AsFd, interest: Interest, until: u64) -> PeerResult<()> {
    loop {
        let now = os::monotonic_ms()
            .filter(|now| *now != 0)
            .ok_or("monotonic clock unavailable")?;
        if now >= until {
            return Err("peer I/O deadline elapsed");
        }
        let remaining = i32::try_from(until - now).map_err(|_| "invalid peer timeout")?;
        match os::poll(stream.as_fd(), interest, remaining) {
            Ok(Some(event))
                if !event.error
                    && !event.invalid
                    && (event.requested
                        || (matches!(interest, Interest::Read) && event.hangup)) =>
            {
                return Ok(())
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            _ => return Err("peer socket not ready"),
        }
    }
}

fn private_stream(path: &Path, owner: u32) -> PeerResult<UnixStream> {
    let stream =
        UnixStream::from(os::unix_socket_nonblocking().map_err(|_| "private socket failed")?);
    let until = deadline(1000)?;
    if os::connect_unix(stream.as_fd(), path).map_err(|_| "private connect failed")? {
        wait(&stream, Interest::Write, until)?;
    }
    if stream
        .take_error()
        .map_err(|_| "private socket status failed")?
        .is_some()
        || stream.peer_identity() != Some((os::effective_uid(), os::effective_gid()))
        || os::peer_credentials(stream.as_fd())
            .map_err(|_| "private peer PID unavailable")?
            .pid
            != i32::try_from(owner).map_err(|_| "invalid owner PID")?
    {
        return Err("private endpoint identity differs");
    }
    Ok(stream)
}

fn mtp_exchange(stream: &mut UnixStream, request: &[u8], expected: usize) -> PeerResult<Vec<u8>> {
    let until = deadline(1000)?;
    if stream.send_all(request, until) != IoResult::Ok {
        return Err("MTP1 request write failed");
    }
    let mut frame = vec![0; mtp::HEADER_SIZE];
    if stream.receive_exact(&mut frame, until) != IoResult::Ok {
        return Err("MTP1 result header read failed");
    }
    let size = u32::from_be_bytes(frame[8..12].try_into().map_err(|_| "MTP1 header size")?);
    if &frame[..4] != b"MTP1"
        || frame[4..8] != [1, 128, 0, 0]
        || usize::try_from(size).ok() != Some(expected)
        || expected > mtp::MAX_PAYLOAD
    {
        return Err("MTP1 result framing differs");
    }
    frame.resize(mtp::HEADER_SIZE + expected, 0);
    if stream.receive_exact(&mut frame[mtp::HEADER_SIZE..], until) != IoResult::Ok {
        return Err("MTP1 result payload read failed");
    }
    Ok(frame)
}

fn private_name(name: &str) -> bool {
    let name = if name
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Trailer:"))
    {
        &name[8..]
    } else {
        name
    };
    PRIVATE_HEADERS
        .iter()
        .any(|private| name.eq_ignore_ascii_case(private))
}

fn strip_private(headers: &mut Vec<(String, String)>) {
    headers.retain_mut(|(name, value)| {
        if private_name(name) {
            return false;
        }
        if name.eq_ignore_ascii_case("trailer") {
            *value = value
                .split(',')
                .map(str::trim)
                .filter(|name| !private_name(name))
                .collect::<Vec<_>>()
                .join(", ");
            return !value.is_empty();
        }
        true
    });
}

struct HttpReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn http_reply(bytes: &[u8]) -> PeerResult<HttpReply> {
    let split = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or("authorization response head incomplete")?;
    if split > 8192 || bytes.len() - split - 4 > 4096 {
        return Err("authorization reply exceeds bound");
    }
    let head = std::str::from_utf8(&bytes[..split]).map_err(|_| "authorization head not text")?;
    let mut lines = head.split("\r\n");
    let mut status = lines.next().ok_or("missing status")?.splitn(3, ' ');
    if status.next() != Some("HTTP/1.1") {
        return Err("authorization HTTP version differs");
    }
    let code = status.next().ok_or("missing status code")?;
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid status code");
    }
    let status = code.parse::<u16>().map_err(|_| "invalid status code")?;
    if !(100..=599).contains(&status) {
        return Err("invalid status code");
    }
    let mut headers = Vec::new();
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("invalid reply header")?;
        if name.is_empty()
            || name
                .bytes()
                .any(|byte| !byte.is_ascii_alphanumeric() && byte != b'-')
        {
            return Err("invalid reply header name");
        }
        let value = value.trim();
        if value.bytes().any(|byte| byte < 32 || byte == 127) {
            return Err("invalid reply header value");
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("unexpected authorization transfer framing");
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err("invalid authorization content length");
            }
            length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| "invalid authorization content length")?,
            );
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    let body = bytes[split + 4..].to_vec();
    if length != Some(body.len()) {
        return Err("authorization body incomplete or has trailing data");
    }
    Ok(HttpReply {
        status,
        headers,
        body,
    })
}

fn authorization(
    address: SocketAddr,
    case: &str,
    owner: u32,
    index: usize,
    token: &str,
) -> PeerResult<HttpReply> {
    let body = if case == "p2" {
        "marker=rust-phase-2"
    } else {
        "marker=ordinary"
    };
    let phase = if case == "p1" {
        "X-Rust-Phase: 1\r\n"
    } else {
        ""
    };
    let request = format!("POST /auth HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nX-Forwarded-Uri: /{case}\r\nX-Request-Id: mtp-{owner}-{index}\r\nX-Msconnector-Trusted-Reservation: {token}\r\n{phase}\r\n{body}", body.len());
    let until = deadline(2000)?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .map_err(|_| "authorization connect failed")?;
    stream
        .set_nonblocking(true)
        .map_err(|_| "authorization nonblocking setup failed")?;
    let mut offset = 0;
    while offset < request.len() {
        wait(&stream, Interest::Write, until)?;
        match os::send_no_signal(stream.as_fd(), &request.as_bytes()[offset..]) {
            Ok(0) => return Err("authorization short write"),
            Ok(size) => offset += size,
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(_) => return Err("authorization write failed"),
        }
    }
    let mut bytes = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        wait(&stream, Interest::Read, until)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => {
                if bytes.len() + size > 8192 + 4 + 4096 {
                    return Err("authorization response exceeds bound");
                }
                bytes.extend_from_slice(&chunk[..size]);
            }
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(_) => return Err("authorization read failed"),
        }
    }
    http_reply(&bytes)
}

fn allow(result: &CompanionResult) -> PeerResult<()> {
    if result.success && matches!(result.decision, DecisionKind::Allow | DecisionKind::LogOnly) {
        Ok(())
    } else {
        Err("unexpected disruptive companion decision")
    }
}

fn upstream(request_headers: &[(String, String)], case: &str) -> PeerResult<HttpReply> {
    if request_headers.iter().any(|(name, _)| private_name(name)) {
        return Err("private selector reached synthetic upstream");
    }
    Ok(HttpReply {
        status: 200,
        headers: vec![("Content-Type".into(), "text/plain".into())],
        body: if case == "p4" {
            b"rust-phase-4\n".to_vec()
        } else {
            b"ordinary response\n".to_vec()
        },
    })
}

fn observe(socket: &str, handle: &str, reply: &HttpReply, case: &str) -> PeerResult<()> {
    let mut client = Client::<UnixStream>::default();
    let mut result = CompanionResult::default();
    if !client.open(socket, 1000, os::effective_uid(), os::effective_gid(), None)
        || !client.claim(handle, &mut result, None)
    {
        return Err("MRC1 open or claim failed");
    }
    let operation = (|| {
        allow(&result)?;
        let headers: Vec<_> = reply
            .headers
            .iter()
            .map(|(name, value)| Header {
                name: name.as_bytes(),
                value: Some(value.as_bytes()),
            })
            .collect();
        let response = Response {
            status: i32::from(reply.status),
            http_version: Some(b"HTTP/1.1"),
            headers: &headers,
            body: Bytes::EMPTY,
        };
        if !client.response_headers(&response, &mut result, None) {
            return Err("MRC1 headers failed");
        }
        allow(&result)?;
        if !client.commit(1, 0, &mut result, None) {
            return Err("MRC1 commit failed");
        }
        allow(&result)?;
        if !client.body_chunk(&reply.body, &mut result, None) {
            return Err("MRC1 body failed");
        }
        allow(&result)?;
        if !client.body_eos(&mut result, None) {
            return Err("MRC1 EOS failed");
        }
        if case == "p4" {
            if result.decision != DecisionKind::Deny
                || result.status != 403
                || result.rule_id.as_deref() != Some(b"992004".as_slice())
            {
                return Err("original native P4 denial differs");
            }
            if !client.outcome(DecisionAction::LogOnly, 200, 0, &mut result, None) {
                return Err("MRC1 Safe outcome failed");
            }
        } else {
            allow(&result)?;
        }
        if !client.release(&mut result, None) {
            return Err("MRC1 normal release failed");
        }
        Ok(())
    })();
    let closed = client.close(None);
    operation?;
    if !closed {
        return Err("MRC1 close failed");
    }
    Ok(())
}

fn run_case(
    mtp_socket: &Path,
    mrc_socket: &str,
    address: SocketAddr,
    owner: u32,
    index: usize,
    case: &str,
) -> PeerResult<()> {
    let mut correlation = [0; 32];
    os::fill_random(&mut correlation).map_err(|_| "connection nonce unavailable")?;
    let connection_id: String = correlation
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut reservation = private_stream(mtp_socket, owner)?;
    let frame = mtp::encode_reservation(&Metadata {
        run_id: RUN_ID,
        transport_case_id: case,
        connection_id: &connection_id,
        connection_reused: false,
    })
    .map_err(|_| "MTP1 reservation metadata invalid")?;
    let reserved = mtp_exchange(&mut reservation, frame.as_bytes(), 65)?;
    let token =
        mtp::decode_reservation_result(&reserved).map_err(|_| "MTP1 reservation result invalid")?;
    let token = std::str::from_utf8(token).map_err(|_| "MTP1 capability invalid")?;
    let mut reply = authorization(address, case, owner, index, token)?;
    let query = mtp::encode_query().map_err(|_| "MTP1 query invalid")?;
    let confirmed = mtp_exchange(&mut reservation, query.as_bytes(), 67)?;
    let completion = mtp::decode_completion(&confirmed).map_err(|_| "MTP1 completion invalid")?;
    if completion.status != reply.status {
        return Err("attested status differs from HTTP reply");
    }
    if matches!(case, "p1" | "p2") {
        if completion.handle.is_some() || reply.status != 403 || reply.body != b"request denied\n" {
            return Err("native P1/P2 result differs");
        }
    } else {
        if reply.status != 200 || reply.body != b"request allowed\n" {
            return Err("native authorization result differs");
        }
        let handle = completion
            .handle
            .ok_or("successful authorization omitted companion handle")?;
        let handle = std::str::from_utf8(handle).map_err(|_| "MRC1 handle invalid")?;
        let mut request_headers = vec![
            (
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
            ("X-Msconnector-Trusted-Reservation".into(), token.into()),
            ("X-Msconnector-Response-Handle".into(), handle.into()),
        ];
        strip_private(&mut request_headers);
        reply = upstream(&request_headers, case)?;
        observe(mrc_socket, handle, &reply, case)?;
    }
    strip_private(&mut reply.headers);
    let expected_body = match case {
        "p1" | "p2" => b"request denied\n".as_slice(),
        "p4" => b"rust-phase-4\n".as_slice(),
        _ => b"ordinary response\n".as_slice(),
    };
    let expected_status = if matches!(case, "p1" | "p2") {
        403
    } else {
        200
    };
    if reply.status != expected_status
        || reply.body != expected_body
        || reply.headers.iter().any(|(name, _)| private_name(name))
    {
        return Err("public response status/body/selector contract differs");
    }
    Ok(())
}

fn run() -> PeerResult<()> {
    let mtp = env::var("MSC_MTP_SOCKET").map_err(|_| "explicit MTP1 socket required")?;
    let mrc = env::var("MSC_MRC_SOCKET").map_err(|_| "explicit MRC1 socket required")?;
    let address: SocketAddr = env::var("MSC_AUTH_ADDRESS")
        .map_err(|_| "explicit auth address required")?
        .parse()
        .map_err(|_| "invalid auth address")?;
    let owner: u32 = env::var("MSC_OWNER_PID")
        .map_err(|_| "explicit native owner required")?
        .parse()
        .map_err(|_| "invalid native owner")?;
    if owner == 0
        || !address.is_ipv4()
        || !address.ip().is_loopback()
        || address.port() == 0
        || mtp.is_empty()
        || mrc.is_empty()
        || mtp == mrc
        || !Path::new(&mtp).is_absolute()
        || !Path::new(&mrc).is_absolute()
    {
        return Err("explicit private peer context invalid");
    }
    for (index, case) in ["allow", "p1", "p2", "p4"].iter().enumerate() {
        run_case(Path::new(&mtp), &mrc, address, owner, index + 1, case)?;
    }
    println!("Rust MTP1 client: PASS cases=4");
    Ok(())
}

fn main() {
    if let Err(message) = run() {
        eprintln!("Rust MTP1 client: {message}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_reply_keeps_exact_status_and_body() {
        let reply =
            http_reply(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 15\r\n\r\nrequest denied\n")
                .expect("bounded denial");
        assert_eq!(reply.status, 403);
        assert_eq!(reply.body, b"request denied\n");
    }

    #[test]
    fn incomplete_extra_or_ambiguous_http_entity_is_rejected() {
        for bytes in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxy",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ] {
            assert!(http_reply(bytes).is_err());
        }
    }

    #[test]
    fn private_selectors_are_removed_before_upstream_and_public_reply() {
        let mut headers = vec![
            ("X-Msconnector-Trusted-Reservation".into(), "private".into()),
            ("x-msconnector-response-handle".into(), "private".into()),
            ("Content-Type".into(), "text/plain".into()),
        ];
        assert!(upstream(&headers, "allow").is_err());
        strip_private(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(
            upstream(&headers, "allow").expect("public upstream").body,
            b"ordinary response\n"
        );
    }

    #[test]
    fn unexpected_disruptive_decision_cannot_be_accepted_as_allow() {
        let result = CompanionResult {
            success: true,
            decision: DecisionKind::Deny,
            status: 403,
            ..CompanionResult::default()
        };
        assert!(allow(&result).is_err());
    }
}

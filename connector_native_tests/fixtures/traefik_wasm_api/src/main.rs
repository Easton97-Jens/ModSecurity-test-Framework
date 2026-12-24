//! Rust test guest for the Framework SDK host API investigation; no Native WAF.
use http_wasm_guest::{
    Guest,
    host::{Body, Request, Response, admin, feature},
    register,
};
use std::io::{self, Read, Write};
mod transport;

struct Probe {
    unix_path: Option<String>,
    port: u16,
    buffered: bool,
}

fn bounded_body(body: &Body) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    for chunk in body.read_iter() {
        if chunk.len() > 65_536 - result.len() {
            return Err(io::Error::other("probe body exceeds64KiB"));
        }
        result.extend_from_slice(&chunk);
    }
    Ok(result)
}

impl Probe {
    fn exchange(&self, phase: &str, request: &Request, body: &[u8]) -> io::Result<()> {
        let identity = request
            .header
            .get(b"x-request-id")
            .ok_or_else(|| io::Error::other("missing probe identity"))?;
        if identity.is_empty()
            || identity.len() > 128
            || !identity
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(io::Error::other("invalid probe identity"));
        }
        let identity = std::str::from_utf8(&identity).map_err(io::Error::other)?;
        let head = format!(
            "POST /{phase} HTTP/1.1\r\nHost: local-probe\r\nX-Probe-Identity: {identity}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut peer = transport::Stream::connect(self.unix_path.as_deref(), self.port)?;
        peer.write_all(head.as_bytes())?;
        peer.write_all(body)?;
        let mut reply = Vec::new();
        peer.take(1025).read_to_end(&mut reply)?;
        if reply != b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK" {
            return Err(io::Error::other("probe acknowledgement differs"));
        }
        Ok(())
    }
}

impl Guest for Probe {
    fn handle_request(&self, request: &Request, response: &Response) -> (bool, i32) {
        request.header.remove(b"x-rust-guest-request");
        let result = bounded_body(&request.body).and_then(|body| {
            self.exchange("request", request, &body)?;
            request.body.write(&body);
            Ok(())
        });
        if result.is_err() {
            response.set_status(502);
            response.body.write(b"probe_failed");
            return (false, 0);
        }
        request
            .header
            .set(b"x-rust-guest-request", b"rust-abi-probe-v1");
        (true, 11)
    }

    fn handle_response(
        &self,
        context: i32,
        request: &Request,
        response: &Response,
        is_error: bool,
    ) {
        assert!(context == 11 && !is_error, "response context/host error");
        let body = if self.buffered {
            bounded_body(&response.body).expect("bounded response probe")
        } else {
            Vec::new()
        };
        self.exchange("response", request, &body)
            .expect("actual response callback transport");
        if self.buffered {
            response.body.write(&body);
            response
                .header
                .set(b"x-rust-guest-response", b"rust-abi-probe-v1");
        }
    }
}

fn main() {
    let raw = admin::config();
    assert!(raw.len() <= 4096, "probe config exceeds bound");
    let config: serde_json::Value = serde_json::from_slice(&raw).expect("valid probe config");
    let config = config.as_object().expect("probe object config");
    assert!(
        config.len() == 3
            && config
                .keys()
                .all(|key| matches!(key.as_str(), "unixPath" | "tcpPort" | "bufferResponse")),
        "closed probe configuration"
    );
    let path = config["unixPath"].as_str().expect("Unix path string");
    // Traefik's file provider serializes plugin scalar values as strings.
    // Accept only the exact corresponding JSON/string representations.
    let port = match &config["tcpPort"] {
        serde_json::Value::Number(number) => {
            u16::try_from(number.as_u64().expect("unsigned TCP port")).expect("bounded TCP port")
        }
        serde_json::Value::String(number) => {
            assert!(
                !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()),
                "decimal TCP port string"
            );
            number.parse::<u16>().expect("bounded TCP port string")
        }
        _ => panic!("TCP port representation"),
    };
    let buffered = match &config["bufferResponse"] {
        serde_json::Value::Bool(value) => *value,
        serde_json::Value::String(value) if value == "true" => true,
        serde_json::Value::String(value) if value == "false" => false,
        _ => panic!("buffer response representation"),
    };
    assert!(
        path.is_empty() != (port == 0),
        "exactly one probe transport"
    );
    if buffered {
        assert!(
            admin::enable(feature::BufferResponse) & 2 == 2,
            "response feature unavailable"
        );
    }
    register(Probe {
        unix_path: (!path.is_empty()).then(|| path.to_owned()),
        port,
        buffered,
    });
}

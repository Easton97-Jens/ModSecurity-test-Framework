// SPDX-License-Identifier: Apache-2.0
//! Execute the exact original active_header_case.c vectors through Parent Rust.
#![forbid(unsafe_code)]

use modsecurity_core::headers::{parse_content_length, Header, ParsedContentLength};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(scenario) = args.next() else {
        std::process::exit(2);
    };
    if args.next().is_some() {
        std::process::exit(2);
    }
    // The original C fixture formats "%zu0" with SIZE_MAX on this host.
    let overflow = format!("{}0", usize::MAX);
    let (case_id, headers, expected) = match scenario.as_str() {
        "valid-length" => (
            "common.header-valid-length.case",
            vec![Header {
                name: b"Content-Length",
                value: Some(b"42"),
            }],
            (1, 42),
        ),
        "duplicate-length" => (
            "common.header-duplicate-length.case",
            vec![
                Header {
                    name: b"Content-Length",
                    value: Some(b"42"),
                },
                Header {
                    name: b"content-length",
                    value: Some(b"42"),
                },
            ],
            (-1, usize::MAX),
        ),
        "overflow-length" => (
            "rust.common.header-overflow-length.case",
            vec![Header {
                name: b"Content-Length",
                value: Some(overflow.as_bytes()),
            }],
            (-1, usize::MAX),
        ),
        _ => std::process::exit(2),
    };
    // Invalid carries no returned length in the Rust sum type. Preserve the
    // reference's initially unchanged SIZE_MAX in this explicit ABI projection.
    let observed = match parse_content_length(&headers) {
        ParsedContentLength::Found(length) => (1, length),
        ParsedContentLength::Absent => (0, usize::MAX),
        ParsedContentLength::Invalid => (-1, usize::MAX),
    };
    let status = if observed == expected {
        "passed"
    } else {
        "failed"
    };
    println!(
        "{{\"case_id\":\"{case_id}\",\"status\":\"{status}\",\"compatibility_status\":{},\"compatibility_length\":{},\"usize_bits\":{},\"native_waf_transactions\":0,\"function\":\"modsecurity_core::headers::parse_content_length\"}}",
        observed.0, observed.1, usize::BITS
    );
    if observed != expected {
        std::process::exit(1);
    }
}

"""Closed P1-P4 lifecycle matrix: rules, requests, and expected outcomes.

The matrix crosses each phase with allow, deny, and redirect, each Phase 4
mode, and each downstream protocol. It is pure data and logic, so the
expectations can be reviewed and unit-tested without a host.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator

PHASES = (1, 2, 3, 4)
ACTIONS = ("allow", "deny", "redirect")
MODES = ("off", "safe", "strict")
PROTOCOLS = ("h1", "h2c", "h2", "h3")
SIZES = ("small", "large")

# The connectors hold a response of up to 64 KiB until Phase 4 is decided.
HOLD_LIMIT = 64 * 1024
SMALL_BODY = 1024
LARGE_BODY = 128 * 1024

REDIRECT_BASE = "https://matrix.invalid/p"
P4_MARKER = {"deny": "matrix-p4-deny-marker", "redirect": "matrix-p4-redirect-marker"}

RULE_IDS = {
    (1, "deny"): 910101,
    (1, "redirect"): 910102,
    (2, "deny"): 910201,
    (2, "redirect"): 910202,
    (3, "deny"): 910301,
    (3, "redirect"): 910302,
    (4, "deny"): 910401,
    (4, "redirect"): 910402,
}

RULES = f"""SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyNoFilesLimit 1048576
SecResponseBodyAccess On
SecResponseBodyMimeType text/html text/plain
SecResponseBodyLimit 1048576
SecResponseBodyLimitAction ProcessPartial
SecRule ARGS_GET:p1 "@streq deny" "id:{RULE_IDS[(1, 'deny')]},phase:1,deny,status:403,log"
SecRule ARGS_GET:p1 "@streq redirect" "id:{RULE_IDS[(1, 'redirect')]},phase:1,redirect:{REDIRECT_BASE}1,log"
SecRule ARGS_POST:p2 "@streq deny" "id:{RULE_IDS[(2, 'deny')]},phase:2,deny,status:403,log"
SecRule ARGS_POST:p2 "@streq redirect" "id:{RULE_IDS[(2, 'redirect')]},phase:2,redirect:{REDIRECT_BASE}2,log"
SecRule RESPONSE_HEADERS:X-Matrix-P3 "@streq deny" "id:{RULE_IDS[(3, 'deny')]},phase:3,deny,status:403,log"
SecRule RESPONSE_HEADERS:X-Matrix-P3 "@streq redirect" "id:{RULE_IDS[(3, 'redirect')]},phase:3,redirect:{REDIRECT_BASE}3,log"
SecRule RESPONSE_BODY "@contains {P4_MARKER['deny']}" "id:{RULE_IDS[(4, 'deny')]},phase:4,deny,status:403,log"
SecRule RESPONSE_BODY "@contains {P4_MARKER['redirect']}" "id:{RULE_IDS[(4, 'redirect')]},phase:4,redirect:{REDIRECT_BASE}4,log"
"""


@dataclass(frozen=True)
class Case:
    """One request of the matrix in one mode over one protocol."""

    phase: int
    action: str
    mode: str
    protocol: str
    size: str = "small"

    @property
    def case_id(self) -> str:
        return f"p{self.phase}_{self.action}_{self.size}_{self.mode}_{self.protocol}"

    @property
    def body_size(self) -> int:
        return LARGE_BODY if self.size == "large" else SMALL_BODY

    def request(self) -> dict[str, object]:
        """Method, path with query, and form body for this case."""
        query = [f"size={self.size}"]
        body = ""
        if self.action != "allow":
            if self.phase == 1:
                query.append(f"p1={self.action}")
            elif self.phase == 2:
                body = f"p2={self.action}"
            elif self.phase == 3:
                query.append(f"p3={self.action}")
            else:
                query.append(f"p4={self.action}")
        method = "POST" if self.phase == 2 else "GET"
        if method == "POST" and not body:
            body = "p2=none"
        return {"method": method, "path": "/matrix?" + "&".join(query), "body": body}

    def expected(self) -> dict[str, object]:
        """What the client must observe, and whether a rule must be logged."""
        if self.action == "allow":
            return {
                "status": 200,
                "complete": True,
                "location": None,
                "rule_id": None,
                "late": False,
            }
        rule_id = RULE_IDS[(self.phase, self.action)]
        late = self.phase == 4 and self.body_size > HOLD_LIMIT
        if not late:
            return {
                "status": 403 if self.action == "deny" else 302,
                "complete": True,
                "location": f"{REDIRECT_BASE}{self.phase}" if self.action == "redirect" else None,
                "rule_id": rule_id,
                "late": False,
            }
        # The response has been committed before the end of the body. Safe
        # logs and delivers the whole body; strict and off cut it off.
        return {
            "status": 200,
            "complete": self.mode == "safe",
            "location": None,
            "rule_id": rule_id,
            "late": True,
        }


def cases(modes=MODES, protocols=PROTOCOLS) -> Iterator[Case]:
    """Every case of the matrix for the selected modes and protocols."""
    for mode in modes:
        for protocol in protocols:
            for phase in PHASES:
                for action in ACTIONS:
                    yield Case(phase, action, mode, protocol, "small")
                    if phase == 4:
                        yield Case(phase, action, mode, protocol, "large")


def backend_response(query: dict[str, str]) -> tuple[dict[str, str], bytes]:
    """Headers and body that the test backend returns for a matrix query."""
    size = LARGE_BODY if query.get("size") == "large" else SMALL_BODY
    headers = {"Content-Type": "text/html"}
    p3 = query.get("p3")
    if p3 in ("deny", "redirect"):
        headers["X-Matrix-P3"] = p3
    marker = P4_MARKER.get(query.get("p4", ""), "")
    filler_size = size - len(marker)
    # The marker sits at the end, so that a large body is committed before
    # Phase 4 can see it.
    body = (b"x" * filler_size) + marker.encode("ascii")
    return headers, body


def _cutoff_response_problems(
    case: Case, byte_count: object, exit_code: object, valid_exit: bool,
) -> list[str]:
    """Require byte evidence of truncation and a terminal result without timeout."""
    problems: list[str] = []
    partial = (
        isinstance(byte_count, (int, float)) and not isinstance(byte_count, bool)
        and 0 <= byte_count < case.body_size
    )
    if not partial:
        problems.append("response was not cut off")
    # A reset or a clean short stream can report different curl results
    # across HTTP versions. Bytes must prove truncation independently;
    # a timeout merely shows that the request failed to finish.
    if not valid_exit or exit_code == 28:
        problems.append(f"curl exit {exit_code} is not evidence of a response cut-off")
    return problems


def _response_body_problems(
    case: Case, observed: dict[str, object], expected: dict[str, object],
) -> list[str]:
    """Compare response completion with the case's complete or cut-off contract."""
    problems: list[str] = []
    byte_count, exit_code = observed.get("bytes"), observed.get("exit_code")
    valid_exit = isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code >= 0
    complete = byte_count == case.body_size and valid_exit and exit_code == 0
    if expected["complete"]:
        if expected["status"] == 200 and not complete:
            problems.append(
                f"body incomplete: {byte_count} of {case.body_size} bytes, "
                f"curl exit {exit_code}"
            )
        elif not valid_exit or exit_code != 0:
            problems.append(f"curl exit {exit_code} for a complete response")
    else:
        problems.extend(_cutoff_response_problems(case, byte_count, exit_code, valid_exit))
    return problems


def evaluate(case: Case, observed: dict[str, object], rule_ids_logged: set[int]) -> list[str]:
    """Return the differences between expectation and observation."""
    expected = case.expected()
    problems: list[str] = []
    if observed.get("status") != expected["status"]:
        problems.append(f"status {observed.get('status')} != {expected['status']}")
    problems.extend(_response_body_problems(case, observed, expected))
    if expected["location"] is not None and observed.get("location") != expected["location"]:
        problems.append(f"location {observed.get('location')!r} != {expected['location']!r}")
    if expected["rule_id"] is not None and expected["rule_id"] not in rule_ids_logged:
        problems.append(f"rule {expected['rule_id']} not logged")
    if observed.get("http_version") != PROTOCOL_HTTP_VERSION[case.protocol]:
        problems.append(
            f"protocol {observed.get('http_version')} != {PROTOCOL_HTTP_VERSION[case.protocol]}"
        )
    return problems


PROTOCOL_HTTP_VERSION = {"h1": "1.1", "h2c": "2", "h2": "2", "h3": "3"}

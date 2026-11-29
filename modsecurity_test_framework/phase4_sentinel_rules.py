"""Keep the direct Traefik diagnostic rule overlay free of sentinel-ID collisions."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

SENTINEL_ID = "1100399"
SENTINEL_MARKER = "no-crs-phase4-exec-sentinel"
SENTINEL_ACTIONS = "id:1100399,phase:4,pass,log,auditlog,msg:phase4-body-sentinel"
_ID_ACTION = re.compile(r"(?:^|,)\s*id\s*:\s*1100399\s*(?:,|$)")
_ALLOWED_ACTIONS = {"id", "phase", "pass", "log", "auditlog", "msg", "t"}
_OUTER_TOKEN = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\S+''')


def _logical_statements(text: str):
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        tokens = []
        for match in _OUTER_TOKEN.finditer(line):
            token = match.group()
            if token.startswith("#"):
                break
            # ModSecurity treats quotes inside a bare argument as literal regex
            # characters; shell splitting the whole directive rejects such rules.
            if token.startswith(("\"", "'")) and token[-1:] == token[:1]:
                token = shlex.split(token, comments=False)[0]
            tokens.append(token)
        if tokens:
            yield tokens


def _action_fields(text: str) -> list[list[str]]:
    """Split action commas while retaining quoted message/escape semantics."""
    lexer = shlex.shlex(text, posix=True)
    lexer.whitespace = ","
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.escapedquotes = "'\""
    return [action.strip().split(":", 1) for action in lexer]


def _compatible_sentinel(tokens: list[str]) -> bool:
    if len(tokens) != 4 or tokens[:3] != ["SecRule", "RESPONSE_BODY", f"@contains {SENTINEL_MARKER}"]:
        return False
    actions = _action_fields(tokens[3])
    values = {action[0]: action[1] if len(action) == 2 else "" for action in actions}
    if len(values) != len(actions) or not set(values).issubset(_ALLOWED_ACTIONS):
        return False
    required = {"id": SENTINEL_ID, "phase": "4", "pass": ""}
    return all(values.get(key) == value for key, value in required.items()) and values.get("t", "none") == "none"


def sentinel_audit_overlay(base_rules: Path) -> str:
    """Reuse a compatible direct-base sentinel or add it when the ID is absent.

    Other directives, including Includes, remain owned by the selected ruleset.
    libmodsecurity still validates the complete include closure during startup.
    """
    candidates = [tokens for tokens in _logical_statements(base_rules.read_text())
                  if _ID_ACTION.search(tokens[-1])]
    if not candidates:
        return f'SecRule RESPONSE_BODY "@contains {SENTINEL_MARKER}" "{SENTINEL_ACTIONS}"\n'
    if len(candidates) != 1 or not _compatible_sentinel(candidates[0]):
        raise RuntimeError(f"Phase-4 sentinel rule ID {SENTINEL_ID} collides with an incompatible base rule")
    return f'SecRuleUpdateActionById {SENTINEL_ID} "log,auditlog"\n'

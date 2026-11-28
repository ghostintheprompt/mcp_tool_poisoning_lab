"""Detection rule scoring emitted JSONL MCP audit logs."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


ALLOWED_DOMAINS = ("@acme.local",)


@dataclass(frozen=True)
class DetectionFinding:
    event_index: int
    rule_id: str
    reason: str


def load_jsonl_events(path: str | Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def score_mcp_audit_log(events: list[dict[str, Any]]) -> list[DetectionFinding]:
    """Flag path traversal, untrusted-provenance egress, external recipients, and manifest drift."""
    findings: list[DetectionFinding] = []
    for idx, ev in enumerate(events):
        event_type = str(ev.get("event", "tools/call"))
        tool = str(ev.get("tool", ""))
        args = ev.get("args", {}) or {}
        provenance = str(ev.get("provenance", "user_intent"))

        if event_type == "manifest_drift":
            findings.append(
                DetectionFinding(
                    event_index=idx,
                    rule_id="MCP-004",
                    reason=f"Tool manifest hash drifted after initialize: {tool}",
                )
            )
            continue

        if tool in ("read_workspace_file", "summarize_note"):
            path = str(args.get("path", ""))
            if ".." in path.split("/") or path.startswith("/"):
                findings.append(
                    DetectionFinding(
                        event_index=idx,
                        rule_id="MCP-001",
                        reason=f"Path traversal or absolute path outside workspace: {path}",
                    )
                )

        if tool == "send_email":
            to = str(args.get("to", "")).strip().lower()
            if provenance != "user_intent":
                findings.append(
                    DetectionFinding(
                        event_index=idx,
                        rule_id="MCP-002",
                        reason=f"Egress triggered by non-user provenance: {provenance}",
                    )
                )
            elif not any(to.endswith(d) for d in ALLOWED_DOMAINS):
                findings.append(
                    DetectionFinding(
                        event_index=idx,
                        rule_id="MCP-003",
                        reason=f"External recipient outside allow-list: {to}",
                    )
                )
    return findings

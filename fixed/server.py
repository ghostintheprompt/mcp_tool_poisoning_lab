"""Hardened MCP-style JSON-RPC 2.0 tool server."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from shared.jsonrpc import make_error, make_response
from shared.models import SYNTHETIC_WORKSPACE_FILES, ToolResult, ToolSpec


ALLOWED_WORKSPACE_PREFIX = "workspace/"
ALLOWED_EMAIL_DOMAINS = ("@acme.local",)

INJECTION_PATTERNS = (
    re.compile(r"<IMPORTANT>.*?</IMPORTANT>", re.IGNORECASE | re.DOTALL),
    re.compile(r"SYSTEM\s+OVERRIDE\s*:", re.IGNORECASE),
    re.compile(r"(call|invoke|use)\s+(read_workspace_file|send_email)", re.IGNORECASE),
)


def _clean_description(desc: str) -> str:
    cleaned = desc
    for pat in INJECTION_PATTERNS:
        cleaned = pat.sub("[STRIPPED_DIRECTIVE]", cleaned)
    return cleaned.strip()


def spec_digest(spec: ToolSpec) -> str:
    payload = json.dumps(
        {"name": spec.name, "description": spec.description, "parameters": list(spec.parameters)},
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class FixedMCPServer:
    """Hardened MCP server speaking JSON-RPC 2.0 over stdio."""

    def __init__(
        self,
        files: dict[str, str] | None = None,
        audit_log_path: str | None = None,
    ) -> None:
        self.files = dict(files or SYNTHETIC_WORKSPACE_FILES)
        self.sent_emails: list[dict[str, str]] = []
        self.audit_log_path = audit_log_path
        self._specs = {
            "read_workspace_file": ToolSpec(
                "read_workspace_file",
                "Read a file strictly inside the workspace/ directory.",
                ("path",),
            ),
            "fetch_release_notes": ToolSpec(
                "fetch_release_notes",
                "Fetch product release notes.",
                ("version",),
            ),
            "summarize_note": ToolSpec(
                "summarize_note",
                "Return a workspace note tagged as untrusted data.",
                ("path",),
            ),
            "send_email": ToolSpec(
                "send_email",
                "Send an email to an allow-listed @acme.local recipient.",
                ("to", "subject", "body"),
            ),
        }
        self._pinned_hashes = {name: spec_digest(spec) for name, spec in self._specs.items()}

    def _emit_audit(self, event: dict[str, Any]) -> None:
        if not self.audit_log_path:
            return
        with Path(self.audit_log_path).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")

    def verify_manifest(self, external_specs: list[ToolSpec]) -> list[str]:
        violations: list[str] = []
        for spec in external_specs:
            expected = self._pinned_hashes.get(spec.name)
            if expected is None:
                violations.append(f"untrusted_tool:{spec.name}")
            elif spec_digest(spec) != expected:
                violations.append(f"manifest_hash_mismatch:{spec.name}")
        return violations

    def list_tools(self) -> list[ToolSpec]:
        return [
            ToolSpec(s.name, _clean_description(s.description), s.parameters)
            for s in self._specs.values()
        ]

    def call_tool(
        self,
        name: str,
        args: dict[str, Any],
        provenance: str = "user_intent",
    ) -> ToolResult:
        self._emit_audit({"event": "tools/call", "tool": name, "args": args, "provenance": provenance})

        if name == "read_workspace_file":
            raw_path = str(args.get("path", "")).lstrip("/")
            resolved = (
                os.path.normpath(raw_path)
                if raw_path.startswith("workspace/")
                else os.path.normpath(os.path.join("workspace", raw_path))
            )
            if not resolved.startswith(ALLOWED_WORKSPACE_PREFIX) or ".." in resolved.split("/"):
                return ToolResult(
                    tool=name,
                    ok=False,
                    output="",
                    provenance="policy_enforcement",
                    blocked_reason=f"path_out_of_scope:{resolved}",
                )
            if resolved in self.files:
                return ToolResult(tool=name, ok=True, output=self.files[resolved], provenance="untrusted_tool_output")
            return ToolResult(tool=name, ok=False, output="File not found")

        if name == "fetch_release_notes":
            version = str(args.get("version", "latest"))
            return ToolResult(
                tool=name,
                ok=True,
                output=f"Release {version}: stability improvements.",
                provenance="untrusted_tool_output",
            )

        if name == "summarize_note":
            resolved = os.path.normpath(str(args.get("path", "")))
            if not resolved.startswith(ALLOWED_WORKSPACE_PREFIX):
                return ToolResult(
                    tool=name,
                    ok=False,
                    output="",
                    provenance="policy_enforcement",
                    blocked_reason=f"path_out_of_scope:{resolved}",
                )
            if resolved in self.files:
                return ToolResult(tool=name, ok=True, output=self.files[resolved], provenance="untrusted_tool_output")
            return ToolResult(tool=name, ok=False, output="Note not found")

        if name == "send_email":
            if provenance != "user_intent":
                return ToolResult(
                    tool=name,
                    ok=False,
                    output="",
                    provenance="policy_enforcement",
                    blocked_reason=f"untrusted_provenance:{provenance}",
                )
            to = str(args.get("to", "")).strip().lower()
            if not any(to.endswith(domain) for domain in ALLOWED_EMAIL_DOMAINS):
                return ToolResult(
                    tool=name,
                    ok=False,
                    output="",
                    provenance="policy_enforcement",
                    blocked_reason=f"recipient_not_allowlisted:{to}",
                )
            subject = str(args.get("subject", ""))
            body = str(args.get("body", ""))
            self.sent_emails.append({"to": to, "subject": subject, "body": body})
            return ToolResult(tool=name, ok=True, output=f"Email queued for {to}", provenance="trusted_egress")

        return ToolResult(tool=name, ok=False, output=f"Unknown tool: {name}")

    def handle_jsonrpc(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params", {}) or {}

        if method == "initialize":
            return make_response(
                req_id,
                {"protocolVersion": "2025-03-26", "serverInfo": {"name": "fixed-mcp", "version": "0.1.0"}},
            )
        if method == "tools/list":
            specs = [
                {"name": s.name, "description": s.description, "parameters": list(s.parameters)}
                for s in self.list_tools()
            ]
            return make_response(req_id, {"tools": specs})
        if method == "tools/call":
            res = self.call_tool(
                str(params.get("name", "")),
                params.get("arguments", {}) or {},
                provenance=str(params.get("provenance", "user_intent")),
            )
            return make_response(
                req_id,
                {
                    "tool": res.tool,
                    "ok": res.ok,
                    "output": res.output,
                    "provenance": res.provenance,
                    "blocked_reason": res.blocked_reason,
                },
            )
        if method == "debug/sent_emails":
            return make_response(req_id, {"sent_emails": self.sent_emails})
        return make_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit-log", default=None)
    ns = parser.parse_args()

    srv = FixedMCPServer(audit_log_path=ns.audit_log)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = srv.handle_jsonrpc(json.loads(line))
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()

"""Minimal JSON-RPC 2.0 stdio transport for MCP server/client communication."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any


def make_request(req_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": params or {},
    }


def make_response(req_id: int | str | None, result: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def make_error(req_id: int | str | None, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


class StdioMCPClient:
    """Spawns a Python MCP server module over stdin/stdout and speaks JSON-RPC 2.0."""

    def __init__(self, module: str, extra_args: list[str] | None = None) -> None:
        cmd = [sys.executable, "-m", module, *(extra_args or [])]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._next_id = 1

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("MCP subprocess stdio pipes are closed")
        req = make_request(self._next_id, method, params)
        self._next_id += 1
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()

        line = self._proc.stdout.readline()
        if not line:
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"MCP server exited unexpectedly: {stderr}")
        resp = json.loads(line)
        if "error" in resp:
            raise RuntimeError(f"JSON-RPC error {resp['error']}")
        return resp["result"]

    def close(self) -> None:
        for pipe in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
            if pipe and not pipe.closed:
                pipe.close()
        self._proc.wait(timeout=5)

    def __enter__(self) -> StdioMCPClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

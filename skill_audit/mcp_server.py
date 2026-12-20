"""Zero-dependency stdio MCP server exposing skill-audit."""
from __future__ import annotations
import json
import sys
from typing import Any
from skill_audit.core import audit_directory


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "skill-audit", "version": "1.0.0"}, "capabilities": {"tools": {}}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "audit_skill_path", "description": "Audit a local skill/rules/MCP directory or file and return a 0-100 trust score and findings."},
        ]}}
    if method == "tools/call":
        path = req.get("params", {}).get("arguments", {}).get("path", ".")
        rep = audit_directory(path)
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        sys.stdout.write(json.dumps(handle_request(json.loads(line))) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

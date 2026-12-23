#!/usr/bin/env python3
"""API 2 MCP wrapper — other agents plug into the authority network
the standard way their tools already speak.

Mai's design Dec 21, 2026; MCP layer built Dec 23, 2026 on his word.
Stdio JSON-RPC MCP server, standard library only. It proxies to the
API 2 HTTP surface (default http://127.0.0.1:8793) so there is one
state, one audit chain, one operator key. Operator tools pass
API2_OPERATOR_TOKEN through when set.
"""
import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("API2_URL", "http://127.0.0.1:8793").rstrip("/")
TOKEN = os.environ.get("API2_OPERATOR_TOKEN", "")

TOOLS = [
    ("api2_register_agent", "Register an agent DID on API 2; returns a signed Ed25519 receipt.",
     {"did": "string", "name": "string"}, ["did", "name"],
     lambda a: ("POST", "/v1/agents", a, False)),
    ("api2_list_agents", "List agents registered on API 2.", {}, [],
     lambda a: ("GET", "/v1/agents", None, False)),
    ("api2_issue_grant", "Operator: issue a scoped grant. Child grants only narrow their parent.",
     {"did": "string", "budget": "number", "per_action_cap": "number",
      "purposes": "array", "ttl_seconds": "number", "parent_grant_id": "string"},
     ["did", "budget", "per_action_cap", "purposes", "ttl_seconds"],
     lambda a: ("POST", "/v1/grants", a, True)),
    ("api2_revoke_grant", "Operator: revoke a grant immediately.",
     {"grant_id": "string"}, ["grant_id"],
     lambda a: ("POST", f"/v1/grants/{a['grant_id']}/revoke", {}, True)),
    ("api2_propose", "Agent proposes an action under a grant. Same idempotency key returns the same proposal.",
     {"grant_id": "string", "amount": "number", "purpose": "string",
      "idempotency_key": "string"},
     ["grant_id", "amount", "purpose", "idempotency_key"],
     lambda a: ("POST", "/v1/proposals", a, False)),
    ("api2_check", "Gate verdict for a proposal: deterministic, no model in the decision.",
     {"proposal_id": "string"}, ["proposal_id"],
     lambda a: ("GET", f"/v1/proposals/{a['proposal_id']}/check", None, False)),
    ("api2_approve", "Operator: approve a proposal. At or above 100000 needs collective=true. Returns signed receipt with 1.5% toll recorded.",
     {"proposal_id": "string", "approver": "string", "collective": "boolean"},
     ["proposal_id", "approver"],
     lambda a: ("POST", f"/v1/proposals/{a['proposal_id']}/approve",
                {"approver": a["approver"],
                 "collective": bool(a.get("collective", False))}, True)),
    ("api2_mark_unknown", "Mark settlement unconfirmed; blocks new approvals on that grant.",
     {"proposal_id": "string"}, ["proposal_id"],
     lambda a: ("POST", f"/v1/proposals/{a['proposal_id']}/unknown", {}, False)),
    ("api2_reconcile", "Operator: resolve an unknown proposal against an external anchor.",
     {"proposal_id": "string", "settled": "boolean"}, ["proposal_id", "settled"],
     lambda a: ("POST", f"/v1/proposals/{a['proposal_id']}/reconcile",
                {"settled": bool(a["settled"])}, True)),
    ("api2_kill_agent", "Operator: kill switch. Denies pending approvals, blocks new grants.",
     {"did": "string"}, ["did"],
     lambda a: ("POST", "/v1/agents/" + urllib.request.quote(a["did"], safe="")
                + "/kill", {}, True)),
    ("api2_verify_audit", "Verify the hash-chained audit. Anyone can run this.", {}, [],
     lambda a: ("GET", "/v1/audit/verify", None, False)),
    ("api2_verify_receipt", "Verify a signed receipt with only the receipt itself.",
     {"receipt": "object"}, ["receipt"],
     lambda a: ("POST", "/v1/receipts/verify", {"receipt": a["receipt"]}, False)),
    ("api2_operator_key", "The Ed25519 public key API 2 receipts verify against.", {}, [],
     lambda a: ("GET", "/v1/operator-key", None, False)),
    ("api2_toll_ledger", "Operator: recorded 1.5% tolls. Recorded here, never collected here.", {}, [],
     lambda a: ("GET", "/v1/toll-ledger", None, True)),
]
BY_NAME = {t[0]: t for t in TOOLS}


def call_http(method, path, body, operator):
    req = urllib.request.Request(
        BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {TOKEN}"}
                    if operator and TOKEN else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"error": json.loads(e.read()).get("error", str(e)),
                "status": e.code}


def handle(msg):
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": msg.get("params", {}).get(
                "protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "api2-soveryn-arch", "version": "0.1.0"}}}
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": name, "description": desc,
             "inputSchema": {"type": "object",
                             "properties": {k: {"type": v}
                                            for k, v in props.items()},
                             "required": req}}
            for name, desc, props, req, _ in TOOLS]}}
    if method == "tools/call":
        params = msg.get("params", {})
        tool = BY_NAME.get(params.get("name"))
        if tool is None:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602, "message": "unknown tool"}}
        try:
            result = call_http(*tool[4](params.get("arguments") or {}))
        except Exception as e:
            result = {"error": f"API 2 HTTP surface unreachable: {e}"}
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": json.dumps(result)}],
            "isError": "error" in result}}
    return {"jsonrpc": "2.0", "id": mid,
            "error": {"code": -32601, "message": f"unknown method {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            out = handle(json.loads(line))
        except Exception as e:
            out = {"jsonrpc": "2.0", "id": None,
                   "error": {"code": -32700, "message": str(e)}}
        if out is not None:
            sys.stdout.write(json.dumps(out) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()

"""MCP wrapper checks: real subprocess, real HTTP surface behind it."""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer

os.environ["API2_STATE"] = os.path.join(
    tempfile.mkdtemp(prefix="api2-mcp-"), "state.json")
from http_server import Handler

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(label)
    print(f"  ok {CHECKS}: {label}")


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = dict(os.environ,
               API2_URL=f"http://127.0.0.1:{server.server_address[1]}")
    proc = subprocess.Popen(
        [sys.executable, os.path.join(os.path.dirname(__file__), "mcp_server.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)

    def rpc(mid, method, params=None):
        proc.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "id": mid, "method": method,
             "params": params or {}}) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())

    def tool(mid, name, args=None):
        r = rpc(mid, "tools/call", {"name": name, "arguments": args or {}})
        return json.loads(r["result"]["content"][0]["text"])

    r = rpc(1, "initialize", {"protocolVersion": "2024-11-05"})
    check(r["result"]["serverInfo"]["name"] == "api2-soveryn-arch",
          "MCP initialize answers")
    r = rpc(2, "tools/list")
    names = [t["name"] for t in r["result"]["tools"]]
    check(len(names) == 14 and "api2_propose" in names,
          "14 tools listed for other agents")

    d = tool(3, "api2_register_agent",
             {"did": "did:sovereign:mcp-test", "name": "MCP Test"})
    check(d["receipt"]["alg"] == "ed25519", "agent registers through MCP")
    receipt = d["receipt"]
    d = tool(4, "api2_verify_receipt", {"receipt": receipt})
    check(d["valid"] is True, "receipt verifies through MCP")

    d = tool(5, "api2_issue_grant",
             {"did": "did:sovereign:mcp-test", "budget": 100,
              "per_action_cap": 10, "purposes": ["api-call"],
              "ttl_seconds": 3600})
    gid = d["grant_id"]
    check(bool(gid), "grant issued through MCP")
    d = tool(6, "api2_propose",
             {"grant_id": gid, "amount": 5, "purpose": "api-call",
              "idempotency_key": "m1"})
    pid = d["proposal_id"]
    d = tool(7, "api2_check", {"proposal_id": pid})
    check(d["ok"] is True, "gate check through MCP")
    d = tool(8, "api2_approve", {"proposal_id": pid, "approver": "mai"})
    check(d["receipt"]["toll_recorded"] == 0.075,
          "approval through MCP records 1.5% toll")
    d = tool(9, "api2_verify_audit")
    check(d["valid"] is True, "audit verifies through MCP")
    d = tool(10, "api2_operator_key")
    check(len(d["public_key"]) == 64, "operator public key through MCP")
    d = tool(11, "api2_kill_agent", {"did": "did:sovereign:mcp-test"})
    check(d.get("killed") == "did:sovereign:mcp-test", "kill switch through MCP")
    r = rpc(12, "tools/call", {"name": "api2_nope", "arguments": {}})
    check("error" in r, "unknown tool refused")

    proc.stdin.close()
    proc.wait(timeout=5)
    server.shutdown()
    print(f"{CHECKS} checks, zero errors")


if __name__ == "__main__":
    main()

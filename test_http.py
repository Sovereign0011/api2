"""HTTP surface checks: real socket, real JSON, zero mocks."""
import json
import os
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

os.environ["API2_OPERATOR_TOKEN"] = "test-operator-token"
import tempfile
os.environ["API2_STATE"] = os.path.join(
    tempfile.mkdtemp(prefix="api2-test-"), "state.json")
import http_server
from http_server import Handler

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(label)
    print(f"  ok {CHECKS}: {label}")


def call(base, method, path, body=None, token=None):
    req = urllib.request.Request(
        base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tok = "test-operator-token"

    code, d = call(base, "GET", "/")
    check(code == 200 and len(d["routes"]) == 18, "discovery lists every route")
    code, d = call(base, "GET", "/health")
    check(code == 200 and d["ok"], "health answers")

    code, d = call(base, "POST", "/v1/agents",
                   {"did": "did:sovereign:agent-test", "name": "Test Agent"})
    check(code == 201 and d["receipt"]["did"] == "did:sovereign:agent-test",
          "agent registers over HTTP, signed receipt out")
    receipt = d["receipt"]
    code, d = call(base, "POST", "/v1/receipts/verify", {"receipt": receipt})
    check(d["valid"] is True, "receipt verifies over HTTP")
    bad = dict(receipt, name="Forged")
    code, d = call(base, "POST", "/v1/receipts/verify", {"receipt": bad})
    check(d["valid"] is False, "tampered receipt fails over HTTP")
    code, d = call(base, "POST", "/v1/agents",
                   {"did": "did:sovereign:agent-test", "name": "Again"})
    check(code == 403, "duplicate registration refused")

    code, d = call(base, "POST", "/v1/grants",
                   {"did": "did:sovereign:agent-test", "budget": 100,
                    "per_action_cap": 10, "purposes": ["api-call"],
                    "ttl_seconds": 3600})
    check(code == 401, "grant issue without operator token refused")
    code, d = call(base, "POST", "/v1/grants",
                   {"did": "did:sovereign:agent-test", "budget": 100,
                    "per_action_cap": 10, "purposes": ["api-call"],
                    "ttl_seconds": 3600}, token=tok)
    check(code == 201, "operator issues grant")
    gid = d["grant_id"]

    code, d = call(base, "POST", "/v1/grants",
                   {"did": "did:sovereign:agent-test", "budget": 500,
                    "per_action_cap": 10, "purposes": ["api-call"],
                    "ttl_seconds": 3600, "parent_grant_id": gid}, token=tok)
    check(code == 403, "child grant cannot widen parent over HTTP")

    code, d = call(base, "POST", "/v1/proposals",
                   {"grant_id": gid, "amount": 5, "purpose": "api-call",
                    "idempotency_key": "k1"})
    check(code == 201, "agent proposes over HTTP")
    pid = d["proposal_id"]
    code, d = call(base, "POST", "/v1/proposals",
                   {"grant_id": gid, "amount": 5, "purpose": "api-call",
                    "idempotency_key": "k1"})
    check(d["proposal_id"] == pid, "duplicate proposal returns same id")

    code, d = call(base, "GET", f"/v1/proposals/{pid}/check")
    check(d["ok"] is True, "gate check passes within grant")

    code, d = call(base, "POST", f"/v1/proposals/{pid}/approve",
                   {"approver": "mai"})
    check(code == 401, "approve without operator token refused")
    code, d = call(base, "POST", f"/v1/proposals/{pid}/approve",
                   {"approver": "mai"}, token=tok)
    check(code == 200 and d["receipt"]["toll_recorded"] == 0.075,
          "approval receipt carries 1.5% toll recorded")

    code, d = call(base, "POST", "/v1/proposals",
                   {"grant_id": gid, "amount": 50, "purpose": "api-call",
                    "idempotency_key": "k2"})
    pid2 = d["proposal_id"]
    code, d = call(base, "GET", f"/v1/proposals/{pid2}/check")
    check(d["ok"] is False and "cap" in d["reason"], "over-cap refused at gate")

    code, d = call(base, "POST", f"/v1/proposals/{pid}/unknown", {})
    check(code == 200 and d["proposal"]["state"] == "unknown",
          "unknown state marked")
    code, d = call(base, "POST", "/v1/proposals",
                   {"grant_id": gid, "amount": 1, "purpose": "api-call",
                    "idempotency_key": "k3"})
    pid3 = d["proposal_id"]
    code, d = call(base, "GET", f"/v1/proposals/{pid3}/check")
    check(d["ok"] is False and "unknown" in d["reason"],
          "unknown blocks new approvals on the grant")
    code, d = call(base, "POST", f"/v1/proposals/{pid}/reconcile",
                   {"settled": True}, token=tok)
    check(d["state"] == "settled", "reconcile resolves unknown")

    code, d = call(base, "GET", "/v1/audit/verify")
    check(d["valid"] is True and d["entries"] > 0, "audit chain verifies")
    code, d = call(base, "GET", "/v1/toll-ledger", token=tok)
    check(len(d["toll_ledger"]) == 1 and d["collected_here"] is False,
          "toll ledger recorded, never collected here")

    code, d = call(base, "POST",
                   "/v1/agents/did%3Asovereign%3Aagent-test/kill", {}, token=tok)
    check(code == 200, "kill switch over HTTP")
    code, d = call(base, "GET", f"/v1/proposals/{pid3}/check")
    check(d["ok"] is False and "killed" in d["reason"], "killed agent denied")

    code, d = call(base, "GET", "/v1/nope")
    check(code == 404, "unknown route is 404")

    server.shutdown()
    print(f"{CHECKS} checks, zero errors")


if __name__ == "__main__":
    main()

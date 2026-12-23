"""API 2 HTTP surface — agents call the authority network over HTTP.

Mai's design, Dec 21, 2026; HTTP surface built Dec 23, 2026 on his word.
Standard library only. Binds localhost by default: this is the local
network surface, not a public internet deployment. State is in-memory
(the API2 prototype store); a restart resets it. API 2 never holds
funds and never settles money.

Operator-only calls (issue/revoke grant, approve, kill, reconcile,
toll ledger) require `Authorization: Bearer <API2_OPERATOR_TOKEN>`
when that environment variable is set. Agent calls (register,
propose, check, verify) are open on the local surface.
Receipt signing key comes from API2_OPERATOR_KEY; without it a
per-process demo key is generated and receipts verify only against
this process.
"""
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

from api2 import API2, Denied

OPERATOR_TOKEN = os.environ.get("API2_OPERATOR_TOKEN", "")
_HERE = os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.environ.get("API2_STATE", os.path.join(_HERE, "api2-state.json"))
KEY_PATH = os.path.join(_HERE, ".api2-operator-key")


def _operator_key():
    env = os.environ.get("API2_OPERATOR_KEY", "")
    if env:
        return env.encode()
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return f.read()
    key = secrets.token_bytes(32)
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


API = API2(_operator_key())
if os.path.exists(STATE_PATH):
    with open(STATE_PATH) as f:
        API.import_state(json.load(f))
LOCK = threading.Lock()


def save_state():
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(API.export_state(), f)
    os.replace(tmp, STATE_PATH)

ROUTES = [
    ("GET", "/", "discovery: what API 2 is and every route"),
    ("GET", "/health", "liveness"),
    ("POST", "/v1/agents", "register agent {did, name} -> signed receipt"),
    ("GET", "/v1/agents", "list registered agents"),
    ("POST", "/v1/agents/{did}/kill", "operator: kill switch"),
    ("POST", "/v1/grants", "operator: issue grant {did, budget, per_action_cap, purposes, ttl_seconds, parent_grant_id?}"),
    ("GET", "/v1/grants/{id}", "read one grant"),
    ("POST", "/v1/grants/{id}/revoke", "operator: revoke grant"),
    ("POST", "/v1/proposals", "agent proposes {grant_id, amount, purpose, idempotency_key}"),
    ("GET", "/v1/proposals/{id}", "read one proposal"),
    ("GET", "/v1/proposals/{id}/check", "gate verdict {ok, reason}"),
    ("POST", "/v1/proposals/{id}/approve", "operator: approve {approver, collective?} -> signed receipt, toll recorded"),
    ("POST", "/v1/proposals/{id}/unknown", "mark settlement unconfirmed; blocks the grant"),
    ("POST", "/v1/proposals/{id}/reconcile", "operator: resolve unknown {settled}"),
    ("GET", "/v1/audit/verify", "hash-chain verification anyone can run"),
    ("POST", "/v1/receipts/verify", "verify a signed receipt {receipt}"),
    ("GET", "/v1/toll-ledger", "operator: recorded tolls, never collected here"),
    ("GET", "/v1/operator-key", "Ed25519 public key receipts verify against"),
]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def finish(self):
        try:
            super().finish()
        finally:
            if getattr(self, "command", "") == "POST":
                with LOCK:
                    save_state()

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n == 0:
            return {}
        return json.loads(self.rfile.read(n).decode())

    def _operator_ok(self):
        if not OPERATOR_TOKEN:
            return True
        return self.headers.get("Authorization", "") == f"Bearer {OPERATOR_TOKEN}"

    def _need_operator(self):
        if self._operator_ok():
            return False
        self._send(401, {"error": "operator token required"})
        return True

    def do_GET(self):
        path = urlparse(self.path).path
        parts = [unquote(p) for p in path.split("/") if p]
        with LOCK:
            try:
                if path == "/":
                    self._send(200, {
                        "service": "API 2 — the agent API layer of SOVERYN ARCH",
                        "design": "Johnathon Lewis Vasquez-Berg, Dec 21, 2026",
                        "rule": "identity, authority, approval, proof; never holds funds, never settles money",
                        "routes": [{"method": m, "path": p, "meaning": d}
                                   for m, p, d in ROUTES],
                    })
                elif path == "/health":
                    self._send(200, {"ok": True, "agents": len(API.agents),
                                     "grants": len(API.grants),
                                     "proposals": len(API.proposals),
                                     "audit_entries": len(API.audit)})
                elif parts == ["v1", "agents"]:
                    self._send(200, {"agents": [
                        {"did": d, **a} for d, a in API.agents.items()]})
                elif len(parts) == 3 and parts[:2] == ["v1", "grants"]:
                    g = API.grants.get(parts[2])
                    if g is None:
                        self._send(404, {"error": "unknown grant"})
                    else:
                        self._send(200, g)
                elif len(parts) == 3 and parts[:2] == ["v1", "proposals"]:
                    p = API.proposals.get(parts[2])
                    if p is None:
                        self._send(404, {"error": "unknown proposal"})
                    else:
                        self._send(200, p)
                elif len(parts) == 4 and parts[:2] == ["v1", "proposals"] \
                        and parts[3] == "check":
                    ok, reason = API.check(parts[2])
                    self._send(200, {"ok": ok, "reason": reason})
                elif parts == ["v1", "audit", "verify"]:
                    self._send(200, {"valid": API.verify_audit(),
                                     "entries": len(API.audit)})
                elif parts == ["v1", "operator-key"]:
                    self._send(200, {"alg": "ed25519",
                                     "public_key": API.operator_public_key})
                elif parts == ["v1", "toll-ledger"]:
                    if self._need_operator():
                        return
                    self._send(200, {"toll_ledger": API.toll_ledger,
                                     "collected_here": False})
                else:
                    self._send(404, {"error": "unknown route"})
            except Exception as e:  # never leak a stack to the wire
                self._send(500, {"error": str(e)})

    def do_POST(self):
        path = urlparse(self.path).path
        parts = [unquote(p) for p in path.split("/") if p]
        with LOCK:
            try:
                body = self._body()
                if parts == ["v1", "agents"]:
                    receipt = API.register_agent(body["did"], body["name"])
                    self._send(201, {"receipt": receipt})
                elif len(parts) == 4 and parts[:2] == ["v1", "agents"] \
                        and parts[3] == "kill":
                    if self._need_operator():
                        return
                    API.kill_agent(parts[2])
                    self._send(200, {"killed": parts[2]})
                elif parts == ["v1", "grants"]:
                    if self._need_operator():
                        return
                    gid = API.issue_grant(
                        body["did"], body["budget"], body["per_action_cap"],
                        body["purposes"], body["ttl_seconds"],
                        body.get("parent_grant_id"))
                    self._send(201, {"grant_id": gid, "grant": API.grants[gid]})
                elif len(parts) == 4 and parts[:2] == ["v1", "grants"] \
                        and parts[3] == "revoke":
                    if self._need_operator():
                        return
                    API.revoke_grant(parts[2])
                    self._send(200, {"revoked": parts[2]})
                elif parts == ["v1", "proposals"]:
                    pid = API.propose(body["grant_id"], body["amount"],
                                      body["purpose"], body["idempotency_key"])
                    self._send(201, {"proposal_id": pid,
                                     "proposal": API.proposals[pid]})
                elif len(parts) == 4 and parts[:2] == ["v1", "proposals"] \
                        and parts[3] == "approve":
                    if self._need_operator():
                        return
                    receipt = API.approve(parts[2], body["approver"],
                                          bool(body.get("collective", False)))
                    self._send(200, {"receipt": receipt})
                elif len(parts) == 4 and parts[:2] == ["v1", "proposals"] \
                        and parts[3] == "unknown":
                    if parts[2] not in API.proposals:
                        self._send(404, {"error": "unknown proposal"})
                        return
                    API.mark_unknown(parts[2])
                    self._send(200, {"proposal": API.proposals[parts[2]]})
                elif len(parts) == 4 and parts[:2] == ["v1", "proposals"] \
                        and parts[3] == "reconcile":
                    if self._need_operator():
                        return
                    if parts[2] not in API.proposals:
                        self._send(404, {"error": "unknown proposal"})
                        return
                    state = API.reconcile(parts[2], bool(body["settled"]))
                    self._send(200, {"state": state})
                elif parts == ["v1", "receipts", "verify"]:
                    self._send(200, {"valid": API.verify_receipt(body["receipt"])})
                else:
                    self._send(404, {"error": "unknown route"})
            except Denied as e:
                self._send(403, {"error": str(e)})
            except KeyError as e:
                self._send(400, {"error": f"missing field {e}"})
            except (ValueError, json.JSONDecodeError):
                self._send(400, {"error": "invalid JSON body"})
            except Exception as e:
                self._send(500, {"error": str(e)})


def serve(host="127.0.0.1", port=8793):
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"API 2 HTTP surface on http://{host}:{port} "
          f"(operator token {'set' if OPERATOR_TOKEN else 'not set: local open'})",
          flush=True)
    server.serve_forever()


if __name__ == "__main__":
    serve(os.environ.get("API2_HOST", "127.0.0.1"),
          int(os.environ.get("API2_PORT", "8793")))

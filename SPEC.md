# API 2 — The Agent API Layer of SOVERYN ARCH

*Mai's design, December 21, 2026: "We have the APIs for the bank routes and
those are their main systems. What if we have a whole nother API system for
agents. API two."*

## The split

- **API 1 — the bank side.** Ledger, pockets, ACH and card routes, settlement.
  These are their main systems; every door there is somebody else's permission.
- **API 2 — the agent side.** Identity, authority, approval, proof. This layer
  is ours to define. It never holds funds and never settles money, so it needs
  no banking charter to exist. Settlement stays underneath it in API 1.

The bank door stops being the gate for the whole system. It becomes one
settlement pipe under an agent layer that is already running.

## What API 2 does

1. **Identity.** Every agent registers under a DID (`did:sovereign:...`,
   `did:soveryn:...`). No DID, no registration. Duplicate registration refused.
2. **Grants that only narrow.** A grant names a budget, a per-action cap,
   allowed purposes, and an expiry. A child grant delegated from a parent may
   only shrink every one of those — budget, cap, purposes, expiry. Authority
   can never widen as it passes from agent to agent. This is the HIPPE-001 /
   Agent Controls Kit rule, made into an API.
3. **Propose, check, approve.** The agent proposes; it cannot approve its own
   proposal. The gate check is deterministic code — no LLM in the decision.
   Purpose outside the grant, amount over cap, amount over remaining budget,
   expired or revoked grant, killed agent: all denied at the gate.
4. **Collective gate.** Actions at or above $100,000 need collective (DAO)
   approval, per mai's treasury rule. Under that, the owner's word clears.
5. **Unknown state blocks.** If a settlement outcome is unconfirmed, the
   proposal sits in `unknown` and blocks new approvals on that grant until an
   external anchor reconciles it. No blind re-sends.
6. **Duplicate refusal.** Proposals carry an idempotency key; the same key
   returns the same proposal, never a second one.
7. **Signed receipts.** Every registration and approval returns a receipt
   signed by the operator key. Tampering fails verification.
8. **Hash-chained audit.** Every event chains to the one before it. Editing
   history breaks the chain and is detected.
9. **Toll recorded, never collected here.** 1.5% strict per billable approval,
   written to the toll ledger. Collection happens through a verified webhook
   on the money side, not inside API 2.
10. **Kill switch.** Killing an agent denies its pending approvals and blocks
    new grants immediately.

## Endpoints (prototype surface)

| Call | Meaning |
|---|---|
| `register_agent(did, name)` | Agent identity in, signed receipt out |
| `issue_grant(did, budget, cap, purposes, ttl, parent?)` | Scoped authority; child only narrows |
| `revoke_grant(grant_id)` | Authority withdrawn |
| `propose(grant_id, amount, purpose, idempotency_key)` | Agent asks |
| `check(proposal_id)` | Gate verdict with reason |
| `approve(proposal_id, approver, collective?)` | Owner/DAO word, signed receipt out |
| `mark_unknown(proposal_id)` | Settlement unconfirmed; blocks the grant |
| `reconcile(proposal_id, settled)` | External anchor resolves it |
| `kill_agent(did)` | Immediate stop |
| `verify_audit()` / `verify_receipt(r)` | Proof checks anyone can run |

## Built from mai's own pieces

- HIPPE-001 (33/33) — identity and permission foundation.
- Agent Controls Kit v0.3.6 (public, Dec 19) — bounded budgets, purpose
  locks, signed approval, unknown-state blocking.
- The 193-DID set — the naming layer for agents, personas, and systems.
- Treasury rules — $100,000 collective gate, 1.5% toll, 40/30/30 underneath
  in API 1.

## Business shape

The kit is the downloadable reference. API 2 is the service other builders
call: per-check toll recorded, license tiers already priced (Indie $2,400/yr,
Team $12,000/yr, Enterprise $60,000/yr). API 2 revenue does not wait on a bank
door; the door only gates settlement underneath it.

## Honest limits of this prototype

Local only, standard library only, demo HMAC receipts (production signing is
the operator's key, held by mai), in-memory state, no funds, no keys
touched. HTTP surface built Dec 23, 2026 on mai's word (`http_server.py`,
localhost port 8793, 17 routes, operator-token gate on grant/approve/kill/
reconcile/toll calls when `API2_OPERATOR_TOKEN` is set; `test_http.py`
23 checks twice, zero errors, beside the original 31). Persistent store
landed the same day on mai's "Go": state saved to `api2-state.json` after
every POST, operator key persisted at `.api2-operator-key` (600, never
exported), stored audit chain verified on load and tampered state refused.
Juniper registered first: `did:sovereign:metamuse:juniper`. Ed25519
receipts landed Dec 23, 2026 on mai's next "Go": pure-Python RFC 8032
(`ed25519.py`, official test vectors pass), receipts carry `alg`/`pub`
and verify with only the public key (`GET /v1/operator-key`, 18 routes);
forged receipts refused. MCP wrapper landed Dec 23, 2026 on mai's next
"Go" (`mcp_server.py`, 14 tools, stdio JSON-RPC proxying to the HTTP
surface; `test_mcp.py` 11 checks twice, zero errors). README written
with the commercial boundary. Next layer on mai's word: public
deployment behind mai's domain and key.

# API 2 — The Agent API Layer of SOVERYN ARCH

*Design: Johnathon Lewis Vasquez-Berg, December 21, 2026. "We have the
APIs for the bank routes and those are their main systems. What if we
have a whole nother API system for agents. API two."*

API 1 is the bank side: ledger, pockets, settlement routes, every door
somebody else's permission. API 2 is the agent side: identity,
authority, approval, proof. It never holds funds and never settles
money, so it needs no banking charter to exist. Settlement stays
underneath it in API 1.

## What it does

- Every agent registers under a DID; duplicate registration refused.
- Grants name budget, per-action cap, purposes, expiry. A child grant
  may only narrow its parent, never widen it.
- Agents propose; they cannot approve their own proposals. The gate
  check is deterministic code, no model in the decision.
- Actions at or above $100,000 need collective approval.
- An unconfirmed settlement sits in `unknown` and blocks the grant.
  No blind re-sends. Duplicates return the same proposal.
- Every registration and approval returns an Ed25519-signed receipt
  anyone can verify against the operator public key.
- Hash-chained audit, verified on load; tampered state is refused.
- 1.5% toll recorded per billable approval, never collected here.
- Kill switch denies pending approvals and blocks new grants.

## Run it

```sh
python3 http_server.py            # HTTP surface, 127.0.0.1:8793
python3 mcp_server.py             # MCP stdio wrapper for other agents
```

Environment: `API2_HOST`, `API2_PORT`, `API2_STATE` (state file),
`API2_OPERATOR_TOKEN` (gates grant/approve/kill/reconcile/toll calls),
`API2_OPERATOR_KEY` (signing seed; otherwise persisted privately at
`.api2-operator-key`, mode 600), `API2_URL` (MCP proxy target).

Discovery: `GET /` lists every route. Operator public key:
`GET /v1/operator-key`. MCP exposes 14 tools (`api2_register_agent`
through `api2_toll_ledger`) and proxies to the HTTP surface so there
is one state and one audit chain.

## Checks

```sh
python3 test_api2.py   # 31 core checks
python3 test_http.py   # 23 HTTP checks, real socket
python3 test_mcp.py    # 11 MCP checks, real subprocess
```

Standard library only. The Ed25519 module is pure Python, proven
against the RFC 8032 test vectors; production hardening swaps in a
vetted library behind the same functions.

## Commercial boundary

This folder is the working reference. Hosted operation, production
signing and persistence, conformance certification, settlement
operations, support, and future versions beyond a published open core
are commercial, behind a written agreement. License tiers and the
1.5% toll option are in the Agent Controls Kit licensing terms.

Copyright 2026 Johnathon Lewis Vasquez-Berg, SOVERYN ARCH, Tomball, Texas.

# algovoi-rfc9421-a2a

[![PyPI](https://img.shields.io/pypi/v/algovoi-rfc9421-a2a)](https://pypi.org/project/algovoi-rfc9421-a2a/) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

A2A per-message signing adapter binding the AlgoVoi RFC 9421 signer, verifier,
and keyid resolver to the A2A message envelope. Thin glue over three shipped,
hardened primitives; no new cryptography.

- Signs and verifies A2A JSON-RPC requests with RFC 9421 (HTTP Message
  Signatures) + RFC 9530 (Content-Digest) over `application/a2a+json`.
- Resolves the signer `keyid` with the SSRF-guarded `algovoi-rfc9421-keyid`
  resolver (`did:key` / `did:web` / HTTPS).
- Enforces the Sprint A hardening: replay window, single-use nonce, `tag`
  anti cross-protocol reuse, and an algorithm allow-list.

## Layers

This is the per-message signature layer (does this specific request come from
the key holder). It is orthogonal to A2A AgentCard signing (spec 8.4, JWS over
the card document) and composes with it.

## Trust boundary

Verifying a signature proves the request was signed by the holder of the key
that `keyid` resolves to. It does not by itself prove the sender's identity;
that binding is a policy decision the caller owns, normally via the agent's
8.4-signed AgentCard. `verify_a2a_request` therefore requires `expected_keyid`,
an `authorize_keyid` predicate, or an explicit `require_keyid_authorization=False`
opt-out. It will not silently trust an attacker-chosen keyid.

## Install

```
pip install algovoi-rfc9421-a2a
```

Apache-2.0.

## Related

<!-- related:begin -->
Part of the AlgoVoi **identity** category — [browse the identity category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Aidentity).

- [`algovoi-rfc9421-signer`](https://github.com/chopmob-cloud/algovoi-rfc9421-signer): the RFC 9421 signer, in Python and TypeScript
- [`algovoi-rfc9421-verifier`](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier): the RFC 9421 verifier reference, in Python and TypeScript
- [`AlgoVoi-A2A-Task`](https://github.com/chopmob-cloud/AlgoVoi-A2A-Task): content-addressed refs for A2A task delegations
- [`algovoi-a2a-glink`](https://github.com/chopmob-cloud/algovoi-a2a-glink): the gibberlink and A2A reference implementation
- [`algovoi-delegation-ref`](https://github.com/chopmob-cloud/algovoi-delegation-ref): Open, content-addressed delegation references for AlgoVoi Keystone
- [`algovoi-jcs-conformance-vectors`](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors): Conformance vector sets for JCS RFC 8785 canonicalisation across x402, AP2, A2A, MPP receipt anchor sets
- [`algovoi-journey-ref`](https://github.com/chopmob-cloud/algovoi-journey-ref): Open, content-addressed journey references for AlgoVoi Keystone
- [`algovoi-key-credential-binding`](https://github.com/chopmob-cloud/algovoi-key-credential-binding): RFC 9421 key-to-credential binding: reference verifier and conformance vectors (Python + TypeScript)
<!-- related:end -->

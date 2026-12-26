# Payment headers and spending caps in the proxy (`RLC-07`)

## Overview

`nexus-proxy` accepts x402 payment headers and an Agent Passport on its chat routes, checks them, and hands them to
the chosen upstream. A request over its cap stops with HTTP 402 before the upstream sees it. A request without these
headers works as before, so nobody needs a wallet for local or free models.

**The proxy does not verify a payment.** It checks form and limits only. The passport, with the amount already spent,
is the caller's own statement. The cap therefore protects an honest agent from overspending. It does not stop a
dishonest one. The payee must verify the proof, settle it and refuse a second use (`RLC-08`, `RLC-09`).

Code: `crates/nexus-proxy/src/payment.rs`, called from `routes/chat.rs`.

## How it works

Routes: `POST /api/chat`, `POST /api/generate`, `POST /v1/chat/completions`.

| Request header | Value | Meaning |
|---|---|---|
| `x-payment` | JSON object or token, at least 8 bytes | x402 version 1 payment |
| `payment-signature` | JSON object or token, at least 8 bytes | x402 version 2 payment |
| `x-nexus-agent-passport` | JSON, see below | who spends, and the limits |
| `x-nexus-spending-cap` | whole number, millionths of a US dollar | an extra cap; the lower one counts |
| `x-nexus-spend-micro-usd` | whole number, millionths of a US dollar | the charge of this request |

| Passport field | Type | Required | Rule |
|---|---|---|---|
| `agent_id` | text | yes | 1 to 128 characters of `A-Z a-z 0-9 . _ - :` |
| `max_spend_micro_usd` | whole number | yes | the cap |
| `spent_micro_usd` | whole number | no, 0 | spent so far, as stated by the caller |
| `allowed_chains` | list of text | yes | 1 to 32 names |
| `revoked` | true or false | no, false | `true` stops the request |
| `charge_micro_usd` | whole number | no, 0 | must equal `x-nexus-spend-micro-usd` when both are sent |
| `chain` | text | for a charge above 0 | must be in `allowed_chains` |

| Answer header | Value |
|---|---|
| `x-nexus-payment-checked` | `format`: the headers were well formed and within the cap. Not a proof of payment |
| `x-nexus-passport-remaining-micro-usd` | cap minus spent minus this charge |

- **400:** a header that is empty, doubled, longer than 4,096 bytes, malformed, or in conflict with another one; or
  payment headers together with `nexus_inject`.
- **402:** revoked passport, chain missing or not allowed, cap exceeded, sum too large, or a charge without a payment
  or passport header.

## How it is secure

- **Refusal comes first.** Every check runs before the request leaves the proxy (CWE-636, OWASP API4:2023).
- **Header injection:** only one value per header, no control characters, bounded length (CWE-113, CWE-400, CWE-436).
- **A proof goes to one place.** A request with payment headers follows no redirect, because the HTTP library removes
  `Authorization` on the way to another host but not these headers (CWE-601, CWE-522).
- **A proof is sent once.** A stream opened with `nexus_inject` can be cancelled and sent again, so it refuses payment
  headers (CWE-294).
- **Logs:** the values are marked sensitive, so debug output of a request does not print them (CWE-532).
- **No false claim:** the answer header says `format`, never "verified" (CWE-345).
- The proxy holds no wallet key.

## How to use it

```bash
curl http://127.0.0.1:11435/v1/chat/completions \
  -H 'content-type: application/json' \
  -H 'x-payment: EXAMPLE-PROOF-0000' \
  -H 'x-nexus-agent-passport: {"agent_id":"agent-1","max_spend_micro_usd":10000,"allowed_chains":["base"],"chain":"base","charge_micro_usd":1500}' \
  -d '{"model":"llama3.2","messages":[{"role":"user","content":"hi"}]}'
```

The CORS rules of the proxy let the desktop window send and read these headers.

## Dependencies

None added. It uses `axum`, `reqwest`, `serde` and `nexus-tls`, which the proxy already had.

## Limitations and known risks

- No signature, wallet balance or ledger is checked here, and nothing is counted between requests.
- The headers go to whichever upstream serves the model. Send a payment only when that upstream is the payee.
- The values follow the timeout `NEXUS_UPSTREAM_TIMEOUT_SECS` as it was at the first paid request.

## Troubleshooting

- **400:** read the message; it names the header.
- **402 "does not name its chain":** add `chain` to the passport.
- **502 on a paid request only:** the upstream answered with a redirect. Configure its final address.

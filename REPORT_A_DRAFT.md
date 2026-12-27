# Silent Multi-Hop PQC Downgrades: An Empirical Local Sandbox Study (Dec 2026)

> **100% reproducible, zero-external-target benchmark** executed inside GitHub Codespaces (`OpenSSL 3.5.8`, native `ML-KEM` support enabled) on **December 27, 2026**.

## Executive Finding (TL;DR)
Testing three widely deployed reverse proxies in an identical 2-hop TLS 1.3 topology (`Client → Proxy → Nginx Upstream`) revealed **two critical real-world compliance failures**—even when every hop reported `HTTP 200 OK` and `TLSv1.3`:

1. **Silent Hop 2 Downgrade (Envoy `1.32.13`, BoringSSL):** Against the *exact same* `nginx/1.30.9` upstream where `nginx` and `haproxy` both negotiated hybrid post-quantum **`X25519MLKEM768`** (`TLS_AES_256_GCM_SHA384`), **`envoy:v1.32.13` silently fell back to classical `X25519`** (`TLS_AES_128_GCM_SHA256`) with zero warning or error.
2. **Stage 3 Downgrade Exposure (All 3 Proxies):** In baseline TLS 1.2–1.3 configurations, **all three proxies** accepted legacy `TLSv1.2` and classical-only handshakes—leaving downgrade paths open even after hybrid PQC works on the happy path.

*Note on Scope & Fairness:* `envoyproxy/envoy:v1.32-latest` (`1.32.13`) is an older minor branch still common in production deployments, tested alongside current `nginx:stable-alpine` (`1.30.9`) and `haproxy:lts-alpine` (`3.4.10`). This study does not assert that newer Envoy branches share the same behavior—it demonstrates why **version-pinned, hop-by-hop execution verification** is mandatory rather than assuming "TLS 1.3 = PQC ready."

---

## Verified Test Matrix (Dec 27, 2026 — UTC `18:17`)

| Proxy & Exact Version | TLS Stack | Hop 1 (Client → Proxy) | Hop 2 (Proxy → Upstream) | Upstream Cipher | TLS 1.2 Accepted? |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **`nginx/1.30.9`** (`nginx:stable-alpine`) | OpenSSL 3.5+ | `X25519MLKEM768` (`TLSv1.3`) | **`X25519MLKEM768`** (`TLSv1.3`) | `TLS_AES_256_GCM_SHA384` | **Yes (`True`)** |
| **`HAProxy 3.4.10`** (`haproxy:lts-alpine`) | OpenSSL 3.5+ | `X25519MLKEM768` (`TLSv1.3`) | **`X25519MLKEM768`** (`TLSv1.3`) | `TLS_AES_256_GCM_SHA384` | **Yes (`True`)** |
| **`Envoy 1.32.13`** (`envoyproxy/envoy:v1.32-latest`) | BoringSSL | `TLSv1.3` *(group not printed by `-brief`)* | **`X25519` (Downgraded)** | `TLS_AES_128_GCM_SHA256` | **Yes (`True`)** |

**Client environment:** `OpenSSL 3.5.8 25 Aug 2026 (Library: OpenSSL 3.5.8 25 Aug 2026) | ML-KEM support: True`

### Raw Verifiable Upstream Access Log (`pqc-upstream`)
```text
172.18.0.4 "GET / HTTP/1.1" status=200 ssl_protocol=TLSv1.3 ssl_cipher=TLS_AES_256_GCM_SHA384 ssl_curve=X25519MLKEM768
172.18.0.5 "GET / HTTP/1.1" status=200 ssl_protocol=TLSv1.3 ssl_cipher=TLS_AES_128_GCM_SHA256 ssl_curve=X25519
172.18.0.3 "GET / HTTP/1.1" status=200 ssl_protocol=TLSv1.3 ssl_cipher=TLS_AES_256_GCM_SHA384 ssl_curve=X25519MLKEM768
```

### Raw Proxy JSON Echo (`curl -sk https://127.0.0.1:<port>/`)
```json
// Port 8443 (Nginx 1.30.9)
{"hop":"upstream","tls_protocol":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384","group":"X25519MLKEM768"}

// Port 8444 (HAProxy 3.4.10)
{"hop":"upstream","tls_protocol":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384","group":"X25519MLKEM768"}

// Port 8445 (Envoy 1.32.13)
{"hop":"upstream","tls_protocol":"TLSv1.3","cipher":"TLS_AES_128_GCM_SHA256","group":"X25519"}
```

---

## Why This Matters for Procurement & Compliance Teams (2027)
1. **Static CBOM checklists miss this completely:** An inventory spreadsheet showing *"TLS 1.3 enabled + hybrid gateway deployed"* would falsely mark the Envoy `1.32.13` chain green—even though **Hop 2 silently dropped to classical `X25519`**.
2. **Every hop must be verified individually:** Whether complying with **US CNSA 2.0**, **EU Cyber Resilience Act (Dec 2027)**, **UIDAI Circular 12 (Jan 15, 2027)**, or multi-tier aerospace/industrial supplier flowdowns, **"green at the front door" does not guarantee PQC to the backend**.
3. **2027 deadlines vs. 2029 vendor roadmaps:** Even major perimeter security vendors have publicly disclosed PQC roadmaps extending through 2029—making independent execution-based testing critical right now.

## Reproduce It Yourself in 3 Commands (Free in GitHub Codespaces)
```bash
bash scripts/generate_certs.sh
docker compose up -d
python3 harness/run_benchmark.py
```

## Call for Contributors / Technical Co-Authors
Want to test **Envoy 1.33+ / 1.34+**, **Kong**, **Caddy**, **Traefik**, or **hardened Stage 3 configs** that actually block classical fallback? Open a PR or GitHub Issue—let's expand the public matrix together.

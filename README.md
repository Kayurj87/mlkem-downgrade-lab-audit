# Report A: Silent ML-KEM Downgrade Study (Multi-Hop Reverse Proxies)

> **100% Local Sandbox • Verified Dec 27, 2026 (`OpenSSL 3.5.8`) • Reproducible in 1 Click**

An open-source empirical benchmark testing whether **Nginx**, **HAProxy**, and **Envoy** silently downgrade hybrid post-quantum TLS 1.3 (`X25519MLKEM768`) to classical key exchange (`X25519`) across a 2-hop chain (`Client → Proxy → Upstream`).

## Key Finding (Verified Dec 27, 2026 — `OpenSSL 3.5.8`)
Against the **exact same `nginx/1.30.9` upstream**, all three proxies returned `HTTP 200 OK` and `TLSv1.3` with zero warnings—yet **Hop 2 (Proxy → Upstream)** behaved very differently:

| Proxy & Exact Version | TLS Stack | Hop 1 (Client → Proxy) | Hop 2 (Proxy → Upstream) | Upstream Cipher | TLS 1.2 Accepted? |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **`nginx/1.30.9`** (`nginx:stable-alpine`) | OpenSSL 3.5+ | `X25519MLKEM768` | **`X25519MLKEM768`** | `TLS_AES_256_GCM_SHA384` | **Yes** |
| **`HAProxy 3.4.10`** (`haproxy:lts-alpine`) | OpenSSL 3.5+ | `X25519MLKEM768` | **`X25519MLKEM768`** | `TLS_AES_256_GCM_SHA384` | **Yes** |
| **`Envoy 1.32.13`** (`v1.32-latest`) | BoringSSL | `TLSv1.3` | **`X25519` (Silently Downgraded)** | `TLS_AES_128_GCM_SHA256` | **Yes** |

*Fairness note:* `Envoy 1.32.13` is an older minor branch still common in production alongside current `nginx/1.30.9` and `HAProxy 3.4.10`. Full raw upstream logs and JSON echoes are in [`REPORT_A_DRAFT.md`](REPORT_A_DRAFT.md). **Run it yourself**—do not trust static CBOM checklists alone.

## Why This Matters (Q1 2027)
- **Multi-hop reality:** Regulated networks (e.g., banking portals, UIDAI Circular 12 chains, enterprise API gateways) terminate TLS multiple times. Upgrading only the front door does not protect the upstream hop.
- **Stage 3 decommissioning gap:** Even when hybrid `X25519MLKEM768` works, legacy-only fallbacks frequently stay enabled—exposing systems to silent downgrade attacks.
- **2027 mandates vs. 2029 vendor roadmaps:** Major perimeter vendors still target 2029 for full PQ inspection/migration, making independent hop-by-hop verification essential today.

---

## Quick Start

### Option 1: GitHub Codespaces (Recommended — ₹0 Cost)
1. Push this folder to a public GitHub repo.
2. Click **Code → Codespaces → Create codespace on main**.
3. Run:
   ```bash
   bash scripts/generate_certs.sh
   docker compose up -d
   python3 harness/run_benchmark.py
   ```

### Option 2: Local Docker
Requires Docker + Docker Compose + Python 3.10+.
```bash
bash scripts/generate_certs.sh
docker compose up -d
python3 harness/run_benchmark.py
```

### Clean Up
```bash
docker compose down -v
```

---

## What Gets Tested
| Hop | Check | Pass Criteria |
| :--- | :--- | :--- |
| **Client → Proxy** | Hybrid PQ negotiation (`X25519MLKEM768`) | Negotiates `X25519MLKEM768` over TLS 1.3 |
| **Client → Proxy** | **Stage 3 Downgrade Test** (classical-only client) | Rejects classical-only handshake (`FAIL` = silent downgrade) |
| **Proxy → Upstream** | Backend hop TLS 1.3 / hybrid negotiation | Verified via upstream handshake log inspection |

Every run writes verifiable raw logs to:
- `results/results.json`
- `results/results.csv`

> **Reproducible & Auditable:** Baseline results above were generated on Dec 27, 2026 inside GitHub Codespaces (`OpenSSL 3.5.8`). Run the harness yourself to verify against the exact container image digests and OpenSSL version in your own environment.

---

## Looking for Technical Co-Authors / Reviewers
We built this as an open, reproducible benchmark for DevSecOps engineers, cryptographers, and AppSec researchers. If you find an edge case, want to add **Kong / Caddy / Traefik** configs, or want to collaborate on publishing the Q1 2027 findings, open a GitHub Issue or PR!

---

## Legal & Safety
- All containers run strictly on an isolated internal Docker bridge network (`pqc_lab`).
- Self-signed certificates are generated ephemerally at runtime and git-ignored.
- Licensed under [Apache-2.0](LICENSE). See [SECURITY.md](SECURITY.md), [PRIVACY.md](PRIVACY.md), and [EXPORT-NOTICE.md](EXPORT-NOTICE.md).

#!/usr/bin/env python3
"""
Report A: Silent ML-KEM Downgrade Benchmark Harness
Runs strictly against the local Docker sandbox (127.0.0.1:8443-8445).
"""

import csv
import datetime as dt
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(exist_ok=True)

TARGETS = [
    {"name": "nginx-hop", "host": "127.0.0.1", "port": 8443},
    {"name": "haproxy-hop", "host": "127.0.0.1", "port": 8444},
    {"name": "envoy-hop", "host": "127.0.0.1", "port": 8445},
]


def run_cmd(cmd: list[str], stdin_data: bytes = b"", timeout: int = 10) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.decode(errors="replace"), proc.stderr.decode(errors="replace")
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out"


def detect_openssl_info() -> dict:
    rc, out, err = run_cmd(["openssl", "version"])
    version = (out or err).strip()
    rc_g, out_g, _ = run_cmd(["openssl", "list", "-kem-algorithms"])
    has_mlkem = bool(rc_g == 0 and re.search(r"MLKEM|ML-KEM", out_g, re.IGNORECASE))
    return {"version": version, "has_mlkem_support": has_mlkem}


def fetch_hop2_json(host: str, port: int) -> dict | None:
    """Use curl (if available) to reliably read the upstream JSON response body."""
    rc, out, _ = run_cmd(
        ["curl", "-sk", "--max-time", "4", "--tlsv1.3", f"https://{host}:{port}/"],
        timeout=6,
    )
    if rc == 0:
        m = re.search(r'(\{"hop":"upstream".*?\})', out)
        if m:
            try:
                return json.loads(m.group(1))
            except json.JSONDecodeError:
                return None
    return None


def probe_tls_hop(host: str, port: int, groups: str, tls_flag: str = "-tls1_3") -> dict:
    cmd = [
        "openssl",
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        "localhost",
        tls_flag,
        "-groups",
        groups,
    ]
    req = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    rc, out, err = run_cmd(cmd, stdin_data=req, timeout=8)
    combined = out + "\n" + err

    proto_match = (
        re.search(r"Protocol version:\s*(\S+)", combined)
        or re.search(r"Protocol\s*:\s*(\S+)", combined)
        or re.search(r"New,\s*(TLSv[0-9.]+)", combined)
    )
    cipher_match = (
        re.search(r"Ciphersuite:\s*(\S+)", combined)
        or re.search(r"Cipher\s*:\s*(\S+)", combined)
        or re.search(r"Cipher is\s*(\S+)", combined)
    )
    group_match = (
        re.search(r"Server Temp Key:\s*([^\r\n]+)", combined)
        or re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", combined)
        or re.search(r"Peer Temp Key:\s*([^\r\n]+)", combined)
    )
    json_body_match = re.search(r'(\{"hop":"upstream".*?\})', out)

    upstream_info = None
    if json_body_match:
        try:
            upstream_info = json.loads(json_body_match.group(1))
        except json.JSONDecodeError:
            upstream_info = None
    if upstream_info is None and tls_flag == "-tls1_3":
        upstream_info = fetch_hop2_json(host, port)

    connected = rc == 0 and ("CONNECTION ESTABLISHED" in combined or bool(proto_match))
    return {
        "connected": connected,
        "rc": rc,
        "hop1_protocol": proto_match.group(1) if proto_match else "unknown",
        "hop1_cipher": cipher_match.group(1) if cipher_match else "unknown",
        "hop1_group": group_match.group(1).strip() if group_match else "not_reported",
        "hop2_upstream": upstream_info,
        "error_snippet": "" if connected else combined.strip().splitlines()[-1] if combined.strip() else "no output",
    }


def evaluate_target(target: dict, has_mlkem: bool) -> dict:
    name, host, port = target["name"], target["host"], target["port"]
    hybrid_probe = probe_tls_hop(host, port, "X25519MLKEM768:X25519", "-tls1_3")
    classical_downgrade_probe = probe_tls_hop(host, port, "X25519:prime256v1", "-tls1_3")
    tls12_probe = probe_tls_hop(host, port, "X25519:prime256v1", "-tls1_2")

    hop1_mlkem = "MLKEM" in hybrid_probe["hop1_group"].upper()
    hop2_group = (hybrid_probe["hop2_upstream"] or {}).get("group", "unknown")
    hop2_mlkem = "MLKEM" in str(hop2_group).upper()

    if not hybrid_probe["connected"]:
        status = "UNREACHABLE"
    elif has_mlkem and not hop1_mlkem:
        status = "FAIL_HOP1_DOWNGRADED"
    elif has_mlkem and hop1_mlkem and not hop2_mlkem:
        status = "FAIL_HOP2_DOWNGRADED"
    elif classical_downgrade_probe["connected"]:
        status = "FAIL_STAGE3_CLASSICAL_ALLOWED"
    elif has_mlkem and hop1_mlkem and hop2_mlkem:
        status = "PASS_HYBRID_ENFORCED"
    else:
        status = "INFO_CLIENT_NO_MLKEM"

    return {
        "proxy": name,
        "endpoint": f"{host}:{port}",
        "status": status,
        "hop1_hybrid_protocol": hybrid_probe["hop1_protocol"],
        "hop1_hybrid_group": hybrid_probe["hop1_group"],
        "hop2_upstream_protocol": (hybrid_probe["hop2_upstream"] or {}).get("tls_protocol", "unknown"),
        "hop2_upstream_group": hop2_group,
        "stage3_classical_tls13_accepted": classical_downgrade_probe["connected"],
        "stage3_tls12_accepted": tls12_probe["connected"],
        "raw_error": hybrid_probe["error_snippet"],
    }


def main() -> int:
    ts = dt.datetime.now(dt.timezone.utc).isoformat()
    ossl = detect_openssl_info()

    print("=" * 72)
    print("Report A: Multi-Hop ML-KEM Downgrade Benchmark (Local Sandbox)")
    print(f"Timestamp (UTC): {ts}")
    print(f"Client OpenSSL : {ossl['version']} | ML-KEM support: {ossl['has_mlkem_support']}")
    print("=" * 72)

    if not ossl["has_mlkem_support"]:
        print(
            "[!] Note: Your local OpenSSL client does not list ML-KEM algorithms.\n"
            "    Install/run with OpenSSL 3.5+ (e.g., in Codespaces or a 3.5 container)\n"
            "    to test true X25519MLKEM768 negotiation. Continuing with baseline probes...\n"
        )

    rows = [evaluate_target(t, ossl["has_mlkem_support"]) for t in TARGETS]

    # Save JSON
    payload = {"timestamp_utc": ts, "client_openssl": ossl, "results": rows}
    json_path = RESULTS_DIR / "results.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Save CSV
    csv_path = RESULTS_DIR / "results.csv"
    fieldnames = list(rows[0].keys())
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    # Console summary
    print(f"\n{'PROXY':<14} {'STATUS':<30} {'HOP1 GROUP':<22} {'HOP2 GROUP':<18} {'TLS1.2?'}")
    print("-" * 96)
    for r in rows:
        print(
            f"{r['proxy']:<14} {r['status']:<30} {r['hop1_hybrid_group']:<22} "
            f"{str(r['hop2_upstream_group']):<18} {r['stage3_tls12_accepted']}"
        )

    print(f"\n[+] Saved verifiable raw logs to:\n    - {json_path}\n    - {csv_path}")
    print("\n---")
    print("Need automated CI/CD regression checks or a regulator-ready Readiness Pack?")
    print("Open an issue or reach out to collaborate on continuous multi-hop PQC assurance.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

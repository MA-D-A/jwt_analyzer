#!/usr/bin/env python3
"""JWT analyzer CLI.

  python3 cli.py parse   <token>                     # decode, no opinion
  python3 cli.py analyze <token>                     # decode + claims
  python3 cli.py verify  <token> --key <secret>
  python3 cli.py verify  <token> --key-file pub.pem
  python3 cli.py probe   <token> [--key-file pub.pem] [--wordlist words.txt]
  python3 cli.py demo                                # everything, sample by sample

A <token> can also be a file path or '-' for stdin.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import analyzer
import probes
import verify as verify_mod

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"


def _color(enabled: bool):
    def c(text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if enabled else text
    return c


SEVERITY_COLOR = {
    "critical": RED,
    "high": YELLOW,
    "medium": BLUE,
    "low": CYAN,
    "info": DIM,
}
STATUS_COLOR = {
    "ok": GREEN,
    "info": CYAN,
    "expired": RED,
    "not-yet-valid": YELLOW,
    "future": YELLOW,
    "missing": MAGENTA,
    "malformed": RED,
}


# --------------------------------------------------------------------------
# input
# --------------------------------------------------------------------------

def resolve_token(value: str) -> str:
    if value == "-":
        return sys.stdin.read().strip()
    path = Path(value)
    if path.is_file():
        return path.read_text().strip()
    return value.strip()


# --------------------------------------------------------------------------
# output helpers
# --------------------------------------------------------------------------

def print_json(data) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


def show_parse(parsed: analyzer.ParsedJWT, color: bool) -> None:
    c = _color(color)
    print(c("── SEGMENT ─────────────────────────────────────────", DIM))
    print(f"{c('Header  (b64url)', BOLD)}: {parsed.header_b64}")
    print(f"{c('Header  (json)  ', BOLD)}: {json.dumps(parsed.header, ensure_ascii=False)}")
    print(f"{c('Payload (b64url)', BOLD)}: {parsed.payload_b64}")
    print(f"{c('Payload (json)  ', BOLD)}: {json.dumps(parsed.payload, ensure_ascii=False, indent=2)}")
    print()
    print(c("── SIGNATURE ───────────────────────────────────────", DIM))
    print(f"{c('Signature (b64url)', BOLD)}: {parsed.signature_b64 or '(kosong)'}")
    print(f"{c('Signature (hex)   ', BOLD)}: {parsed.signature.hex() or '(kosong)'}")
    print(f"{c('Signature length  ', BOLD)}: {len(parsed.signature)} byte")
    print(f"{c('alg               ', BOLD)}: {parsed.alg}")
    if parsed.kid:
        print(f"{c('kid               ', BOLD)}: {parsed.kid!r}")
    print()
    print(c("── SIGNING INPUT ───────────────────────────────────", DIM))
    print(parsed.signing_input.decode())
    print()
    print(c("Tanda tangan dihitung atas byte di atas — header DAN payload, "
            "dalam bentuk base64url, bukan JSON-nya.", DIM))


def show_claims(parsed: analyzer.ParsedJWT, color: bool, skew: int) -> None:
    c = _color(color)
    checks = analyzer.evaluate_claims(parsed.payload, skew=skew)
    print(c("── CLAIMS ──────────────────────────────────────────", DIM))
    print(f"{'claim':<6} {'status':<14} {'nilai':<28} keterangan")
    print("-" * 90)
    for chk in checks:
        status = chk.status
        scol = STATUS_COLOR.get(status, "")
        value = "" if chk.value is None else str(chk.value)
        if len(value) > 26:
            value = value[:23] + "..."
        print(f"{chk.name:<6} {c(f'{status:<14}', scol)} {value:<28} {chk.detail}")
    if any(c2.status in ("expired", "not-yet-valid", "missing") for c2 in checks):
        print()
        print(c("catatan: exp/nbf adalah klaim yang HARUS diperiksa server. "
                "alat ini hanya melaporkan posisinya terhadap jam sekarang.", YELLOW))


def show_verify(result: verify_mod.VerifyResult, color: bool) -> None:
    c = _color(color)
    mark = c("VALID  ", GREEN) if result.ok else c("INVALID", RED)
    print(f"[{mark}] alg={result.alg:<7} method={result.method:<14} {result.detail}")


def show_findings(findings: list[probes.Finding], color: bool) -> None:
    c = _color(color)
    if not findings:
        print(c("tidak ada temuan", DIM))
        return
    for f in findings:
        scol = SEVERITY_COLOR.get(f.severity, "")
        print()
        print(f"{c('[' + f.severity.upper() + ']', scol)} {c(f.title, BOLD)}  {c('(' + f.probe + ')', DIM)}")
        print(f"  detail : {f.detail}")
        if f.evidence:
            print(f"  bukti  : {f.evidence}")
        print(f"  kenapa : {f.why}")


# --------------------------------------------------------------------------
# subcommands
# --------------------------------------------------------------------------

def cmd_parse(args) -> int:
    parsed = analyzer.parse(resolve_token(args.token))
    if args.json:
        print_json({
            "header": parsed.header,
            "payload": parsed.payload,
            "signature_b64": parsed.signature_b64,
            "signature_hex": parsed.signature.hex(),
            "signing_input": parsed.signing_input.decode(),
        })
    else:
        show_parse(parsed, args.color)
    return 0


def cmd_analyze(args) -> int:
    parsed = analyzer.parse(resolve_token(args.token))
    if args.json:
        print_json({
            "header": parsed.header,
            "payload": parsed.payload,
            "signing_input": parsed.signing_input.decode(),
            "claims": [
                {"name": c.name, "present": c.present, "value": c.value,
                 "status": c.status, "detail": c.detail}
                for c in analyzer.evaluate_claims(parsed.payload, skew=args.skew)
            ],
        })
    else:
        show_parse(parsed, args.color)
        print()
        show_claims(parsed, args.color, args.skew)
    return 0


def cmd_verify(args) -> int:
    parsed = analyzer.parse(resolve_token(args.token))
    result = verify_mod.verify(parsed, secret=args.key, public_key=args.key_file)
    if args.json:
        print_json({"ok": result.ok, "alg": result.alg, "method": result.method, "detail": result.detail})
    else:
        show_verify(result, args.color)
    return 0 if result.ok else 1


def cmd_probe(args) -> int:
    parsed = analyzer.parse(resolve_token(args.token))
    findings = probes.run_all(parsed, public_key=args.key_file, wordlist=args.wordlist)
    if args.json:
        print_json([f.__dict__ for f in findings])
    else:
        show_findings(findings, args.color)
    worst = findings[0].severity if findings else "none"
    return 2 if worst in ("critical", "high") else 0


def cmd_demo(args) -> int:
    samples = Path(__file__).resolve().parent / "samples"
    if not samples.is_dir():
        print("samples/ tidak ada — jalankan dulu: python3 make_tokens.py", file=sys.stderr)
        return 1

    order = [
        ("hs256_valid", None, "my-256-bit-secret-for-testing"),
        ("hs256_expired", None, "my-256-bit-secret-for-testing"),
        ("hs256_nbf_future", None, "my-256-bit-secret-for-testing"),
        ("hs256_no_exp", None, "my-256-bit-secret-for-testing"),
        ("hs256_weak", None, "my-256-bit-secret-for-testing"),
        ("alg_none", None, None),
        ("rs256_valid", samples / "keys" / "rsa_public.pem", None),
        ("es256_valid", samples / "keys" / "ec_public.pem", None),
        ("kid_traversal", None, "my-256-bit-secret-for-testing"),
        ("kid_sqli", None, "my-256-bit-secret-for-testing"),
    ]

    for name, pub, secret in order:
        path = samples / f"{name}.txt"
        if not path.is_file():
            continue
        token = path.read_text().strip()
        print()
        print("═" * 70)
        print(f"  {name}")
        print("═" * 70)
        parsed = analyzer.parse(token)
        show_parse(parsed, args.color)
        print()
        show_claims(parsed, args.color, skew=60)
        print()
        print(_color(args.color)("── VERIFY ──────────────────────────────────────────", DIM))
        result = verify_mod.verify(
            parsed,
            secret=secret,
            public_key=pub if pub else (samples / "keys" / "rsa_public.pem"),
        )
        show_verify(result, args.color)
        print()
        print(_color(args.color)("── PROBE ───────────────────────────────────────────", DIM))
        findings = probes.run_all(
            parsed,
            public_key=pub if pub else None,
        )
        show_findings(findings, args.color)
    print()
    print("═" * 70)
    print("selesai.")
    return 0


# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="jwt-analyzer",
        description="Bedah JWT: decode, cek klaim, verifikasi signature, dan probe celah.",
    )
    ap.add_argument("--json", action="store_true", help="output JSON")
    ap.add_argument("--no-color", dest="color", action="store_false", default=True)
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("parse", help="decode header/payload + tampilkan signing input")
    p.add_argument("token")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p.add_argument("--no-color", dest="color", action="store_false", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_parse)

    a = sub.add_parser("analyze", help="parse + evaluasi klaim terhadap jam")
    a.add_argument("token")
    a.add_argument("--skew", type=int, default=60, help="toleransi selisih jam (detik)")
    a.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    a.add_argument("--no-color", dest="color", action="store_false", default=argparse.SUPPRESS)
    a.set_defaults(func=cmd_analyze)

    v = sub.add_parser("verify", help="verifikasi signature")
    v.add_argument("token")
    v.add_argument("--key", help="secret untuk HS256/384/512")
    v.add_argument("--key-file", help="file PEM public key untuk RS/PS/ES")
    v.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    v.add_argument("--no-color", dest="color", action="store_false", default=argparse.SUPPRESS)
    v.set_defaults(func=cmd_verify)

    pr = sub.add_parser("probe", help="cari celah pada token")
    pr.add_argument("token")
    pr.add_argument("--key-file", help="public key (untuk probe algorithm confusion)")
    pr.add_argument("--wordlist", help="file wordlist untuk weak-HMAC")
    pr.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    pr.add_argument("--no-color", dest="color", action="store_false", default=argparse.SUPPRESS)
    pr.set_defaults(func=cmd_probe)

    d = sub.add_parser("demo", help="jalankan semua sample")
    d.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    d.add_argument("--no-color", dest="color", action="store_false", default=argparse.SUPPRESS)
    d.set_defaults(func=cmd_demo)

    return ap


def main() -> int:
    ap = build_parser()
    args = ap.parse_args()
    args.color = getattr(args, "color", True) and sys.stdout.isatty()
    try:
        return args.func(args)
    except analyzer.JWTError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

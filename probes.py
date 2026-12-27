"""Attack-surface probes.

Not a exploit tool: each probe reports whether a *server* handling this token
could be tricked, and why. Every finding carries the reasoning, because that is
the point of this tool.

Probes:
  alg_none        header says alg:none and the signature is empty
  alg_confusion   HS* alg + a public key given -> can we HMAC-sign with that key?
  kid_injection   kid carries a traversal path, SQL fragment or file:// URI
  weak_hmac       the HMAC secret is in the wordlist (offline brute)
  no_expiry       the payload has no exp claim
  jwk_jku         header embeds its own key material (trust confusion)
  claim_type      numeric claims sent as strings, which some parsers coerce
"""
from __future__ import annotations

import hmac
import re
from dataclasses import dataclass
from pathlib import Path

import analyzer
import verify as verify_mod

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    probe: str
    severity: str        # critical | high | medium | low | info
    title: str
    detail: str
    why: str             # the reasoning: what goes wrong on the server side
    evidence: str = ""


# --------------------------------------------------------------------------
# probes
# --------------------------------------------------------------------------

def probe_alg_none(parsed: analyzer.ParsedJWT) -> list[Finding]:
    alg = parsed.alg.lower()
    if alg == "none":
        return [Finding(
            probe="alg_none",
            severity="critical",
            title="token tidak ditandatangani (alg none)",
            detail=f"header.alg = {parsed.alg!r}, panjang signature = {len(parsed.signature)} byte",
            why=(
                "RFC 7518 mendefinisikan alg=none sebagai 'tanpa perlindungan integritas'. "
                "Library lama atau yang salah konfigurasi menerima ini dan melewatkan "
                "verifikasi signature sepenuhnya. Siapa pun bisa menulis payload apa pun "
                "dan server akan mempercayainya."
            ),
            evidence="header=" + str(parsed.header),
        )]
    if alg == "<missing>":
        return [Finding(
            probe="alg_none",
            severity="high",
            title="header tanpa alg",
            detail="header tidak punya field 'alg' sama sekali",
            why=(
                "Spesifikasi mewajibkan alg ada. Kalau server punya default (mis. none, "
                "atau algoritma pertama di daftar), token ini bisa diproses dengan "
                "algoritma yang tidak diinginkan."
            ),
            evidence="header=" + str(parsed.header),
        )]
    if parsed.signature == b"":
        return [Finding(
            probe="alg_none",
            severity="high",
            title="signature kosong padahal alg menyebut algoritma",
            detail=f"header.alg = {parsed.alg!r} tapi signature 0 byte",
            why=(
                "Inkonsisten: alg menuntut tanda tangan, tapi tidak ada. Server yang "
                "hanya memeriksa 'kalau signature ada, verifikasi' akan melewatkan "
                "pemeriksaan ini sepenuhnya."
            ),
            evidence="header=" + str(parsed.header),
        )]
    return []


def probe_alg_confusion(
    parsed: analyzer.ParsedJWT,
    public_key: str | Path | None,
) -> list[Finding]:
    """HS* token + the server's public key as the HMAC secret."""
    if public_key is None:
        return []
    alg = parsed.alg.upper()
    if alg not in verify_mod.HMAC_ALGS and alg not in verify_mod.RSA_ALGS:
        return []

    key_text = Path(public_key).read_text() if Path(public_key).is_file() else str(public_key)
    candidates = {
        "PEM utuh": key_text.encode("utf-8"),
        "PEM tanpa newline akhir": key_text.rstrip("\n").encode("utf-8"),
        "baris dalam saja": "\n".join(key_text.strip().splitlines()[1:-1]).encode("utf-8"),
    }

    matches: list[str] = []
    for label, secret_bytes in candidates.items():
        result = verify_mod.verify_hmac(parsed, secret_bytes)
        if result.ok:
            matches.append(label)

    if not matches:
        return []

    return [Finding(
        probe="alg_confusion",
        severity="critical",
        title="algorithm confusion: token HS* valid dengan public key sebagai secret",
        detail=(
            f"token memakai {alg} (HMAC) dan signature-nya cocok bila public key "
            f"dipakai sebagai secret HMAC ({', '.join(matches)})"
        ),
        why=(
            "Ini terjadi kalau server memilih metode verifikasi dari header.alg "
            "milik token, bukan dari konfigurasi. Public key RSA memang publik "
            "(bisa diambil dari JWKS). Penyerang menukar alg dari RS256 ke HS256, "
            "lalu menandatangani dengan public key itu -> server menganggapnya sah."
        ),
        evidence=f"cocok: {', '.join(matches)}",
    )]


_KID_PATTERNS = [
    ("path traversal", re.compile(r"(\.\.[/\\]|[/\\]\.\.|^\.\.)")),
    ("absolute path", re.compile(r"^(/|[A-Za-z]:[/\\])")),
    ("SQL fragment", re.compile(r"('|\s--|\bOR\b\s+1\s*=\s*1|\bUNION\b|\bSELECT\b)", re.I)),
    ("file URI", re.compile(r"^file://", re.I)),
    ("null byte", re.compile(r"%00|\x00")),
    ("command injection", re.compile(r"[;|`$()]|\$\(")),
]


def probe_kid(parsed: analyzer.ParsedJWT) -> list[Finding]:
    kid = parsed.kid
    if kid is None:
        return []
    hits = [label for label, rx in _KID_PATTERNS if rx.search(kid)]
    if not hits:
        return []
    return [Finding(
        probe="kid_injection",
        severity="high",
        title="header.kid berbahaya",
        detail=f"kid = {kid!r} -> cocok dengan: {', '.join(hits)}",
        why=(
            "kid (key id) dipakai server untuk *menunjuk* kunci mana yang harus "
            "dipakai: sering dari filesystem (`/keys/<kid>.pem`) atau query DB "
            "(`... WHERE kid='<kid>'`). Kalau isinya tidak disanitasi: traversal "
            "bisa membaca file lain sebagai kunci (mis. /dev/null -> HMAC dengan "
            "string kosong), dan SQL fragment bisa memilih kunci yang penyerang "
            "tahu."
        ),
        evidence=f"kid={kid!r}",
    )]


_DEFAULT_WORDS = [
    "secret", "secretkey", "secret-key", "jwt", "jwtsecret", "jwt-secret",
    "changeme", "password", "123456", "admin", "key", "supersecret",
    "your-256-bit-secret", "my-secret-key", "qwerty", "letmein",
]


def probe_weak_hmac(
    parsed: analyzer.ParsedJWT,
    wordlist: str | Path | None = None,
) -> list[Finding]:
    alg = parsed.alg.upper()
    if alg not in verify_mod.HMAC_ALGS:
        return []

    words = list(_DEFAULT_WORDS)
    source = "daftar bawaan"
    if wordlist is not None:
        path = Path(wordlist)
        if not path.is_file():
            return [Finding(
                probe="weak_hmac", severity="info",
                title="wordlist tidak ditemukan",
                detail=f"{path} tidak ada", why="probe weak-HMAC dilewati",
            )]
        words = [
            line.strip() for line in path.read_text(errors="replace").splitlines()
            if line.strip() and not line.startswith("#")
        ]
        source = str(path)

    for word in words:
        if verify_mod.verify_hmac(parsed, word).ok:
            return [Finding(
                probe="weak_hmac",
                severity="critical",
                title=f"HMAC secret lemah: {word!r}",
                detail=f"ketemu di {source}; signature cocok",
                why=(
                    "HMAC itu cepat dan tidak ada rate limit kalau dilakukan offline. "
                    "Penyerang cukup menebak ribuan secret < 1 detik di GPU. Kalau "
                    "ketemu, dia bisa bikin token apa pun lengkap dengan exp yang "
                    "valid."
                ),
                evidence=f"secret={word!r}",
            )]
    return [Finding(
        probe="weak_hmac", severity="info",
        title="secret tidak ada di wordlist",
        detail=f"{len(words)} kandidat dicoba dari {source}, tidak ada yang cocok",
        why="bukan jaminan aman: wordlist kecil, secret bagus memang tidak muncul",
    )]


def probe_no_expiry(parsed: analyzer.ParsedJWT) -> list[Finding]:
    if "exp" in parsed.payload:
        return []
    return [Finding(
        probe="no_expiry",
        severity="medium",
        title="payload tanpa exp",
        detail="klaim exp tidak ada di payload",
        why=(
            "Tanpa exp, token berlaku sampai kuncinya diganti. Kalau token itu "
            "bocor (log, referrer, XSS), penyerang punya akses permanen. Satu-"
            "satunya batas adalah masa hidup kunci signing."
        ),
    )]


def probe_jwk_jku(parsed: analyzer.ParsedJWT) -> list[Finding]:
    present = [k for k in ("jwk", "jku", "x5u", "x5c") if k in parsed.header]
    if not present:
        return []
    return [Finding(
        probe="jwk_jku",
        severity="critical",
        title="token membawa material kunci sendiri",
        detail=f"header berisi: {', '.join(present)}",
        why=(
            "jku/x5u menunjuk URL yang menyediakan kunci; jwk menyematkan kuncinya "
            "langsung. Kalau server memercayai header ini, penyerang cukup "
            "menaruh public key-nya sendiri di URL lalu menandatangani token "
            "dengan private key-nya. Server memverifikasi terhadap kunci milik "
            "penyerang -> sah."
        ),
    )]


def probe_claim_types(parsed: analyzer.ParsedJWT) -> list[Finding]:
    bad = []
    for name in ("exp", "nbf", "iat"):
        value = parsed.payload.get(name)
        if value is not None and not isinstance(value, (int, float)) or isinstance(value, bool):
            bad.append(f"{name}={value!r}")
    if not bad:
        return []
    return [Finding(
        probe="claim_type",
        severity="low",
        title="klaim numerik dikirim sebagai non-number",
        detail=", ".join(bad),
        why=(
            "Beberapa parser menerima string dan mengonversinya sendiri, sebagian "
            "menolak. Selisih ini bisa jadi celah: ada parser yang membandingkan "
            "string '9999999999' > angka 1700000000 dan membebaskan token yang "
            "seharusnya expired."
        ),
    )]


# --------------------------------------------------------------------------
# runner
# --------------------------------------------------------------------------

def run_all(
    parsed: analyzer.ParsedJWT,
    public_key: str | Path | None = None,
    wordlist: str | Path | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    findings += probe_alg_none(parsed)
    findings += probe_alg_confusion(parsed, public_key)
    findings += probe_kid(parsed)
    findings += probe_weak_hmac(parsed, wordlist)
    findings += probe_no_expiry(parsed)
    findings += probe_jwk_jku(parsed)
    findings += probe_claim_types(parsed)
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    return findings

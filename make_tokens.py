"""Generate test tokens for every case the analyzer knows about.

Writes into ./samples:
  hs256_valid.txt        HS256, valid, exp in 1h
  hs256_expired.txt      HS256, exp 10 minutes ago
  hs256_nbf_future.txt   HS256, nbf 10 minutes in the future
  hs256_no_exp.txt       HS256, no exp claim at all
  hs256_weak.txt         HS256 signed with "secret" (for the weak-secret probe)
  alg_none.txt           alg: none, empty signature
  rs256_valid.txt        RS256, valid
  es256_valid.txt        ES256, valid
  kid_traversal.txt      HS256 with kid="../../../../dev/null"
  kid_sqli.txt           HS256 with kid="' OR 1=1 --"
  keys/: rsa_private.pem, rsa_public.pem, ec_private.pem, ec_public.pem

Run:  python3 make_tokens.py [--secret <hmac secret>] [--weak-secret <secret>]
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import analyzer

SAMPLES = Path(__file__).resolve().parent / "samples"
KEYS = SAMPLES / "keys"


def _signing_input(header: dict, payload: dict) -> tuple[str, str, bytes]:
    h = analyzer.b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = analyzer.b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    return h, p, f"{h}.{p}".encode("ascii")


def sign_hs(header: dict, payload: dict, secret: str) -> str:
    h, p, signing_input = _signing_input(header, payload)
    alg = header["alg"].upper()
    digestmod = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    sig = hmac.new(secret.encode(), signing_input, digestmod).digest()
    return f"{h}.{p}.{analyzer.b64url_encode(sig)}"


def sign_none(header: dict, payload: dict) -> str:
    h, p, _ = _signing_input(header, payload)
    return f"{h}.{p}."


def sign_rs(header: dict, payload: dict, private_key) -> str:
    h, p, signing_input = _signing_input(header, payload)
    alg = header["alg"].upper()
    if alg.startswith("PS"):
        hash_cls = {"PS256": hashes.SHA256, "PS384": hashes.SHA384, "PS512": hashes.SHA512}[alg]
        sig = private_key.sign(
            signing_input,
            padding.PSS(mgf=padding.MGF1(hash_cls()), salt_length=hash_cls().digest_size),
            hash_cls(),
        )
    else:
        hash_cls = {"RS256": hashes.SHA256, "RS384": hashes.SHA384, "RS512": hashes.SHA512}[alg]
        sig = private_key.sign(signing_input, padding.PKCS1v15(), hash_cls())
    return f"{h}.{p}.{analyzer.b64url_encode(sig)}"


def sign_es(header: dict, payload: dict, private_key) -> str:
    h, p, signing_input = _signing_input(header, payload)
    alg = header["alg"].upper()
    hash_cls, part_size = {
        "ES256": (hashes.SHA256, 32),
        "ES384": (hashes.SHA384, 48),
        "ES512": (hashes.SHA512, 66),
    }[alg]
    der = private_key.sign(signing_input, ec.ECDSA(hash_cls()))
    r, s = decode_dss_signature(der)
    raw = r.to_bytes(part_size, "big") + s.to_bytes(part_size, "big")
    return f"{h}.{p}.{analyzer.b64url_encode(raw)}"


def write(name: str, token: str) -> None:
    (SAMPLES / f"{name}.txt").write_text(token + "\n")
    print(f"  {name:<20} {token[:60]}{'...' if len(token) > 60 else ''}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate JWT test tokens")
    ap.add_argument("--secret", default="my-256-bit-secret-for-testing", help="normal HMAC secret")
    ap.add_argument("--weak-secret", default="secret", help="weak HMAC secret")
    args = ap.parse_args()

    SAMPLES.mkdir(parents=True, exist_ok=True)
    KEYS.mkdir(parents=True, exist_ok=True)
    now = int(time.time())

    print("keys:")
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    (KEYS / "rsa_private.pem").write_bytes(
        rsa_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (KEYS / "rsa_public.pem").write_bytes(
        rsa_priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    (KEYS / "ec_private.pem").write_bytes(
        ec_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (KEYS / "ec_public.pem").write_bytes(
        ec_priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    print("  rsa_private.pem / rsa_public.pem / ec_private.pem / ec_public.pem")

    base = {"sub": "12345", "iss": "https://auth.example.test", "aud": "api.example.test"}

    print("tokens:")
    write("hs256_valid", sign_hs(
        {"alg": "HS256", "typ": "JWT"},
        {**base, "iat": now, "exp": now + 3600},
        args.secret,
    ))
    write("hs256_expired", sign_hs(
        {"alg": "HS256", "typ": "JWT"},
        {**base, "iat": now - 7200, "exp": now - 600},
        args.secret,
    ))
    write("hs256_nbf_future", sign_hs(
        {"alg": "HS256", "typ": "JWT"},
        {**base, "iat": now, "nbf": now + 600, "exp": now + 3600},
        args.secret,
    ))
    write("hs256_no_exp", sign_hs(
        {"alg": "HS256", "typ": "JWT"},
        {**base, "iat": now},
        args.secret,
    ))
    write("hs256_weak", sign_hs(
        {"alg": "HS256", "typ": "JWT"},
        {**base, "iat": now, "exp": now + 3600},
        args.weak_secret,
    ))
    write("alg_none", sign_none(
        {"alg": "none", "typ": "JWT"},
        {**base, "iat": now, "exp": now + 3600, "role": "admin"},
    ))
    write("rs256_valid", sign_rs(
        {"alg": "RS256", "typ": "JWT"},
        {**base, "iat": now, "exp": now + 3600},
        rsa_priv,
    ))
    write("es256_valid", sign_es(
        {"alg": "ES256", "typ": "JWT"},
        {**base, "iat": now, "exp": now + 3600},
        ec_priv,
    ))
    write("kid_traversal", sign_hs(
        {"alg": "HS256", "typ": "JWT", "kid": "../../../../dev/null"},
        {**base, "iat": now, "exp": now + 3600},
        args.weak_secret,
    ))
    write("kid_sqli", sign_hs(
        {"alg": "HS256", "typ": "JWT", "kid": "' OR 1=1 --"},
        {**base, "iat": now, "exp": now + 3600},
        args.weak_secret,
    ))
    # the algorithm-confusion case: an HS256 token whose "secret" is the RSA
    # public key. A server that picks its verifier from header.alg and reuses
    # its public key as an HMAC secret accepts this.
    rsa_pub_pem = (KEYS / "rsa_public.pem").read_text()
    write("hs256_confused", sign_hs(
        {"alg": "HS256", "typ": "JWT"},
        {**base, "iat": now, "exp": now + 3600, "role": "admin"},
        rsa_pub_pem,
    ))

    print(f"\nsecret dipakai  : {args.secret}")
    print(f"weak secret     : {args.weak_secret}")
    print(f"sample di       : {SAMPLES}")


if __name__ == "__main__":
    main()

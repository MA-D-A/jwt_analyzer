"""Signature verification without the jwt library.

The three algorithm families and what each one needs to verify:

  HS256/384/512   HMAC-SHA*          one shared secret (symmetric)
  RS256/384/512   RSA PKCS#1 v1.5    a public key (the private key signed)
  PS256/384/512   RSA-PSS            same key, different padding
  ES256/384/512   ECDSA              a public key; JWS stores R||S, NOT DER

One trap worth naming: HMAC does not sign, it *authenticates* with a shared
secret. If a server accepts "alg: HS256" for a token that should be RS256 and
uses its *public* key as the HMAC secret, an attacker knowing that public key
can mint tokens. That is algorithm confusion, and probes.py tests for it.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from analyzer import ParsedJWT, JWTError

HMAC_ALGS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

RSA_ALGS = {
    "RS256": hashes.SHA256,
    "RS384": hashes.SHA384,
    "RS512": hashes.SHA512,
}

RSA_PSS_ALGS = {
    "PS256": hashes.SHA256,
    "PS384": hashes.SHA384,
    "PS512": hashes.SHA512,
}

EC_ALGS = {
    "ES256": (hashes.SHA256, 32),   # curve P-256 -> 32-byte R and S
    "ES384": (hashes.SHA384, 48),   # curve P-384 -> 48 bytes
    "ES512": (hashes.SHA512, 66),   # curve P-521 -> 66 bytes (yes, 521/8 rounds up)
}

SUPPORTED = sorted(HMAC_ALGS) + sorted(RSA_ALGS) + sorted(RSA_PSS_ALGS) + sorted(EC_ALGS)


@dataclass
class VerifyResult:
    ok: bool
    alg: str
    method: str
    detail: str


# --------------------------------------------------------------------------
# HMAC
# --------------------------------------------------------------------------

def hmac_digest(alg: str, secret: bytes, signing_input: bytes) -> bytes:
    """HMAC(secret, signing_input) with the hash the alg names."""
    digestmod = HMAC_ALGS.get(alg.upper())
    if digestmod is None:
        raise JWTError(f"{alg} is not an HMAC algorithm")
    return hmac.new(secret, signing_input, digestmod).digest()


def verify_hmac(parsed: ParsedJWT, secret: str | bytes) -> VerifyResult:
    alg = parsed.alg.upper()
    if alg not in HMAC_ALGS:
        return VerifyResult(False, alg, "HMAC", f"{alg} is not in the HS family")
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    expected = hmac_digest(alg, key, parsed.signing_input)
    # compare_digest and not '==': constant-time, no timing oracle
    ok = hmac.compare_digest(expected, parsed.signature)
    detail = "signature matches" if ok else "signature does NOT match this secret"
    return VerifyResult(ok, alg, "HMAC", detail)


# --------------------------------------------------------------------------
# key loading
# --------------------------------------------------------------------------

def load_public_key(source: str | Path) -> Any:
    """Load a public key from a PEM file path or from a PEM string."""
    text = str(source)
    path = Path(text)
    if path.exists() and path.is_file():
        data = path.read_bytes()
    else:
        data = text.encode("utf-8")

    try:
        return serialization.load_pem_public_key(data)
    except ValueError:
        pass
    # a private key carries the public part too
    try:
        return serialization.load_pem_private_key(data, password=None).public_key()
    except (ValueError, TypeError) as exc:
        raise JWTError(f"could not load a PEM key: {exc}") from exc


# --------------------------------------------------------------------------
# RSA
# --------------------------------------------------------------------------

def verify_rsa(parsed: ParsedJWT, public_key: Any) -> VerifyResult:
    alg = parsed.alg.upper()
    hash_cls = RSA_ALGS.get(alg)
    if hash_cls is None:
        return VerifyResult(False, alg, "RSA", f"{alg} is not in the RS family")
    try:
        public_key.verify(
            parsed.signature, parsed.signing_input, padding.PKCS1v15(), hash_cls()
        )
        return VerifyResult(True, alg, "RSA-PKCS1v15", "signature matches the public key")
    except InvalidSignature:
        return VerifyResult(False, alg, "RSA-PKCS1v15", "signature does NOT match this key")


def verify_rsa_pss(parsed: ParsedJWT, public_key: Any) -> VerifyResult:
    alg = parsed.alg.upper()
    hash_cls = RSA_PSS_ALGS.get(alg)
    if hash_cls is None:
        return VerifyResult(False, alg, "RSA-PSS", f"{alg} is not in the PS family")
    # PSS salt length: the hash length is the safe default and what most JWT libs emit
    salt_len = hash_cls().digest_size
    try:
        public_key.verify(
            parsed.signature,
            parsed.signing_input,
            padding.PSS(mgf=padding.MGF1(hash_cls()), salt_length=salt_len),
            hash_cls(),
        )
        return VerifyResult(True, alg, "RSA-PSS", "signature matches the public key")
    except InvalidSignature:
        return VerifyResult(False, alg, "RSA-PSS", "signature does NOT match this key")


# --------------------------------------------------------------------------
# ECDSA
# --------------------------------------------------------------------------

def _raw_to_der(raw: bytes, part_size: int) -> bytes:
    """JWS stores an ECDSA signature as the fixed-width R||S pair.

    cryptography (like OpenSSL) wants DER: 30 <len> 02 <r> 02 <s>. Same numbers,
    different container.
    """
    if len(raw) != part_size * 2:
        raise JWTError(
            f"ECDSA signature is {len(raw)} bytes, expected {part_size * 2}"
        )
    r = int.from_bytes(raw[:part_size], "big")
    s = int.from_bytes(raw[part_size:], "big")
    return encode_dss_signature(r, s)


def verify_ecdsa(parsed: ParsedJWT, public_key: Any) -> VerifyResult:
    alg = parsed.alg.upper()
    entry = EC_ALGS.get(alg)
    if entry is None:
        return VerifyResult(False, alg, "ECDSA", f"{alg} is not in the ES family")
    hash_cls, part_size = entry
    try:
        der = _raw_to_der(parsed.signature, part_size)
    except JWTError as exc:
        return VerifyResult(False, alg, "ECDSA", str(exc))
    try:
        public_key.verify(der, parsed.signing_input, ec.ECDSA(hash_cls()))
        return VerifyResult(True, alg, "ECDSA", "signature matches the public key")
    except InvalidSignature:
        return VerifyResult(False, alg, "ECDSA", "signature does NOT match this key")


# --------------------------------------------------------------------------
# dispatcher
# --------------------------------------------------------------------------

def verify(
    parsed: ParsedJWT,
    secret: str | bytes | None = None,
    public_key: str | Path | None = None,
) -> VerifyResult:
    """Pick the method from the token's own alg header and verify.

    Note the security point: choosing the method from the token's header is
    exactly what a naive server does, and it is why algorithm confusion works.
    """
    alg = parsed.alg.upper() if parsed.alg != "<missing>" else "<missing>"

    if alg in ("NONE", "<MISSING>"):
        return VerifyResult(
            False, parsed.alg, "none",
            "alg is none/missing: the token is not signed at all",
        )

    if alg in HMAC_ALGS:
        if secret is None:
            if public_key is not None:
                return VerifyResult(
                    False, alg, "HMAC",
                    "alg says HMAC but only a public key was supplied: that is the "
                    "algorithm-confusion setup, run the probe instead",
                )
            return VerifyResult(False, alg, "HMAC", "no secret supplied (use --key)")
        return verify_hmac(parsed, secret)

    if alg in RSA_ALGS or alg in RSA_PSS_ALGS or alg in EC_ALGS:
        if public_key is None:
            return VerifyResult(False, alg, "public-key", "no public key supplied (use --key-file)")
        key = load_public_key(public_key)
        if alg in RSA_ALGS:
            return verify_rsa(parsed, key)
        if alg in RSA_PSS_ALGS:
            return verify_rsa_pss(parsed, key)
        return verify_ecdsa(parsed, key)

    return VerifyResult(False, parsed.alg, "unknown", f"unsupported alg {parsed.alg!r}")

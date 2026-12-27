"""Tests. Run: python3 -m pytest tests/ -q   (or: python3 tests/test_analyzer.py)

There is no pytest dependency required — the file also runs standalone.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import analyzer
import probes
import verify as verify_mod
from make_tokens import sign_es, sign_hs, sign_none, sign_rs


def _tamper_sig(parsed: analyzer.ParsedJWT) -> str:
    """Flip a character of the signature segment."""
    chars = list(parsed.signature_b64)
    chars[0] = "A" if chars[0] != "A" else "B"
    return f"{parsed.header_b64}.{parsed.payload_b64}.{''.join(chars)}"


def _swap_payload(parsed: analyzer.ParsedJWT, new_payload: dict) -> str:
    """Keep the signature, replace the payload with a different, still-valid one."""
    import json
    other = analyzer.b64url_encode(json.dumps(new_payload, separators=(",", ":")).encode())
    return f"{parsed.header_b64}.{other}.{parsed.signature_b64}"


def test_base64url_roundtrip() -> None:
    for value in [b"", b"a", b"ab", b"abc", b"abcd", b"\xff\xfe\xfd"]:
        assert analyzer.b64url_decode(analyzer.b64url_encode(value)) == value


def test_base64url_no_padding_stripped() -> None:
    encoded = analyzer.b64url_encode(b"abc")
    assert "=" not in encoded
    assert analyzer.b64url_decode(encoded) == b"abc"


def test_base64url_rejects_bad_length() -> None:
    try:
        analyzer.b64url_decode("A")
    except analyzer.JWTError:
        return
    raise AssertionError("len % 4 == 1 must be rejected")


def test_parse_splits_and_decodes() -> None:
    import json
    h = analyzer.b64url_encode(json.dumps({"alg": "none"}).encode())
    p = analyzer.b64url_encode(json.dumps({"sub": "1"}).encode())
    parsed = analyzer.parse(f"{h}.{p}.")
    assert parsed.alg == "none"
    assert parsed.payload["sub"] == "1"
    assert parsed.signature == b""


def test_parse_rejects_four_segments() -> None:
    try:
        analyzer.parse("a.b.c.d")
    except analyzer.JWTError as exc:
        assert "3" in str(exc)
        return
    raise AssertionError("4 segments must be rejected")


def test_parse_rejects_jwe() -> None:
    try:
        analyzer.parse("a.b.c.d.e")
    except analyzer.JWTError as exc:
        assert "JWE" in str(exc)
        return
    raise AssertionError("JWE should be reported")


def test_signing_input_is_encoded_segments() -> None:
    token = sign_hs({"alg": "HS256"}, {"sub": "1"}, "s")
    parsed = analyzer.parse(token)
    assert parsed.signing_input == f"{parsed.header_b64}.{parsed.payload_b64}".encode()


def test_hmac_valid_token_verifies() -> None:
    token = sign_hs({"alg": "HS256"}, {"sub": "1"}, "s3cret")
    parsed = analyzer.parse(token)
    assert verify_mod.verify_hmac(parsed, "s3cret").ok
    assert not verify_mod.verify_hmac(parsed, "other").ok


def test_hmac_detects_payload_tamper() -> None:
    token = sign_hs({"alg": "HS256"}, {"sub": "1", "role": "user"}, "s3cret")
    parsed = analyzer.parse(token)
    # attacker grants themselves admin, keeping the original signature
    tampered = analyzer.parse(_swap_payload(parsed, {"sub": "1", "role": "admin"}))
    assert not verify_mod.verify_hmac(tampered, "s3cret").ok


def test_hmac_detects_signature_tamper() -> None:
    token = sign_hs({"alg": "HS256"}, {"sub": "1"}, "s3cret")
    parsed = analyzer.parse(token)
    assert not verify_mod.verify_hmac(analyzer.parse(_tamper_sig(parsed)), "s3cret").ok


def test_hmac_384_512() -> None:
    for alg in ("HS384", "HS512"):
        token = sign_hs({"alg": alg}, {"sub": "1"}, "s")
        parsed = analyzer.parse(token)
        assert verify_mod.verify_hmac(parsed, "s").ok


def test_rsa_verify_and_reject() -> None:
    from cryptography.hazmat.primitives.asymmetric import rsa
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = sign_rs({"alg": "RS256"}, {"sub": "1"}, priv)
    parsed = analyzer.parse(token)
    assert verify_mod.verify_rsa(parsed, priv.public_key()).ok

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert not verify_mod.verify_rsa(parsed, other.public_key()).ok


def test_ecdsa_verify_and_reject() -> None:
    from cryptography.hazmat.primitives.asymmetric import ec
    priv = ec.generate_private_key(ec.SECP256R1())
    token = sign_es({"alg": "ES256"}, {"sub": "1"}, priv)
    parsed = analyzer.parse(token)
    assert verify_mod.verify_ecdsa(parsed, priv.public_key()).ok

    other = ec.generate_private_key(ec.SECP256R1())
    assert not verify_mod.verify_ecdsa(parsed, other.public_key()).ok


def test_ecdsa_signature_is_raw_not_der() -> None:
    from cryptography.hazmat.primitives.asymmetric import ec
    priv = ec.generate_private_key(ec.SECP256R1())
    token = sign_es({"alg": "ES256"}, {"sub": "1"}, priv)
    parsed = analyzer.parse(token)
    # ES256 raw signature: 32 + 32 bytes, never 70-72 like DER
    assert len(parsed.signature) == 64


def test_alg_none_is_never_valid() -> None:
    token = sign_none({"alg": "none"}, {"sub": "1"})
    parsed = analyzer.parse(token)
    result = verify_mod.verify(parsed)
    assert not result.ok and result.method == "none"


def test_dispatch_uses_header_alg() -> None:
    token = sign_hs({"alg": "HS256"}, {"sub": "1"}, "s")
    parsed = analyzer.parse(token)
    assert verify_mod.verify(parsed, secret="s").ok


def test_claims_expired() -> None:
    checks = analyzer.evaluate_claims({"exp": 1000}, now=2000, skew=0)
    exp = next(c for c in checks if c.name == "exp")
    assert exp.status == "expired"


def test_claims_expired_within_skew_is_ok() -> None:
    checks = analyzer.evaluate_claims({"exp": 1000}, now=1030, skew=60)
    exp = next(c for c in checks if c.name == "exp")
    assert exp.status == "ok"


def test_claims_nbf_future() -> None:
    checks = analyzer.evaluate_claims({"nbf": 2000}, now=1000, skew=0)
    nbf = next(c for c in checks if c.name == "nbf")
    assert nbf.status == "not-yet-valid"


def test_claims_iat_future() -> None:
    checks = analyzer.evaluate_claims({"iat": 2000}, now=1000, skew=0)
    iat = next(c for c in checks if c.name == "iat")
    assert iat.status == "future"


def test_claims_missing_exp() -> None:
    checks = analyzer.evaluate_claims({"sub": "1"}, now=1000)
    exp = next(c for c in checks if c.name == "exp")
    assert exp.status == "missing"


def test_claims_string_exp_is_malformed() -> None:
    checks = analyzer.evaluate_claims({"exp": "9999999999"}, now=1000)
    exp = next(c for c in checks if c.name == "exp")
    assert exp.status == "malformed"


def test_probe_alg_none() -> None:
    parsed = analyzer.parse(sign_none({"alg": "none"}, {"sub": "1"}))
    findings = probes.probe_alg_none(parsed)
    assert len(findings) == 1 and findings[0].severity == "critical"


def test_probe_kid_traversal() -> None:
    token = sign_hs({"alg": "HS256", "kid": "../../../../dev/null"}, {"sub": "1"}, "s")
    findings = probes.probe_kid(analyzer.parse(token))
    assert findings and "path traversal" in findings[0].detail


def test_probe_kid_sqli() -> None:
    token = sign_hs({"alg": "HS256", "kid": "' OR 1=1 --"}, {"sub": "1"}, "s")
    findings = probes.probe_kid(analyzer.parse(token))
    assert findings and "SQL" in findings[0].detail


def test_probe_weak_hmac_finds_default_secret() -> None:
    token = sign_hs({"alg": "HS256"}, {"sub": "1"}, "secret")
    findings = probes.probe_weak_hmac(analyzer.parse(token))
    assert findings and findings[0].severity == "critical" and "secret" in findings[0].title


def test_probe_no_expiry() -> None:
    token = sign_hs({"alg": "HS256"}, {"sub": "1"}, "s")
    findings = probes.probe_no_expiry(analyzer.parse(token))
    assert len(findings) == 1 and findings[0].severity == "medium"


def test_probe_jwk() -> None:
    token = sign_hs({"alg": "HS256", "jwk": {"kty": "oct", "k": "x"}}, {"sub": "1"}, "s")
    findings = probes.probe_jwk_jku(analyzer.parse(token))
    assert len(findings) == 1 and findings[0].severity == "critical"


def test_probe_claim_type() -> None:
    token = sign_hs({"alg": "HS256"}, {"exp": "9999999999"}, "s")
    findings = probes.probe_claim_types(analyzer.parse(token))
    assert len(findings) == 1


def test_probe_alg_confusion() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    token = sign_hs({"alg": "HS256"}, {"sub": "1"}, pem)
    findings = probes.probe_alg_confusion(analyzer.parse(token), pem)
    assert findings and findings[0].severity == "critical"


def test_run_all_sorted_by_severity() -> None:
    token = sign_hs({"alg": "HS256", "kid": "../../x"}, {"sub": "1"}, "secret")
    findings = probes.run_all(analyzer.parse(token))
    order = [probes.SEVERITY_ORDER[f.severity] for f in findings]
    assert order == sorted(order)


def test_samples_exist_and_verify() -> None:
    samples = Path(__file__).resolve().parent.parent / "samples"
    if not samples.is_dir():
        return  # make_tokens.py not run; the other tests do not need it
    parsed = analyzer.parse((samples / "rs256_valid.txt").read_text().strip())
    result = verify_mod.verify(parsed, public_key=samples / "keys" / "rsa_public.pem")
    assert result.ok
    parsed = analyzer.parse((samples / "es256_valid.txt").read_text().strip())
    result = verify_mod.verify(parsed, public_key=samples / "keys" / "ec_public.pem")
    assert result.ok


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"  FAIL  {name}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    raise SystemExit(1 if failed else 0)

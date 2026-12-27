"""JWT analyzer core.

Stdlib only on purpose: everything is visible, nothing is hidden behind a
library. A JWS is three base64url segments separated by dots:

    BASE64URL(header) . BASE64URL(payload) . BASE64URL(signature)

Base64url is NOT encryption. Anyone holding the token can read the first two
segments. That is the single most important fact about JWT.
"""
from __future__ import annotations

import base64
import binascii
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


class JWTError(Exception):
    """Anything that makes a token structurally unreadable."""


# --------------------------------------------------------------------------
# base64url
# --------------------------------------------------------------------------

def b64url_decode(segment: str) -> bytes:
    """Decode one base64url segment the way JWS does it.

    Two differences from plain base64:
      * '-' and '_' replace '+' and '/'
      * the '=' padding is stripped, so the length is not always a multiple of 4

    We put the padding back ourselves: (len % 4) of 2 needs one '=', of 3
    needs two, and 1 is impossible (a lone leftover character decodes to
    nothing).
    """
    seg = segment.strip()
    if any(ch in seg for ch in " \n\r\t"):
        raise JWTError("base64url segment contains whitespace")

    remainder = len(seg) % 4
    if remainder == 1:
        raise JWTError(f"invalid base64url length {len(seg)}: mod 4 == 1 is impossible")
    if remainder:
        seg += "=" * (4 - remainder)

    translated = seg.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(translated, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise JWTError(f"invalid base64url data: {exc}") from exc


def b64url_encode(data: bytes) -> str:
    """The inverse: base64url with the padding stripped."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_json_segment(segment: str, label: str) -> tuple[dict[str, Any], bytes]:
    """Decode one segment and parse it as a JSON object.

    Returns (object, raw_bytes). Raises JWTError with the segment name so the
    caller can tell *which* part of the token is broken.
    """
    raw = b64url_decode(segment)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise JWTError(f"{label} segment is not valid UTF-8") from exc
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise JWTError(f"{label} segment is not valid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise JWTError(f"{label} must be a JSON object, got {type(obj).__name__}")
    return obj, raw


# --------------------------------------------------------------------------
# parsed token
# --------------------------------------------------------------------------

@dataclass
class ParsedJWT:
    raw: str
    header_b64: str
    payload_b64: str
    signature_b64: str
    header: dict[str, Any]
    payload: dict[str, Any]
    signature: bytes
    header_raw: bytes
    payload_raw: bytes

    @property
    def signing_input(self) -> bytes:
        """The exact bytes that get signed: base64url(header) + '.' + base64url(payload).

        Note it is the ENCODED segments, not the decoded JSON. That is why a
        cosmetic change in the JSON (spaces, key order) invalidates the
        signature even though the meaning is identical.
        """
        return f"{self.header_b64}.{self.payload_b64}".encode("ascii")

    @property
    def alg(self) -> str:
        value = self.header.get("alg")
        return value if isinstance(value, str) and value else "<missing>"

    @property
    def kid(self) -> str | None:
        value = self.header.get("kid")
        return value if isinstance(value, str) else None


def parse(token: str) -> ParsedJWT:
    """Split and decode a JWS. Does NOT verify anything."""
    token = token.strip()
    if not token:
        raise JWTError("empty token")

    parts = token.split(".")
    if len(parts) == 5:
        raise JWTError(
            "5 segments = this is a JWE (encrypted), not a JWS (signed); "
            "JWE decrypting is out of scope for this tool"
        )
    if len(parts) != 3:
        raise JWTError(f"a JWS has 3 dot-separated segments, got {len(parts)}")

    header_b64, payload_b64, signature_b64 = parts
    header, header_raw = decode_json_segment(header_b64, "header")
    payload, payload_raw = decode_json_segment(payload_b64, "payload")
    signature = b64url_decode(signature_b64) if signature_b64 else b""

    return ParsedJWT(
        raw=token,
        header_b64=header_b64,
        payload_b64=payload_b64,
        signature_b64=signature_b64,
        header=header,
        payload=payload,
        signature=signature,
        header_raw=header_raw,
        payload_raw=payload_raw,
    )


# --------------------------------------------------------------------------
# standard claims
# --------------------------------------------------------------------------

@dataclass
class ClaimCheck:
    name: str
    present: bool
    value: Any
    status: str      # ok | expired | not-yet-valid | future | missing | malformed
    detail: str


def format_ts(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return "<out of range>"


def humanize(seconds: float) -> str:
    s = int(abs(seconds))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60}s"
    if s < 86400:
        return f"{s // 3600}h{(s % 3600) // 60}m"
    return f"{s // 86400}d{(s % 86400) // 3600}h"


def _as_number(value: Any) -> float | None:
    """NumericDate must be a number. A string like "1700000000" is a bug, not a date."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


_NUMERIC_CLAIMS = {
    "exp": "expiration time",
    "nbf": "not before",
    "iat": "issued at",
}


def evaluate_claims(
    payload: dict[str, Any],
    now: float | None = None,
    skew: int = 60,
) -> list[ClaimCheck]:
    """Check exp / nbf / iat against the clock, plus report the informational ones.

    skew is the allowed clock difference in seconds between the two machines.
    """
    now = time.time() if now is None else now
    checks: list[ClaimCheck] = []

    for name in ("exp", "nbf", "iat"):
        if name not in payload:
            if name == "exp":
                checks.append(ClaimCheck(
                    name, False, None, "missing",
                    "no expiry: whoever holds this token keeps it forever",
                ))
            elif name == "nbf":
                checks.append(ClaimCheck(
                    name, False, None, "missing", "not constrained (valid immediately)",
                ))
            else:
                checks.append(ClaimCheck(
                    name, False, None, "missing", "no issue date recorded",
                ))
            continue

        value = payload[name]
        number = _as_number(value)
        if number is None:
            checks.append(ClaimCheck(
                name, True, value, "malformed",
                f"{name} must be a number of seconds since epoch, got {type(value).__name__}",
            ))
            continue

        when = format_ts(number)

        if name == "exp":
            delta = number - now
            if delta < -skew:
                checks.append(ClaimCheck(name, True, number, "expired",
                                         f"expired {humanize(delta)} ago ({when})"))
            elif delta < 0:
                checks.append(ClaimCheck(name, True, number, "ok",
                                         f"expired {humanize(delta)} ago, inside the {skew}s skew ({when})"))
            else:
                checks.append(ClaimCheck(name, True, number, "ok",
                                         f"valid for {humanize(delta)} ({when})"))

        elif name == "nbf":
            delta = now - number
            if delta < -skew:
                checks.append(ClaimCheck(name, True, number, "not-yet-valid",
                                         f"starts in {humanize(delta)} ({when})"))
            else:
                checks.append(ClaimCheck(name, True, number, "ok",
                                         f"valid since {humanize(delta)} ({when})"))

        else:  # iat
            delta = number - now
            if delta > skew:
                checks.append(ClaimCheck(name, True, number, "future",
                                         f"issued {humanize(delta)} in the future ({when})"))
            else:
                checks.append(ClaimCheck(name, True, number, "ok",
                                         f"issued {humanize(delta)} ago ({when})"))

    # informational claims: not checked against the clock, just surfaced
    for name in ("iss", "sub", "aud", "jti", "scope", "role"):
        if name in payload:
            checks.append(ClaimCheck(name, True, payload[name], "info",
                                     f"{name} = {payload[name]!r}"))

    return checks

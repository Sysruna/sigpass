"""Pure-stdlib RFC 8032 Ed25519 (EdDSA), RFC 7515 JWS, RFC 7638 JWK thumbprint, and RFC 9449 DPoP proof generator."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from typing import Any, Dict, Tuple

# RFC 8032 Ed25519 curve parameters (zero external dependencies)
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)


def _ed_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _ed_mul(pt: Tuple[int, int, int, int], scalar: int) -> Tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    cur = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        k >>= 1
    return res


def _encode_point(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    raw = bytearray(yp.to_bytes(32, "little"))
    raw[31] |= (xp & 1) << 7
    return bytes(raw)


def _decode_point(buf: bytes) -> Tuple[int, int, int, int]:
    if len(buf) != 32:
        raise ValueError("Invalid Ed25519 point length")
    y = int.from_bytes(buf, "little") & ((1 << 255) - 1)
    sign = (buf[31] >> 7) & 1
    if y >= _P:
        raise ValueError("Ed25519 y out of range")
    x = _xrecover(y)
    if (x & 1) != sign:
        if x == 0:
            raise ValueError("Invalid Ed25519 x=0 with sign=1")
        x = _P - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        raise ValueError("Point not on Ed25519 curve")
    return x, y, 1, (x * y) % _P


def ed25519_public_from_seed(seed32: bytes) -> bytes:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encode_point(_ed_mul(_B, a))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = _encode_point(_ed_mul(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    r_bytes = _encode_point(_ed_mul(_B, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    try:
        a_pt = _decode_point(pub32)
        r_pt = _decode_point(sig64[:32])
    except ValueError:
        return False
    s = int.from_bytes(sig64[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig64[:32] + pub32 + msg).digest(), "little") % _L
    lhs = _ed_mul(_B, s)
    rhs = _ed_add(r_pt, _ed_mul(a_pt, k))
    return _encode_point(lhs) == _encode_point(rhs)


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.urlsafe_b64decode(text + pad)


def jcs_dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


class Ed25519JwsSigner:
    def __init__(self, seed: bytes | None = None, kid: str = "sigpass-ed25519-1") -> None:
        self.seed = seed if (seed and len(seed) == 32) else os.urandom(32)
        self.pub = ed25519_public_from_seed(self.seed)
        self.kid = kid

    def public_jwk(self) -> Dict[str, str]:
        return {"crv": "Ed25519", "kty": "OKP", "x": b64u_encode(self.pub)}

    def jwk_thumbprint(self) -> str:
        jwk = self.public_jwk()
        canon = jcs_dumps({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})
        return b64u_encode(hashlib.sha256(canon.encode("utf-8")).digest())

    def jwks(self) -> Dict[str, Any]:
        jwk = self.public_jwk()
        jwk.update({"kid": self.kid, "alg": "EdDSA", "use": "sig"})
        return {"keys": [jwk]}

    def sign_jwt(self, claims: Dict[str, Any], *, typ: str = "poppy-session+jwt", include_jwk: bool = False) -> str:
        hdr: Dict[str, Any] = {"alg": "EdDSA", "typ": typ, "kid": self.kid}
        if include_jwk:
            hdr["jwk"] = self.public_jwk()
        signing_input = f"{b64u_encode(jcs_dumps(hdr).encode('utf-8'))}.{b64u_encode(jcs_dumps(claims).encode('utf-8'))}"
        sig = ed25519_sign(self.seed, signing_input.encode("ascii"))
        return f"{signing_input}.{b64u_encode(sig)}"

    def verify_jwt(self, token: str, *, expected_typ: str | None = None) -> Dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Malformed JWS")
        hdr = json.loads(b64u_decode(parts[0]).decode("utf-8"))
        if hdr.get("alg") != "EdDSA":
            raise ValueError("Unsupported JWS alg")
        if expected_typ and hdr.get("typ") != expected_typ:
            raise ValueError(f"Unexpected typ {hdr.get('typ')}")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        sig = b64u_decode(parts[2])
        if not ed25519_verify(self.pub, signing_input, sig):
            raise ValueError("Invalid Ed25519 JWS signature")
        return json.loads(b64u_decode(parts[1]).decode("utf-8"))

    def create_dpop_proof(self, htm: str, htu: str, access_token: str | None = None) -> str:
        hdr = {"alg": "EdDSA", "typ": "dpop+jwt", "jwk": self.public_jwk()}
        claims: Dict[str, Any] = {
            "htm": htm.upper(),
            "htu": htu,
            "iat": int(time.time()),
            "jti": f"dpop_{uuid.uuid4().hex}",
        }
        if access_token:
            claims["ath"] = b64u_encode(hashlib.sha256(access_token.encode("ascii")).digest())
        signing_input = f"{b64u_encode(jcs_dumps(hdr).encode('utf-8'))}.{b64u_encode(jcs_dumps(claims).encode('utf-8'))}"
        sig = ed25519_sign(self.seed, signing_input.encode("ascii"))
        return f"{signing_input}.{b64u_encode(sig)}"

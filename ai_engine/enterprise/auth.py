"""Identity, JWT, scoped API keys and OIDC/JWKS verification (stdlib only).

Production deployments use OIDC SSO with RS256 JWKS or short-lived HS256 JWTs
issued by the control plane; passwords use PBKDF2-HMAC-SHA256 (Argon2id can be
substituted by swapping `hash_password`/`verify_password` when argon2-cffi is
installed). Nothing here accepts `alg:none`, unsigned tokens or unsigned keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.request
from dataclasses import dataclass
from typing import Any

from .rbac import PERMISSIONS, Principal, effective_permissions

PBKDF2_ITERATIONS = 310_000
SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
DEFAULT_JWT_TTL_SECONDS = 900
MAX_JWT_TTL_SECONDS = 3600
OIDC_DISCOVERY_TIMEOUT = 5


class AuthenticationError(Exception):
    """Raised for invalid, expired or misconfigured credentials."""


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    if not value or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in value):
        raise AuthenticationError("invalid base64url value")
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except ValueError as exc:
        raise AuthenticationError("invalid base64url value") from exc


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    if len(password) < 12:
        raise AuthenticationError("password must be at least 12 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${b64url_encode(salt)}${b64url_encode(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iter_text, salt_text, digest_text = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iter_text)
        if iterations < 100_000 or iterations > 2_000_000:
            return False
        salt = b64url_decode(salt_text)
        expected = b64url_decode(digest_text)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except (AuthenticationError, ValueError):
        return False


def generate_api_key(prefix: str = "nbk") -> tuple[str, str]:
    """Return (plaintext_key, sha256_hex_hash); only the hash is persisted."""
    secret = secrets.token_urlsafe(32)
    plaintext = f"{prefix}_{secret}"
    return plaintext, hash_api_key(plaintext)


def hash_api_key(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def mint_jwt(
    subject: str,
    tenant_id: str,
    roles: list[str],
    secret: str,
    *,
    scopes: list[str] | None = None,
    issuer: str = "netblood-control-plane",
    audience: str = "netblood-api",
    ttl_seconds: int = DEFAULT_JWT_TTL_SECONDS,
    now: float | None = None,
) -> str:
    if not secret or len(secret) < 16:
        raise AuthenticationError("JWT secret must be at least 16 characters")
    now = time.time() if now is None else now
    ttl = max(1, min(int(ttl_seconds), MAX_JWT_TTL_SECONDS))
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "tid": tenant_id,
        "roles": list(roles),
        "scopes": [s for s in (scopes or []) if s in PERMISSIONS],
        "iss": issuer,
        "aud": audience,
        "iat": int(now),
        "exp": int(now) + ttl,
        "jti": secrets.token_hex(8),
    }
    signing_input = f"{b64url_encode(json.dumps(header, separators=(',', ':')).encode())}.{b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}"
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(signature)}"


def verify_jwt(
    token: str,
    secret: str,
    *,
    issuer: str = "netblood-control-plane",
    audience: str = "netblood-api",
    leeway_seconds: int = 30,
    now: float | None = None,
) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthenticationError("malformed JWT")
    header = json.loads(b64url_decode(parts[0]))
    if header.get("alg") != "HS256" or header.get("typ") != "JWT" or header.get("crit"):
        raise AuthenticationError("unsupported JWT algorithm")
    expected = hmac.new(secret.encode("utf-8"), f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
    actual = b64url_decode(parts[2])
    if not hmac.compare_digest(expected, actual):
        raise AuthenticationError("invalid JWT signature")
    payload = json.loads(b64url_decode(parts[1]))
    _validate_claims(payload, issuer, audience, leeway_seconds, now)
    return payload


def _validate_claims(
    payload: dict[str, Any],
    issuer: str,
    audience: str,
    leeway_seconds: int,
    now: float | None,
) -> None:
    now = time.time() if now is None else now
    if not payload.get("sub"):
        raise AuthenticationError("JWT missing subject")
    if payload.get("iss") != issuer:
        raise AuthenticationError("JWT issuer mismatch")
    aud = payload.get("aud")
    if isinstance(aud, list):
        if audience not in aud:
            raise AuthenticationError("JWT audience mismatch")
    elif aud != audience:
        raise AuthenticationError("JWT audience mismatch")
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or float(exp) <= now - leeway_seconds:
        raise AuthenticationError("JWT expired")
    iat = payload.get("iat")
    if iat is not None and float(iat) > now + leeway_seconds:
        raise AuthenticationError("JWT issued in the future")


def rsa_pkcs1v15_sha256_verify(signature: bytes, signing_input: bytes, n: int, e: int) -> bool:
    """Verify RS256 using stdlib big integers (PKCS#1 v1.5, SHA-256)."""
    if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
        return False
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    digest = hashlib.sha256(signing_input).digest()
    digest_info = SHA256_DIGEST_INFO_PREFIX + digest
    ps_len = k - 3 - len(digest_info)
    if ps_len < 8:
        return False
    expected = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    encoded = pow(s, e, n).to_bytes(k, "big")
    return hmac.compare_digest(encoded, expected)


def verify_rs256_jws(token: str, jwks: dict[str, Any], *, required_kid: str | None = None) -> dict[str, Any]:
    """Verify an RS256 JWS against a JWKS; rejects HS256 and alg:none."""
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthenticationError("malformed JWS")
    header = json.loads(b64url_decode(parts[0]))
    if header.get("alg") != "RS256" or header.get("crit"):
        raise AuthenticationError("unsupported OIDC JWS algorithm")
    kid = header.get("kid")
    if required_kid and kid != required_kid:
        raise AuthenticationError("OIDC key id mismatch")
    keys = [k for k in jwks.get("keys", []) if k.get("kty") == "RSA" and k.get("alg", "RS256") == "RS256" and (not kid or k.get("kid") == kid)]
    if not keys:
        raise AuthenticationError("no matching RSA key in JWKS")
    signature = b64url_decode(parts[2])
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    for key in keys:
        try:
            n = int.from_bytes(b64url_decode(key["n"]), "big")
            e = int.from_bytes(b64url_decode(key["e"]), "big")
        except (AuthenticationError, KeyError):
            continue
        if rsa_pkcs1v15_sha256_verify(signature, signing_input, n, e):
            return json.loads(b64url_decode(parts[1]))
    raise AuthenticationError("OIDC signature verification failed")


@dataclass
class OidcConfig:
    issuer: str
    audience: str
    discovery_url: str
    jwks_uri: str
    tenant_claim: str = "tid"
    roles_claim: str = "roles"


class OidcVerifier:
    """OIDC discovery + JWKS cache for RS256 ID/access tokens."""

    def __init__(self, issuer: str, audience: str, *, leeway_seconds: int = 30, cache_ttl: int = 300) -> None:
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.leeway_seconds = leeway_seconds
        self.cache_ttl = cache_ttl
        self._config: OidcConfig | None = None
        self._jwks: dict[str, Any] | None = None
        self._loaded_at = 0.0

    @staticmethod
    def _fetch_json(url: str) -> dict[str, Any]:
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=OIDC_DISCOVERY_TIMEOUT) as response:
            data = json.loads(response.read(1_048_576).decode("utf-8"))
        if not isinstance(data, dict):
            raise AuthenticationError("invalid OIDC response")
        return data

    def discover(self, force: bool = False) -> OidcConfig:
        now = time.monotonic()
        if self._config and not force and now - self._loaded_at < self.cache_ttl:
            return self._config
        document = self._fetch_json(f"{self.issuer}/.well-known/openid-configuration")
        if document.get("issuer") != self.issuer or not document.get("jwks_uri"):
            raise AuthenticationError("invalid OIDC discovery document")
        self._config = OidcConfig(
            issuer=self.issuer,
            audience=self.audience,
            discovery_url=f"{self.issuer}/.well-known/openid-configuration",
            jwks_uri=str(document["jwks_uri"]),
        )
        self._jwks = None
        self._loaded_at = now
        return self._config

    def verify(self, token: str, now: float | None = None) -> Principal:
        config = self.discover()
        if self._jwks is None or time.monotonic() - self._loaded_at >= self.cache_ttl:
            self._jwks = self._fetch_json(config.jwks_uri)
        payload = verify_rs256_jws(token, self._jwks)
        _validate_claims(payload, config.issuer, config.audience, self.leeway_seconds, now)
        tenant_id = str(payload.get(config.tenant_claim) or "default")
        roles = payload.get(config.roles_claim) or []
        if isinstance(roles, dict):
            roles = roles.get("roles", [])
        if not isinstance(roles, list):
            roles = []
        scopes = [s for s in (payload.get("scopes") or []) if isinstance(s, str) and s in PERMISSIONS]
        return Principal(
            subject=str(payload["sub"]),
            tenant_id=tenant_id,
            roles=tuple(r for r in roles if isinstance(r, str)),
            scopes=tuple(scopes),
            auth_method="oidc",
            is_platform=bool(payload.get("platform")),
        )


class Authenticator:
    """Unifies local JWT, OIDC and hashed scoped API keys."""

    def __init__(self, store: Any) -> None:
        self.store = store
        self._oidc: OidcVerifier | None = None
        self._oidc_issuer = ""

    @property
    def secret(self) -> str:
        return os.getenv("AI_NIDS_JWT_SECRET", "").strip()

    @property
    def issuer(self) -> str:
        return os.getenv("AI_NIDS_JWT_ISSUER", "netblood-control-plane").strip()

    @property
    def audience(self) -> str:
        return os.getenv("AI_NIDS_JWT_AUDIENCE", "netblood-api").strip()

    @property
    def oidc_issuer(self) -> str:
        return os.getenv("AI_NIDS_OIDC_ISSUER", "").strip().rstrip("/")

    @property
    def oidc_audience(self) -> str:
        return os.getenv("AI_NIDS_OIDC_AUDIENCE", "netblood-api").strip()

    @property
    def oidc(self) -> OidcVerifier | None:
        issuer = self.oidc_issuer
        if not issuer:
            self._oidc = None
            self._oidc_issuer = ""
            return None
        if self._oidc is None or self._oidc_issuer != issuer:
            self._oidc = OidcVerifier(issuer, self.oidc_audience)
            self._oidc_issuer = issuer
        return self._oidc

    def configured(self) -> bool:
        return bool(self.secret or self.oidc)

    def login(self, email: str, password: str, ttl_seconds: int = DEFAULT_JWT_TTL_SECONDS) -> str:
        if not self.secret:
            raise AuthenticationError("local JWT auth is not configured (set AI_NIDS_JWT_SECRET)")
        user = self.store.get_user_by_email(email)
        if user is None or user.get("status") != "active" or not verify_password(password, user["password_hash"]):
            raise AuthenticationError("invalid credentials")
        roles = self.store.user_roles(user["id"])
        return mint_jwt(
            user["id"], user["tenant_id"], roles, self.secret,
            issuer=self.issuer, audience=self.audience, ttl_seconds=ttl_seconds,
        )

    def from_bearer(self, token: str) -> Principal:
        if self.oidc and self.oidc_issuer and not self.secret:
            return self.oidc.verify(token)
        if self.secret:
            try:
                payload = verify_jwt(token, self.secret, issuer=self.issuer, audience=self.audience)
            except AuthenticationError as exc:
                if self.oidc:
                    return self.oidc.verify(token)
                raise exc
            roles = payload.get("roles") or []
            scopes = [s for s in (payload.get("scopes") or []) if s in PERMISSIONS]
            if not roles and not scopes:
                roles = self.store.user_roles(str(payload["sub"]))
            return Principal(
                subject=str(payload["sub"]),
                tenant_id=str(payload.get("tid") or "default"),
                roles=tuple(r for r in roles if isinstance(r, str)),
                scopes=tuple(scopes),
                auth_method="jwt",
                is_platform=bool(payload.get("platform")) or "platform_admin" in (roles or []),
            )
        if self.oidc:
            return self.oidc.verify(token)
        raise AuthenticationError("authentication is not configured")

    def from_api_key(self, plaintext: str) -> Principal:
        record = self.store.get_api_key(hash_api_key(plaintext))
        if record is None or record.get("status") != "active":
            raise AuthenticationError("invalid API key")
        scopes = [s for s in (record.get("scopes") or []) if s in PERMISSIONS]
        return Principal(
            subject=f"apikey:{record['id']}",
            tenant_id=record["tenant_id"],
            roles=(),
            scopes=tuple(scopes),
            auth_method="api_key",
            is_platform=bool(record.get("platform")),
        )

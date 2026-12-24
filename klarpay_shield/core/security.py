from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import secrets
from typing import Optional
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken


class SecurityError(Exception):
    """Raised when cryptographic verification, encryption, or SSRF guard fails."""


class EnvelopeCipher:
    """Authenticated symmetric encryption (Fernet AES-128-CBC + HMAC-SHA256) for merchant OAuth & API secrets."""

    def __init__(self, master_key: Optional[str] = None) -> None:
        raw_key = master_key or os.environ.get("KLARPAY_MASTER_KEY", "")
        if not raw_key:
            raise SecurityError("KLARPAY_MASTER_KEY environment variable is required for secret encryption.")
        try:
            # Accept either a standard 32-byte urlsafe base64 Fernet key or derive one deterministically via SHA-256
            if len(raw_key) == 44 and raw_key.endswith("="):
                key_bytes = raw_key.encode("utf-8")
            else:
                digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
                key_bytes = base64.urlsafe_b64encode(digest)
            self._fernet = Fernet(key_bytes)
        except Exception as exc:
            raise SecurityError(f"Invalid master key configuration: {exc}") from exc

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise SecurityError("Ciphertext authentication failed (tampered or wrong key).") from exc


def generate_ephemeral_master_key() -> str:
    return Fernet.generate_key().decode("utf-8")


def verify_shopify_hmac(raw_body: bytes, secret: str, header_hmac_base64: str) -> bool:
    """Constant-time verification of X-Shopify-Hmac-Sha256 webhook/OAuth signatures."""
    if not secret or not header_hmac_base64:
        return False
    computed = base64.b64encode(
        hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).digest()
    ).decode("utf-8")
    return hmac.compare_digest(computed.strip(), header_hmac_base64.strip())


def verify_klarna_webhook_hmac(raw_body: bytes, signing_key: str, signature_hex: str) -> bool:
    """Constant-time verification of Klarna-Signature HMAC-SHA256 webhook header."""
    if not signing_key or not signature_hex:
        return False
    computed_hex = hmac.new(
        signing_key.encode("utf-8"), raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(computed_hex.lower(), signature_hex.strip().lower())


def assert_safe_outbound_url(url: str, allowed_hosts: set[str]) -> str:
    """Defensive SSRF guard: enforces HTTPS and strict hostname allowlisting before outbound requests."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise SecurityError(f"Outbound URL rejected (HTTPS required): {url}")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise SecurityError("Outbound URL missing hostname.")
    # Reject raw private/loopback IP literals
    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise SecurityError(f"Outbound private IP rejected: {hostname}")
    except ValueError:
        pass
    if not any(hostname == h or hostname.endswith(f".{h}") for h in allowed_hosts):
        raise SecurityError(f"Outbound host '{hostname}' is not in the approved allowlist.")
    return url


def compute_idempotency_key(provider: str, event_id: str, raw_body: bytes) -> str:
    body_hash = hashlib.sha256(raw_body).hexdigest()[:24]
    clean_event = (event_id or secrets.token_hex(8)).strip()
    return f"{provider.upper()}:{clean_event}:{body_hash}"

import json
import re
import time
from urllib.parse import urlencode

SHOP_DOMAIN_REGEX = re.compile(r"^[a-z0-9][a-z0-9\-]{0,98}\.myshopify\.com$")


def validate_shop_domain(shop: str) -> str:
    """Strictly validates *.myshopify.com domain format to block open-redirect and SSRF attacks."""
    cleaned = (shop or "").strip().lower().replace("https://", "").replace("http://", "").rstrip("/")
    if not SHOP_DOMAIN_REGEX.match(cleaned):
        raise SecurityError(f"Invalid Shopify shop domain format: '{shop}'")
    return cleaned


def verify_shopify_oauth_query_hmac(query_params: dict[str, str], client_secret: str) -> bool:
    """
    Constant-time verification of Shopify OAuth callback query string HMAC-SHA256.
    Removes 'hmac', sorts remaining parameters lexicographically, and validates against client_secret.
    """
    if not client_secret or "hmac" not in query_params:
        return False
    provided_hmac = query_params["hmac"].strip().lower()
    filtered = sorted((k, v) for k, v in query_params.items() if k != "hmac")
    message = "&".join(f"{k}={v}" for k, v in filtered).encode("utf-8")
    computed = hmac.new(client_secret.encode("utf-8"), message, hashlib.sha256).hexdigest().lower()
    return hmac.compare_digest(computed, provided_hmac)


def verify_shopify_session_jwt(bearer_token: str, client_id: str, client_secret: str, now_ts: Optional[int] = None) -> dict[str, str]:
    """
    Verifies Shopify App Bridge HS256 Session Token (JWT) without third-party cookie dependency.
    Validates signature, exp, nbf, aud == client_id, and extracts shop_domain from dest.
    """
    if not bearer_token or not client_id or not client_secret:
        raise SecurityError("Missing session JWT or client credentials.")
    token = bearer_token.replace("Bearer ", "").strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise SecurityError("Malformed JWT structure.")
    header_b64, payload_b64, sig_b64 = parts

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(client_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()

    def _b64url_decode(segment: str) -> bytes:
        pad = "=" * ((4 - len(segment) % 4) % 4)
        return base64.urlsafe_b64decode(segment + pad)

    try:
        actual_sig = _b64url_decode(sig_b64)
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise SecurityError(f"Invalid JWT encoding: {exc}") from exc

    if header.get("alg") != "HS256":
        raise SecurityError(f"Unsupported JWT algorithm: {header.get('alg')}")
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise SecurityError("Invalid App Bridge JWT signature.")

    ref_time = int(now_ts if now_ts is not None else time.time())
    if int(payload.get("exp", 0)) < ref_time - 10:
        raise SecurityError("App Bridge session token expired.")
    if int(payload.get("nbf", 0)) > ref_time + 30:
        raise SecurityError("App Bridge session token not yet valid (nbf).")
    if payload.get("aud") != client_id:
        raise SecurityError("JWT audience (aud) mismatch.")

    dest_shop = validate_shop_domain(str(payload.get("dest", "")))
    return {"shop_domain": dest_shop, "sub": str(payload.get("sub", ""))}

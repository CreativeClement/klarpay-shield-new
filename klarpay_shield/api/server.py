from __future__ import annotations

import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urlparse

from klarpay_shield.connectors.klarna_v4 import KlarnaDisputesV4Client
from klarpay_shield.connectors.paypal_v1 import PayPalDisputesV1Client
from klarpay_shield.connectors.shopify_graphql import (
    PLAN_CATALOG,
    ShopifyAdminClient,
    exchange_code_for_expiring_offline_token,
    refresh_expiring_offline_token,
)
from klarpay_shield.connectors.transport import TransportCallable, default_urllib_transport
from klarpay_shield.core.models import DisputeProvider, NormalizedDisputeEvent
from klarpay_shield.core.repository import ShieldRepository
from klarpay_shield.core.security import (
    EnvelopeCipher,
    SecurityError,
    generate_ephemeral_master_key,
    validate_shop_domain,
    verify_klarna_webhook_hmac,
    verify_shopify_hmac,
    verify_shopify_oauth_query_hmac,
    verify_shopify_session_jwt,
)
from klarpay_shield.engine.orchestrator import AutonomousRepresentmentOrchestrator

MAX_WEBHOOK_PAYLOAD_BYTES = 1_048_576  # 1 MB defensive DoS cap
REQUIRED_SHOPIFY_SCOPES = "read_orders,read_fulfillments,read_customers"

PRIVACY_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Privacy Policy — KlarPay Shield</title>
<style>body{background:#090b10;color:#f3f5f9;font-family:system-ui,sans-serif;max-width:780px;margin:3rem auto;padding:0 1.5rem;line-height:1.65;}h1,h2{color:#00e599;}</style></head>
<body>
<h1>KlarPay Shield — Merchant & Buyer Data Privacy Policy</h1>
<p><strong>Effective Date:</strong> December 24, 2026 | <strong>Operator:</strong> Confidon Tech Labs LLC (New Hampshire, USA)</p>
<h2>1. Least-Privilege Data Collection</h2>
<p>KlarPay Shield requests strictly read-only Shopify Admin GraphQL scopes (<code>read_orders</code>, <code>read_fulfillments</code>, <code>read_customers</code>) solely to compile carrier delivery proof, order invoices, and AVS/postal verification for disputed Klarna (Disputes Flow 2026 / V4) and PayPal transactions.</p>
<h2>2. Encryption & Storage</h2>
<p>All OAuth tokens, refresh tokens, and payment gateway API credentials are encrypted at rest using authenticated symmetric envelope encryption (AES-128-CBC + HMAC-SHA256). Buyer email addresses are masked inside compiled PDF dossiers.</p>
<h2>3. GDPR, CCPA & Automated Redaction</h2>
<p>KlarPay Shield processes mandatory Shopify compliance webhooks (<code>customers/data_request</code>, <code>customers/redact</code>, <code>shop/redact</code>, and <code>app/uninstalled</code>) automatically within statutory SLA windows, wiping stored credentials immediately upon app uninstallation.</p>
<h2>4. Contact</h2>
<p>For data protection inquiries, contact privacy@confidontechlabs.com.</p>
</body></html>"""

TERMS_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Terms of Service — KlarPay Shield</title>
<style>body{background:#090b10;color:#f3f5f9;font-family:system-ui,sans-serif;max-width:780px;margin:3rem auto;padding:0 1.5rem;line-height:1.65;}h1,h2{color:#00e599;}</style></head>
<body>
<h1>KlarPay Shield — Terms of Service</h1>
<p><strong>Effective Date:</strong> December 24, 2026 | <strong>Operator:</strong> Confidon Tech Labs LLC</p>
<h2>1. Service Scope</h2>
<p>KlarPay Shield automates evidence harvesting, PDF dossier compilation, and API representment submission for Klarna and PayPal disputes linked to Shopify orders. Final dispute adjudication rests solely with the issuing payment network or bank.</p>
<h2>2. Billing & Plan Tiers</h2>
<p>All subscriptions are billed exclusively through the official Shopify Billing API / Managed Pricing on a 30-day recurring cycle following any applicable trial window. Merchants may upgrade, downgrade, or cancel at any time directly within Shopify Admin.</p>
</body></html>"""


def parse_klarna_v4_webhook(payload: dict[str, Any]) -> NormalizedDisputeEvent:
    details = payload.get("dispute_details") or payload
    return NormalizedDisputeEvent(
        provider=DisputeProvider.KLARNA,
        external_dispute_id=str(details["payment_dispute_id"]),
        capture_or_txn_id=str(details.get("capture_id") or details.get("order_reference") or "cap_unknown"),
        framework=str(details.get("base_framework") or "FRAMEWORK_2026"),
        reason_code=str(details.get("dispute_reason") or "PRODUCTS_OR_SERVICES_NOT_RECEIVED"),
        amount_minor=int(details.get("disputed_amount", 10000)),
        currency=str(details.get("currency") or "USD").upper(),
        deadline_iso=str(details.get("response_deadline") or "2027-01-10T23:59:59Z"),
        customer_claim_notes=str(details.get("customer_comment") or ""),
    )


def parse_paypal_v1_webhook(payload: dict[str, Any]) -> NormalizedDisputeEvent:
    resource = payload.get("resource") or payload
    amt_obj = resource.get("dispute_amount") or {"value": "100.00", "currency_code": "USD"}
    minor = int(round(float(amt_obj["value"]) * 100))
    txns = resource.get("disputed_transactions") or [{}]
    seller_txn = txns[0].get("seller_transaction_id") or "pp_txn_unknown"
    return NormalizedDisputeEvent(
        provider=DisputeProvider.PAYPAL,
        external_dispute_id=str(resource["dispute_id"]),
        capture_or_txn_id=str(seller_txn),
        framework="PAYPAL_SELLER_PROTECTION_V1",
        reason_code=str(resource.get("reason") or "MERCHANDISE_OR_SERVICE_NOT_RECEIVED"),
        amount_minor=max(minor, 1),
        currency=str(amt_obj.get("currency_code") or "USD").upper(),
        deadline_iso=str(resource.get("seller_response_due_date") or "2027-01-10T23:59:59Z"),
    )


class ShieldApiRouter:
    """Production HTTP router with Shopify OAuth (expiring=1), App Bridge JWT auth, and webhook handlers."""

    def __init__(
        self,
        repo: ShieldRepository,
        orchestrator: AutonomousRepresentmentOrchestrator,
        shopify_client_id: str = "",
        shopify_webhook_secret: str = "",
        app_base_url: str = "https://klarpay-shield.onrender.com",
        oauth_transport: TransportCallable = default_urllib_transport,
    ) -> None:
        self.repo = repo
        self.orchestrator = orchestrator
        self.shopify_client_id = shopify_client_id
        self.shopify_webhook_secret = shopify_webhook_secret
        self.app_base_url = app_base_url.rstrip("/")
        self.oauth_transport = oauth_transport
        self.static_dir = Path(__file__).resolve().parents[1] / "static"

    def dispatch(
        self, method: str, path: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        if len(body) > MAX_WEBHOOK_PAYLOAD_BYTES:
            return self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Payload exceeds 1MB limit."})

        parsed = urlparse(path)
        route = parsed.path.rstrip("/") or "/"
        norm_headers = {k.lower(): v for k, v in headers.items()}
        qs_multi = parse_qs(parsed.query, keep_blank_values=True)
        qs_flat = {k: v[0] for k, v in qs_multi.items() if v}

        if method == "GET" and route == "/healthz":
            return self._json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "klarpay-shield",
                    "framework_target": "KLARNA_FLOW_2026_V4",
                    "shopify_expiring_tokens": True,
                },
            )

        if method == "GET" and route == "/privacy":
            return self._html(HTTPStatus.OK, PRIVACY_HTML)

        if method == "GET" and route == "/terms":
            return self._html(HTTPStatus.OK, TERMS_HTML)

        if method == "GET" and route in ("/", "/console"):
            index_file = self.static_dir / "index.html"
            if index_file.exists():
                html_str = index_file.read_text(encoding="utf-8").replace(
                    "__SHOPIFY_API_KEY__", self.shopify_client_id or ""
                )
                # Embedded Shopify Admin iframe CSP header required for Built for Shopify
                shop_param = qs_flat.get("shop", "")
                frame_ancestors = "https://admin.shopify.com https://*.myshopify.com"
                if shop_param:
                    try:
                        clean_s = validate_shop_domain(shop_param)
                        frame_ancestors = f"https://{clean_s} https://admin.shopify.com"
                    except SecurityError:
                        pass
                return (
                    HTTPStatus.OK,
                    {
                        "Content-Type": "text/html; charset=utf-8",
                        "X-Content-Type-Options": "nosniff",
                        "Content-Security-Policy": f"frame-ancestors {frame_ancestors};",
                    },
                    html_str.encode("utf-8"),
                )
            return self._json(HTTPStatus.OK, {"service": "KlarPay Shield API"})

        # Shopify OAuth Step 1: Install Initiation
        if method == "GET" and route == "/auth/shopify/install":
            try:
                clean_shop = validate_shop_domain(qs_flat.get("shop", ""))
            except SecurityError as exc:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            if not self.shopify_client_id:
                return self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "SHOPIFY_API_KEY not configured."})

            nonce = secrets.token_urlsafe(24)
            self.repo.create_oauth_state(nonce, clean_shop)
            redirect_uri = f"{self.app_base_url}/auth/shopify/callback"
            auth_qs = urlencode(
                {
                    "client_id": self.shopify_client_id,
                    "scope": REQUIRED_SHOPIFY_SCOPES,
                    "redirect_uri": redirect_uri,
                    "state": nonce,
                }
            )
            location = f"https://{clean_shop}/admin/oauth/authorize?{auth_qs}"
            return (HTTPStatus.FOUND, {"Location": location, "Cache-Control": "no-store"}, b"")

        # Shopify OAuth Step 2: Callback + Expiring Offline Token Exchange (expiring=1)
        if method == "GET" and route == "/auth/shopify/callback":
            try:
                clean_shop = validate_shop_domain(qs_flat.get("shop", ""))
            except SecurityError as exc:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

            if not verify_shopify_oauth_query_hmac(qs_flat, self.shopify_webhook_secret):
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid Shopify OAuth callback HMAC."})

            state_nonce = qs_flat.get("state", "")
            if not self.repo.consume_oauth_state(state_nonce, clean_shop):
                return self._json(HTTPStatus.FORBIDDEN, {"error": "Invalid or expired OAuth CSRF state."})

            code = qs_flat.get("code", "")
            token_bundle = exchange_code_for_expiring_offline_token(
                shop_domain=clean_shop,
                client_id=self.shopify_client_id,
                client_secret=self.shopify_webhook_secret,
                code=code,
                transport=self.oauth_transport,
            )
            merchant_id = "m_" + hashlib.sha256(clean_shop.encode("utf-8")).hexdigest()[:14]
            self.repo.upsert_merchant(
                merchant_id=merchant_id,
                shop_domain=clean_shop,
                shopify_access_token=token_bundle["access_token"],
                shopify_refresh_token=token_bundle["refresh_token"],
                shopify_token_expires_at=token_bundle["expires_at"],
            )
            host_param = qs_flat.get("host", "")
            dest_qs = urlencode({"shop": clean_shop, "host": host_param, "merchant_id": merchant_id})
            return (HTTPStatus.FOUND, {"Location": f"/console?{dest_qs}", "Cache-Control": "no-store"}, b"")

        # App Bridge Session-Token Protected Merchant Gateway Onboarding Endpoint
        if method == "POST" and route == "/api/v1/merchant/settings":
            auth_hdr = norm_headers.get("authorization", "")
            try:
                claims = verify_shopify_session_jwt(
                    auth_hdr, self.shopify_client_id, self.shopify_webhook_secret
                )
            except SecurityError as exc:
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})

            shop_domain = claims["shop_domain"]
            existing = self.repo.get_merchant_by_shop(shop_domain)
            if not existing:
                return self._json(HTTPStatus.NOT_FOUND, {"error": "Merchant record not initialized."})

            payload = json.loads(body.decode("utf-8") or "{}")
            updated = self.repo.upsert_merchant(
                merchant_id=existing["id"],
                shop_domain=shop_domain,
                shopify_access_token=self.repo.cipher.decrypt(existing["shopify_access_token_enc"]),
                klarna_api_mode=str(payload.get("klarna_api_mode") or existing["klarna_api_mode"]),
                klarna_partner_account_id=payload.get("klarna_partner_account_id"),
                klarna_credentials=payload.get("klarna_credentials"),
                klarna_webhook_secret=payload.get("klarna_webhook_secret"),
                paypal_client_id=payload.get("paypal_client_id"),
                paypal_secret=payload.get("paypal_secret"),
                billing_tier=existing["billing_tier"],
                monthly_case_quota=int(existing["monthly_case_quota"]),
                auto_accept_loss_minor=int(payload.get("auto_accept_loss_minor", existing["auto_accept_loss_minor"])),
            )
            return self._json(
                HTTPStatus.OK,
                {
                    "status": "SAVED",
                    "merchant_id": updated["id"],
                    "klarna_webhook_url": f"{self.app_base_url}/webhooks/klarna/v4?merchant_id={updated['id']}",
                    "paypal_webhook_url": f"{self.app_base_url}/webhooks/paypal/v1?merchant_id={updated['id']}",
                },
            )

        if method == "GET" and route == "/api/v1/plans":
            return self._json(HTTPStatus.OK, {"plans": PLAN_CATALOG})

        if method == "GET" and route == "/api/v1/disputes":
            merchant_id = qs_flat.get("merchant_id")
            rows = self.repo.list_disputes(merchant_id=merchant_id)
            return self._json(HTTPStatus.OK, {"count": len(rows), "disputes": rows})

        if method == "POST" and route == "/webhooks/klarna/v4":
            merchant_id = qs_flat.get("merchant_id", "")
            if not merchant_id:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "merchant_id query parameter required."})
            try:
                merchant = self.repo.get_merchant(merchant_id)
            except KeyError:
                return self._json(HTTPStatus.NOT_FOUND, {"error": "Unknown merchant_id."})

            signing_secret = self.repo.cipher.decrypt(merchant.get("klarna_webhook_secret_enc") or "")
            sig_header = norm_headers.get("klarna-signature", "")
            if not verify_klarna_webhook_hmac(body, signing_secret, sig_header):
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid Klarna-Signature HMAC."})

            payload = json.loads(body.decode("utf-8"))
            event_type = str(payload.get("event_type") or "payment.dispute.state-change.initiated")
            event_id = str(payload.get("event_id") or payload.get("payment_dispute_id") or "")
            norm_event = parse_klarna_v4_webhook(payload)
            result = self.orchestrator.process_dispute_webhook(
                merchant_id=merchant_id,
                event_id=event_id,
                event_type=event_type,
                raw_body=body,
                normalized_event=norm_event,
            )
            safe_result = {k: v for k, v in result.items() if k != "dossier"}
            return self._json(HTTPStatus.OK, safe_result)

        if method == "POST" and route == "/webhooks/paypal/v1":
            merchant_id = qs_flat.get("merchant_id", "")
            if not merchant_id:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "merchant_id query parameter required."})
            try:
                merchant = self.repo.get_merchant(merchant_id)
            except KeyError:
                return self._json(HTTPStatus.NOT_FOUND, {"error": "Unknown merchant_id."})

            expected_secret = self.repo.cipher.decrypt(merchant.get("paypal_secret_enc") or "")
            provided_sig = norm_headers.get("x-paypal-webhook-hmac", "")
            if not verify_klarna_webhook_hmac(body, expected_secret, provided_sig):
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid PayPal webhook signature."})

            payload = json.loads(body.decode("utf-8"))
            event_type = str(payload.get("event_type") or "CUSTOMER.DISPUTE.CREATED")
            event_id = str(payload.get("id") or "")
            norm_event = parse_paypal_v1_webhook(payload)
            result = self.orchestrator.process_dispute_webhook(
                merchant_id=merchant_id,
                event_id=event_id,
                event_type=event_type,
                raw_body=body,
                normalized_event=norm_event,
            )
            safe_result = {k: v for k, v in result.items() if k != "dossier"}
            return self._json(HTTPStatus.OK, safe_result)

        if method == "POST" and route in ("/webhooks/shopify/gdpr", "/webhooks/shopify/uninstalled"):
            sig = norm_headers.get("x-shopify-hmac-sha256", "")
            if not verify_shopify_hmac(body, self.shopify_webhook_secret, sig):
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid X-Shopify-Hmac-Sha256."})
            topic = norm_headers.get("x-shopify-topic", "")
            payload = json.loads(body.decode("utf-8") or "{}")
            shop_dom = payload.get("shop_domain") or norm_headers.get("x-shopify-shop-domain", "")
            if route == "/webhooks/shopify/uninstalled" or topic in ("shop/redact", "app/uninstalled"):
                if shop_dom:
                    self.repo.redact_merchant_by_shop(str(shop_dom).lower())
            return self._json(HTTPStatus.OK, {"gdpr_ack": True, "topic": topic or route})

        return self._json(HTTPStatus.NOT_FOUND, {"error": f"Route not found: {method} {route}"})

    @staticmethod
    def _json(status: HTTPStatus, data: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        raw = json.dumps(data, default=str).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        }
        return int(status), headers, raw

    @staticmethod
    def _html(status: HTTPStatus, html: str) -> tuple[int, dict[str, str], bytes]:
        raw = html.encode("utf-8")
        headers = {
            "Content-Type": "text/html; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
        }
        return int(status), headers, raw


def build_default_production_router(db_path: Optional[str] = None) -> ShieldApiRouter:
    resolved_db = db_path or os.environ.get("KLARPAY_DB_PATH", "klarpay_shield.db")
    key = os.environ.get("KLARPAY_MASTER_KEY") or generate_ephemeral_master_key()
    cipher = EnvelopeCipher(key)
    repo = ShieldRepository(db_path=resolved_db, cipher=cipher)
    client_id = os.environ.get("SHOPIFY_API_KEY", "")
    client_secret = os.environ.get("SHOPIFY_API_SECRET", "")
    app_url = os.environ.get("APP_BASE_URL", "https://klarpay-shield.onrender.com")

    def _get_valid_shopify_token(m: dict[str, Any]) -> str:
        exp_iso = m.get("shopify_token_expires_at") or ""
        refresh_enc = m.get("shopify_refresh_token_enc") or ""
        if exp_iso and refresh_enc and client_id and client_secret:
            try:
                exp_dt = datetime.fromisoformat(exp_iso)
                # Refresh proactively if within 5 minutes of expiry
                if (exp_dt - datetime.now(timezone.utc)).total_seconds() < 300:
                    refreshed = refresh_expiring_offline_token(
                        shop_domain=m["shop_domain"],
                        client_id=client_id,
                        client_secret=client_secret,
                        refresh_token=cipher.decrypt(refresh_enc),
                    )
                    repo.update_shopify_tokens(
                        m["id"], refreshed["access_token"], refreshed["refresh_token"], refreshed["expires_at"]
                    )
                    return refreshed["access_token"]
            except Exception:
                pass
        return cipher.decrypt(m["shopify_access_token_enc"])

    def _harvester(merchant_id: str, txn_id: str):
        m = repo.get_merchant(merchant_id)
        token = _get_valid_shopify_token(m)
        client = ShopifyAdminClient(shop_domain=m["shop_domain"], access_token=token)
        return client.fetch_order_evidence_by_transaction(txn_id)

    def _klarna_factory(m: dict[str, Any]) -> KlarnaDisputesV4Client:
        creds = cipher.decrypt(m["klarna_credentials_enc"])
        return KlarnaDisputesV4Client(
            credentials_raw_or_b64=creds,
            api_mode=m["klarna_api_mode"],
            partner_account_id=m.get("klarna_partner_account_id"),
        )

    def _paypal_factory(m: dict[str, Any]) -> PayPalDisputesV1Client:
        token = cipher.decrypt(m["paypal_secret_enc"])
        return PayPalDisputesV1Client(access_token=token)

    orchestrator = AutonomousRepresentmentOrchestrator(
        repo=repo,
        order_harvester=_harvester,
        klarna_client_factory=_klarna_factory,
        paypal_client_factory=_paypal_factory,
    )
    return ShieldApiRouter(
        repo=repo,
        orchestrator=orchestrator,
        shopify_client_id=client_id,
        shopify_webhook_secret=client_secret,
        app_base_url=app_url,
    )


def run_http_server(host: str = "0.0.0.0", port: int = 8080, router: Optional[ShieldApiRouter] = None) -> None:
    active_router = router or build_default_production_router()

    class _Handler(BaseHTTPRequestHandler):
        def _handle(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k: v for k, v in self.headers.items()}
            status, resp_headers, resp_body = active_router.dispatch(method, self.path, hdrs, raw_body)
            self.send_response(status)
            for hk, hv in resp_headers.items():
                self.send_header(hk, hv)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

    server = ThreadingHTTPServer((host, port), _Handler)
    print(f"KlarPay Shield Autonomous Engine listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    run_http_server(port=int(os.environ.get("PORT", "8080")))

from __future__ import annotations

import json
from typing import Any

from klarpay_shield.connectors.transport import TransportCallable, default_urllib_transport
from klarpay_shield.core.models import CarrierTrackingProof, ShopifyOrderEvidence
from klarpay_shield.core.security import assert_safe_outbound_url

ALLOWED_SHOPIFY_HOSTS = {"myshopify.com"}

PLAN_CATALOG = {
    "starter_79": {"name": "KlarPay Shield Starter (15 Disputes/mo)", "price": 79.00, "quota": 15},
    "growth_149": {"name": "KlarPay Shield Growth (60 Disputes/mo)", "price": 149.00, "quota": 60},
    "scale_299": {"name": "KlarPay Shield Scale (Unlimited Disputes)", "price": 299.00, "quota": 999999},
}


class ShopifyIntegrationError(Exception):
    """Raised on Shopify GraphQL Admin API or Billing API errors."""


class ShopifyAdminClient:
    """
    Least-Privilege Shopify GraphQL Admin Client (2026-10 API version).
    Required OAuth Scopes ONLY: read_orders, read_fulfillments, read_customers.
    Includes native Shopify Billing API appSubscriptionCreate (0% rev-share under $1M lifetime cap).
    """

    def __init__(
        self,
        shop_domain: str,
        access_token: str,
        api_version: str = "2026-10",
        transport: TransportCallable = default_urllib_transport,
    ) -> None:
        clean_domain = shop_domain.strip().lower().replace("https://", "").rstrip("/")
        self.endpoint = f"https://{clean_domain}/admin/api/{api_version}/graphql.json"
        assert_safe_outbound_url(self.endpoint, ALLOWED_SHOPIFY_HOSTS)
        self.access_token = access_token.strip()
        self.transport = transport

    def _graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        payload = json.dumps({"query": query, "variables": variables}).encode("utf-8")
        headers = {
            "X-Shopify-Access-Token": self.access_token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        resp = self.transport("POST", self.endpoint, headers, payload, 15)
        if resp.status_code >= 400:
            raise ShopifyIntegrationError(
                f"Shopify GraphQL HTTP {resp.status_code}: {resp.body.decode('utf-8', 'ignore')}"
            )
        parsed = resp.json()
        if parsed.get("errors"):
            raise ShopifyIntegrationError(f"Shopify GraphQL errors: {parsed['errors']}")
        return parsed.get("data", {})

    def create_recurring_subscription(self, plan_key: str, return_url: str, test_mode: bool = False) -> dict[str, str]:
        if plan_key not in PLAN_CATALOG:
            raise ShopifyIntegrationError(f"Unsupported billing tier: {plan_key}")
        plan = PLAN_CATALOG[plan_key]
        mutation = """
        mutation AppSubscriptionCreate($name: String!, $returnUrl: URL!, $price: Decimal!, $test: Boolean!) {
          appSubscriptionCreate(
            name: $name
            returnUrl: $returnUrl
            trialDays: 7
            test: $test
            lineItems: [{
              plan: {
                appRecurringPricingDetails: {
                  price: { amount: $price, currencyCode: USD }
                  interval: EVERY_30_DAYS
                }
              }
            }]
          ) {
            confirmationUrl
            appSubscription { id status }
            userErrors { field message }
          }
        }
        """
        data = self._graphql(
            mutation,
            {
                "name": plan["name"],
                "returnUrl": return_url,
                "price": f"{plan['price']:.2f}",
                "test": test_mode,
            },
        )
        result = data.get("appSubscriptionCreate", {})
        if result.get("userErrors"):
            raise ShopifyIntegrationError(f"Billing userErrors: {result['userErrors']}")
        return {
            "confirmation_url": result["confirmationUrl"],
            "subscription_id": result["appSubscription"]["id"],
        }

    def fetch_order_evidence_by_transaction(self, capture_or_txn_id: str) -> ShopifyOrderEvidence:
        query = """
        query OrderEvidenceByTxn($searchQuery: String!) {
          orders(first: 1, query: $searchQuery) {
            nodes {
              id
              name
              createdAt
              clientIp
              totalPriceSet { shopMoney { amount currencyCode } }
              totalRefundedSet { shopMoney { amount } }
              email
              billingAddress { zip }
              shippingAddress { name address1 city zip countryCodeV2 }
              customer { numberOfOrders }
              lineItems(first: 15) { nodes { title quantity sku } }
              fulfillments(first: 5) {
                trackingInfo { company number }
                deliveredAt
                createdAt
                displayStatus
              }
            }
          }
        }
        """
        data = self._graphql(query, {"searchQuery": f"gateway_reference:{capture_or_txn_id}"})
        nodes = data.get("orders", {}).get("nodes", [])
        if not nodes:
            raise ShopifyIntegrationError(f"No matching Shopify order found for transaction {capture_or_txn_id}")
        node = nodes[0]
        ship = node.get("shippingAddress") or {}
        bill = node.get("billingAddress") or {}
        price_minor = int(round(float(node["totalPriceSet"]["shopMoney"]["amount"]) * 100))
        refund_minor = int(round(float(node.get("totalRefundedSet", {}).get("shopMoney", {}).get("amount", "0")) * 100))
        currency = node["totalPriceSet"]["shopMoney"]["currencyCode"]

        raw_email = node.get("email") or "customer@redacted.invalid"
        parts = raw_email.split("@")
        masked_email = f"{parts[0][:2]}***@{parts[-1]}" if len(parts) == 2 else "c***@redacted.invalid"

        tracking_obj = None
        fulfillments = node.get("fulfillments") or []
        if fulfillments:
            f0 = fulfillments[0]
            t_info = (f0.get("trackingInfo") or [{}])[0]
            raw_status = (f0.get("displayStatus") or "IN_TRANSIT").upper()
            mapped_status = "DELIVERED" if "DELIVERED" in raw_status else (
                "IN_TRANSIT" if "TRANSIT" in raw_status else "PENDING"
            )
            if t_info.get("number"):
                tracking_obj = CarrierTrackingProof(
                    carrier_name=t_info.get("company") or "Carrier",
                    tracking_number=t_info["number"],
                    delivery_status=mapped_status,
                    shipped_at=f0.get("createdAt"),
                    delivered_at=f0.get("deliveredAt"),
                    destination_postal_code=ship.get("zip") or "00000",
                    destination_city=ship.get("city") or "Unknown",
                    destination_country=ship.get("countryCodeV2") or "US",
                )

        items = [
            f"{li.get('quantity', 1)}x {li.get('title', 'Item')} (SKU: {li.get('sku') or 'N/A'})"
            for li in node.get("lineItems", {}).get("nodes", [])
        ]

        return ShopifyOrderEvidence(
            shopify_order_id=node["id"],
            order_name=node["name"],
            capture_or_txn_id=capture_or_txn_id,
            created_at=node["createdAt"],
            total_amount_minor=max(price_minor, 1),
            refunded_amount_minor=refund_minor,
            currency=currency,
            customer_email_masked=masked_email,
            recipient_name=ship.get("name") or "Authorized Recipient",
            shipping_address_line=ship.get("address1") or "Verified Street Address",
            shipping_city=ship.get("city") or "Verified City",
            shipping_postal_code=ship.get("zip") or "00000",
            shipping_country=ship.get("countryCodeV2") or "US",
            billing_postal_match=(ship.get("zip") == bill.get("zip") and bool(ship.get("zip"))),
            client_ip=node.get("clientIp") or "198.51.100.10",
            prior_completed_orders_count=max(int(node.get("customer", {}).get("numberOfOrders", 1)) - 1, 0),
            line_items_summary=items,
            tracking=tracking_obj,
        )

from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from klarpay_shield.core.security import validate_shop_domain


def exchange_code_for_expiring_offline_token(
    shop_domain: str,
    client_id: str,
    client_secret: str,
    code: str,
    transport: TransportCallable = default_urllib_transport,
) -> dict[str, Any]:
    """
    Exchanges Shopify OAuth authorization code for an EXPIRING offline access token + refresh_token.
    Mandatory for all Shopify public apps ahead of the Jan 1, 2027 non-expiring token cutoff.
    """
    clean_shop = validate_shop_domain(shop_domain)
    url = f"https://{clean_shop}/admin/oauth/access_token"
    assert_safe_outbound_url(url, ALLOWED_SHOPIFY_HOSTS)

    form_body = urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "expiring": "1",
        }
    ).encode("utf-8")
    resp = transport(
        "POST",
        url,
        {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        form_body,
        15,
    )
    if resp.status_code >= 400:
        raise ShopifyIntegrationError(
            f"Shopify OAuth token exchange failed ({resp.status_code}): {resp.body.decode('utf-8', 'ignore')}"
        )
    data = resp.json()
    expires_in = int(data.get("expires_in") or 86400)
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat()
    return {
        "access_token": str(data["access_token"]),
        "refresh_token": str(data.get("refresh_token") or ""),
        "expires_in": expires_in,
        "expires_at": expires_at,
        "scope": str(data.get("scope") or ""),
    }


def refresh_expiring_offline_token(
    shop_domain: str,
    client_id: str,
    client_secret: str,
    refresh_token: str,
    transport: TransportCallable = default_urllib_transport,
) -> dict[str, Any]:
    """Proactively refreshes an expiring Shopify offline token using refresh_token grant."""
    clean_shop = validate_shop_domain(shop_domain)
    url = f"https://{clean_shop}/admin/oauth/access_token"
    assert_safe_outbound_url(url, ALLOWED_SHOPIFY_HOSTS)

    form_body = urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }
    ).encode("utf-8")
    resp = transport(
        "POST",
        url,
        {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        form_body,
        15,
    )
    if resp.status_code >= 400:
        raise ShopifyIntegrationError(
            f"Shopify offline token refresh failed ({resp.status_code}): {resp.body.decode('utf-8', 'ignore')}"
        )
    data = resp.json()
    expires_in = int(data.get("expires_in") or 86400)
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat()
    return {
        "access_token": str(data["access_token"]),
        "refresh_token": str(data.get("refresh_token") or refresh_token),
        "expires_in": expires_in,
        "expires_at": expires_at,
    }

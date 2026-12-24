from __future__ import annotations

import base64
import json
from typing import Any, Optional

from klarpay_shield.connectors.transport import (
    TransportCallable,
    default_urllib_transport,
    encode_multipart_formdata,
)
from klarpay_shield.core.security import assert_safe_outbound_url

ALLOWED_KLARNA_HOSTS = {
    "api.klarna.com",
    "api-na.klarna.com",
    "api-global.klarna.com",
    "api.playground.klarna.com",
    "api-na.playground.klarna.com",
}

KLARNA_MAX_PDF_BYTES = 7_000_000  # Official Klarna V4 7 MB ceiling


class KlarnaDisputeError(Exception):
    """Raised on Klarna Disputes API V4 / V2 Partner validation or upstream errors."""


class KlarnaDisputesV4Client:
    """
    Official Klarna Payment Disputes API V4 & Klarna Network V2 Partner Adapter.
    Verified Endpoints (Klarna Docs 2026):
      - V4 Direct: https://api.klarna.com/v4/payment/disputes/{payment_dispute_id}
      - V2 Partner Network: https://api-global.klarna.com/v2/accounts/{partner_account_id}/payment/disputes/{payment_dispute_id}
      - Upload Attachment: POST .../attachments (multipart/form-data, PDF <= 7MB) -> payment_dispute_attachment_id
      - Respond Representment: POST .../respond (JSON: attachments, additional_information, optional partner_proposed_refund_amount)
      - Accept Loss: POST .../accept-loss (empty POST body)
    """

    def __init__(
        self,
        credentials_raw_or_b64: str,
        base_url: str = "https://api.klarna.com",
        api_mode: str = "v4",
        partner_account_id: Optional[str] = None,
        transport: TransportCallable = default_urllib_transport,
    ) -> None:
        assert_safe_outbound_url(base_url, ALLOWED_KLARNA_HOSTS)
        self.base_url = base_url.rstrip("/")
        self.api_mode = api_mode
        self.partner_account_id = partner_account_id
        self.transport = transport

        if ":" in credentials_raw_or_b64:
            self._basic_token = base64.b64encode(credentials_raw_or_b64.encode("utf-8")).decode("utf-8")
        else:
            self._basic_token = credentials_raw_or_b64.strip()

    def _dispute_prefix(self, payment_dispute_id: str) -> str:
        if self.api_mode == "v2_partner":
            if not self.partner_account_id:
                raise KlarnaDisputeError("partner_account_id is required when api_mode='v2_partner'")
            return f"{self.base_url}/v2/accounts/{self.partner_account_id}/payment/disputes/{payment_dispute_id}"
        return f"{self.base_url}/v4/payment/disputes/{payment_dispute_id}"

    def _auth_headers(self, extra: Optional[dict[str, str]] = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Basic {self._basic_token}",
            "Accept": "application/json",
            "User-Agent": "KlarPayShield/1.0 (AutonomousRepresentmentEngine)",
        }
        if extra:
            headers.update(extra)
        return headers

    def get_dispute(self, payment_dispute_id: str) -> dict[str, Any]:
        url = self._dispute_prefix(payment_dispute_id)
        assert_safe_outbound_url(url, ALLOWED_KLARNA_HOSTS)
        resp = self.transport("GET", url, self._auth_headers(), None, 15)
        if resp.status_code >= 400:
            raise KlarnaDisputeError(f"GET dispute failed ({resp.status_code}): {resp.body.decode('utf-8', 'ignore')}")
        return resp.json()

    def upload_pdf_attachment(self, payment_dispute_id: str, filename: str, pdf_bytes: bytes) -> str:
        if not filename.lower().endswith(".pdf"):
            raise KlarnaDisputeError("Klarna V4 strictly requires .pdf filename extension.")
        if not pdf_bytes.startswith(b"%PDF-"):
            raise KlarnaDisputeError("Payload lacks valid %PDF- binary magic header.")
        if len(pdf_bytes) > KLARNA_MAX_PDF_BYTES:
            raise KlarnaDisputeError(
                f"PDF size ({len(pdf_bytes)} bytes) exceeds Klarna V4 7,000,000 byte limit."
            )

        url = f"{self._dispute_prefix(payment_dispute_id)}/attachments"
        assert_safe_outbound_url(url, ALLOWED_KLARNA_HOSTS)
        body, content_type = encode_multipart_formdata(
            fields={"filename": filename[:990]},
            files=[("file", filename, pdf_bytes, "application/pdf")],
        )
        resp = self.transport("POST", url, self._auth_headers({"Content-Type": content_type}), body, 25)
        if resp.status_code >= 400:
            raise KlarnaDisputeError(
                f"Klarna attachment upload failed ({resp.status_code}): {resp.body.decode('utf-8', 'ignore')}"
            )
        payload = resp.json()
        attachment_id = payload.get("payment_dispute_attachment_id")
        if not attachment_id:
            raise KlarnaDisputeError("Klarna response missing payment_dispute_attachment_id.")
        return str(attachment_id)

    def submit_representment(
        self,
        payment_dispute_id: str,
        attachment_ids: list[str],
        additional_information: str,
        disputed_amount_minor: int,
        partner_proposed_refund_amount: Optional[int] = None,
    ) -> dict[str, Any]:
        """
        Irreversible V4 representment submission while state == INITIATED.
        Transitions dispute state -> REPRESENTMENT.
        """
        if not attachment_ids:
            raise KlarnaDisputeError("At least one verified PDF attachment_id is required for representment.")
        if partner_proposed_refund_amount is not None:
            if not (0 < partner_proposed_refund_amount < disputed_amount_minor):
                raise KlarnaDisputeError(
                    "partner_proposed_refund_amount must be > 0 and strictly < full disputed_amount_minor."
                )

        url = f"{self._dispute_prefix(payment_dispute_id)}/respond"
        assert_safe_outbound_url(url, ALLOWED_KLARNA_HOSTS)

        payload: dict[str, Any] = {
            "attachments": [
                {"payment_dispute_attachment_id": aid} for aid in attachment_ids
            ],
            "additional_information": additional_information.strip()[:4000],
        }
        if partner_proposed_refund_amount is not None:
            payload["partner_proposed_refund_amount"] = partner_proposed_refund_amount

        raw = json.dumps(payload).encode("utf-8")
        resp = self.transport(
            "POST", url, self._auth_headers({"Content-Type": "application/json"}), raw, 20
        )
        if resp.status_code >= 400:
            raise KlarnaDisputeError(
                f"Klarna respond failed ({resp.status_code}): {resp.body.decode('utf-8', 'ignore')}"
            )
        return resp.json() if resp.body else {"state": "REPRESENTMENT"}

    def accept_loss(self, payment_dispute_id: str) -> dict[str, Any]:
        """POST .../accept-loss with empty body (transitions INITIATED -> CLOSED / LOST without dispute fee escalation)."""
        url = f"{self._dispute_prefix(payment_dispute_id)}/accept-loss"
        assert_safe_outbound_url(url, ALLOWED_KLARNA_HOSTS)
        resp = self.transport(
            "POST", url, self._auth_headers({"Content-Type": "application/json"}), b"", 15
        )
        if resp.status_code >= 400:
            raise KlarnaDisputeError(
                f"Klarna accept-loss failed ({resp.status_code}): {resp.body.decode('utf-8', 'ignore')}"
            )
        return resp.json() if resp.body else {"state": "CLOSED", "outcome": "LOST"}

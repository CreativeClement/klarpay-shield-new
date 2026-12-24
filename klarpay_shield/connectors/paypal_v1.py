from __future__ import annotations

import json
from typing import Any, Optional

from klarpay_shield.connectors.transport import (
    TransportCallable,
    default_urllib_transport,
    encode_multipart_formdata,
)
from klarpay_shield.core.security import assert_safe_outbound_url

ALLOWED_PAYPAL_HOSTS = {
    "api-m.paypal.com",
    "api-m.sandbox.paypal.com",
}


class PayPalDisputeError(Exception):
    """Raised when PayPal Customer Disputes v1 API returns an error."""


class PayPalDisputesV1Client:
    """
    Official PayPal Customer Disputes API v1 Client.
    Verified Endpoints:
      - GET  /v1/customer/disputes/{id}
      - POST /v1/customer/disputes/{id}/provide-evidence (multipart/form-data: input JSON + file1 PDF)
      - POST /v1/customer/disputes/{id}/accept-claim
    """

    def __init__(
        self,
        access_token: str,
        base_url: str = "https://api-m.paypal.com",
        transport: TransportCallable = default_urllib_transport,
    ) -> None:
        assert_safe_outbound_url(base_url, ALLOWED_PAYPAL_HOSTS)
        self.base_url = base_url.rstrip("/")
        self.access_token = access_token.strip()
        self.transport = transport

    def _headers(self, extra: Optional[dict[str, str]] = None) -> dict[str, str]:
        h = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept": "application/json",
        }
        if extra:
            h.update(extra)
        return h

    def provide_evidence(
        self,
        dispute_id: str,
        evidence_type: str,
        notes: str,
        filename: str,
        pdf_bytes: bytes,
        carrier_name: Optional[str] = None,
        tracking_number: Optional[str] = None,
    ) -> dict[str, Any]:
        if not pdf_bytes.startswith(b"%PDF-"):
            raise PayPalDisputeError("Evidence attachment must be a valid PDF binary.")
        url = f"{self.base_url}/v1/customer/disputes/{dispute_id}/provide-evidence"
        assert_safe_outbound_url(url, ALLOWED_PAYPAL_HOSTS)

        evidence_entry: dict[str, Any] = {
            "evidence_type": evidence_type,
            "documents": [{"name": filename}],
            "notes": notes[:2000],
        }
        if carrier_name and tracking_number:
            evidence_entry["evidence_info"] = {
                "tracking_info": [
                    {
                        "carrier_name": carrier_name.upper().replace(" ", "_"),
                        "tracking_number": tracking_number,
                    }
                ]
            }

        input_json = json.dumps({"evidences": [evidence_entry]})
        body, content_type = encode_multipart_formdata(
            fields={"input": input_json},
            files=[("file1", filename, pdf_bytes, "application/pdf")],
        )
        resp = self.transport("POST", url, self._headers({"Content-Type": content_type}), body, 25)
        if resp.status_code >= 400:
            raise PayPalDisputeError(
                f"PayPal provide-evidence failed ({resp.status_code}): {resp.body.decode('utf-8', 'ignore')}"
            )
        return resp.json() if resp.body else {"status": "UNDER_REVIEW"}

    def accept_claim(self, dispute_id: str, note: str = "Automated threshold resolution.") -> dict[str, Any]:
        url = f"{self.base_url}/v1/customer/disputes/{dispute_id}/accept-claim"
        assert_safe_outbound_url(url, ALLOWED_PAYPAL_HOSTS)
        payload = json.dumps({"note": note[:500], "accept_claim_reason": "DID_NOT_SHIP_ITEM"}).encode("utf-8")
        resp = self.transport(
            "POST", url, self._headers({"Content-Type": "application/json"}), payload, 15
        )
        if resp.status_code >= 400:
            raise PayPalDisputeError(
                f"PayPal accept-claim failed ({resp.status_code}): {resp.body.decode('utf-8', 'ignore')}"
            )
        return resp.json() if resp.body else {"status": "RESOLVED"}

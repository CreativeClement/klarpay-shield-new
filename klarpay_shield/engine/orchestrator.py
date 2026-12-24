from __future__ import annotations

import hashlib
import uuid
from typing import Any, Callable, Optional

from klarpay_shield.connectors.klarna_v4 import KlarnaDisputesV4Client
from klarpay_shield.connectors.paypal_v1 import PayPalDisputesV1Client
from klarpay_shield.core.models import (
    DisputeProvider,
    DisputeState,
    NormalizedDisputeEvent,
    ShopifyOrderEvidence,
    TriageOutcome,
)
from klarpay_shield.core.repository import ShieldRepository
from klarpay_shield.core.security import compute_idempotency_key
from klarpay_shield.engine.pdf_compiler import compile_evidence_dossier_pdf
from klarpay_shield.engine.rebuttal_verifier import LLMCallable, synthesize_verified_rebuttal
from klarpay_shield.engine.triage import evaluate_dispute_triage


class AutonomousRepresentmentOrchestrator:
    """
    Zero-human autonomous pipeline coordinating:
      1. Replay-safe webhook ingestion
      2. Scoped Shopify + Carrier evidence harvesting
      3. Deterministic readiness triage (Green / Yellow / Red)
      4. Bounded LLM synthesis + Hard anti-hallucination verification gate
      5. Compliant <=7MB PDF dossier compilation
      6. Two-step Klarna V4 (attachments -> respond) or PayPal v1 (provide-evidence) submission
      7. Immutable compliance audit logging
    """

    def __init__(
        self,
        repo: ShieldRepository,
        order_harvester: Callable[[str, str], ShopifyOrderEvidence],
        klarna_client_factory: Callable[[dict[str, Any]], KlarnaDisputesV4Client],
        paypal_client_factory: Callable[[dict[str, Any]], PayPalDisputesV1Client],
        llm_generator: Optional[LLMCallable] = None,
    ) -> None:
        self.repo = repo
        self.order_harvester = order_harvester
        self.klarna_client_factory = klarna_client_factory
        self.paypal_client_factory = paypal_client_factory
        self.llm_generator = llm_generator

    def process_dispute_webhook(
        self,
        merchant_id: str,
        event_id: str,
        event_type: str,
        raw_body: bytes,
        normalized_event: NormalizedDisputeEvent,
    ) -> dict[str, Any]:
        idem_key = compute_idempotency_key(normalized_event.provider.value, event_id, raw_body)
        payload_hash = hashlib.sha256(raw_body).hexdigest()

        is_fresh = self.repo.record_webhook_once(
            idempotency_key=idem_key,
            provider=normalized_event.provider.value,
            event_type=event_type,
            payload_sha256=payload_hash,
        )
        if not is_fresh:
            return {"status": "DUPLICATE_IGNORED", "idempotency_key": idem_key}

        merchant = self.repo.get_merchant(merchant_id)
        dispute_row, _ = self.repo.create_or_get_dispute(
            dispute_uuid=f"dsp_{uuid.uuid4().hex[:16]}",
            merchant_id=merchant_id,
            event=normalized_event,
        )
        dispute_pk = dispute_row["id"]
        self.repo.append_audit_log(
            dispute_pk,
            actor="WEBHOOK_INGESTOR",
            action="DISPUTE_INITIATED",
            details={"event_type": event_type, "external_id": normalized_event.external_dispute_id},
        )

        # Quota guard
        if merchant["cases_used_this_cycle"] >= merchant["monthly_case_quota"]:
            self.repo.append_audit_log(
                dispute_pk,
                actor="BILLING_GUARD",
                action="QUOTA_EXCEEDED_HOLD",
                details={"tier": merchant["billing_tier"], "quota": merchant["monthly_case_quota"]},
            )
            return {"status": "HELD_QUOTA_EXCEEDED", "dispute_id": dispute_pk}

        # Step 1: Harvest Evidence from Shopify + Carrier
        evidence = self.order_harvester(merchant_id, normalized_event.capture_or_txn_id)
        self.repo.append_audit_log(
            dispute_pk,
            actor="EVIDENCE_HARVESTER",
            action="SHOPIFY_ORDER_MATCHED",
            details={
                "order_name": evidence.order_name,
                "has_tracking": evidence.tracking is not None,
                "delivery_status": evidence.tracking.delivery_status if evidence.tracking else "NONE",
            },
        )

        # Step 2: Deterministic Readiness Triage
        triage = evaluate_dispute_triage(
            dispute=normalized_event,
            evidence=evidence,
            auto_accept_loss_minor=int(merchant["auto_accept_loss_minor"]),
        )
        self.repo.append_audit_log(
            dispute_pk,
            actor="TRIAGE_ENGINE",
            action=triage.outcome.value,
            details={"confidence": triage.confidence_score, "rationale": triage.rationale},
        )

        # Branch A: Red -> Auto Accept Loss (Prevents escalated arbitration fees)
        if triage.outcome == TriageOutcome.RED_AUTO_ACCEPT_LOSS:
            if normalized_event.provider == DisputeProvider.KLARNA:
                k_client = self.klarna_client_factory(merchant)
                k_client.accept_loss(normalized_event.external_dispute_id)
            else:
                p_client = self.paypal_client_factory(merchant)
                p_client.accept_claim(normalized_event.external_dispute_id)

            updated = self.repo.update_dispute_resolution(
                dispute_pk,
                state=DisputeState.ACCEPTED_LOSS,
                shopify_order_id=evidence.shopify_order_id,
                shopify_order_name=evidence.order_name,
                triage_decision=triage.outcome.value,
                increment_quota_for_merchant=merchant_id,
            )
            return {"status": "AUTO_ACCEPTED_LOSS", "dispute": updated}

        # Branch B: Yellow -> Hold for in-transit delivery scan
        if triage.outcome in (TriageOutcome.YELLOW_HOLD_TRANSIT, TriageOutcome.MANUAL_REVIEW):
            target_state = (
                DisputeState.HOLD_IN_TRANSIT
                if triage.outcome == TriageOutcome.YELLOW_HOLD_TRANSIT
                else DisputeState.READY
            )
            updated = self.repo.update_dispute_resolution(
                dispute_pk,
                state=target_state,
                shopify_order_id=evidence.shopify_order_id,
                shopify_order_name=evidence.order_name,
                triage_decision=triage.outcome.value,
            )
            return {"status": triage.outcome.value, "dispute": updated}

        # Branch C: Green -> Synthesize + Hard-Verify + Compile <=7MB PDF + Submit Representment
        rebuttal_text, rebuttal_source, violations = synthesize_verified_rebuttal(
            dispute=normalized_event,
            evidence=evidence,
            llm_generator=self.llm_generator,
        )
        if violations:
            self.repo.append_audit_log(
                dispute_pk,
                actor="FACT_VERIFIER",
                action="LLM_STRIPPED_FALLBACK_APPLIED",
                details={"violations": violations},
            )

        dossier = compile_evidence_dossier_pdf(
            dispute=normalized_event,
            evidence=evidence,
            rebuttal_text=rebuttal_text,
            rebuttal_source=rebuttal_source,
            shop_domain=merchant["shop_domain"],
        )

        attachment_ref = ""
        if normalized_event.provider == DisputeProvider.KLARNA:
            k_client = self.klarna_client_factory(merchant)
            attachment_ref = k_client.upload_pdf_attachment(
                payment_dispute_id=normalized_event.external_dispute_id,
                filename=dossier.filename,
                pdf_bytes=dossier.pdf_bytes,
            )
            k_client.submit_representment(
                payment_dispute_id=normalized_event.external_dispute_id,
                attachment_ids=[attachment_ref],
                additional_information=dossier.rebuttal_text,
                disputed_amount_minor=normalized_event.amount_minor,
                partner_proposed_refund_amount=normalized_event.partner_proposed_refund_minor,
            )
        else:
            p_client = self.paypal_client_factory(merchant)
            ev_type = "PROOF_OF_REFUND" if evidence.refunded_amount_minor >= normalized_event.amount_minor else "PROOF_OF_FULFILLMENT"
            p_client.provide_evidence(
                dispute_id=normalized_event.external_dispute_id,
                evidence_type=ev_type,
                notes=dossier.rebuttal_text,
                filename=dossier.filename,
                pdf_bytes=dossier.pdf_bytes,
                carrier_name=evidence.tracking.carrier_name if evidence.tracking else None,
                tracking_number=evidence.tracking.tracking_number if evidence.tracking else None,
            )
            attachment_ref = f"paypal_doc:{dossier.filename}"

        updated = self.repo.update_dispute_resolution(
            dispute_pk,
            state=DisputeState.REPRESENTMENT,
            shopify_order_id=evidence.shopify_order_id,
            shopify_order_name=evidence.order_name,
            triage_decision=triage.outcome.value,
            attachment_id=attachment_ref,
            pdf_sha256=dossier.sha256_hex,
            pdf_bytes=dossier.byte_length,
            rebuttal_source=dossier.rebuttal_source,
            rebuttal_text=dossier.rebuttal_text,
            increment_quota_for_merchant=merchant_id,
        )
        self.repo.append_audit_log(
            dispute_pk,
            actor="SUBMISSION_EXECUTOR",
            action="REPRESENTMENT_SUBMITTED",
            details={
                "attachment_id": attachment_ref,
                "pdf_bytes": dossier.byte_length,
                "pdf_sha256": dossier.sha256_hex,
                "rebuttal_source": dossier.rebuttal_source,
            },
        )
        return {"status": "REPRESENTMENT_SUBMITTED", "dispute": updated, "dossier": dossier}

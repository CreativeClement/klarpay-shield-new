from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from klarpay_shield.core.models import DisputeState, NormalizedDisputeEvent
from klarpay_shield.core.security import EnvelopeCipher


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ShieldRepository:
    """Transactional persistence layer supporting SQLite WAL out-of-the-box and schema-compatible with Postgres."""

    def __init__(self, db_path: str | Path, cipher: EnvelopeCipher) -> None:
        self.db_path = str(db_path)
        self.cipher = cipher
        self._persistent_conn: Optional[sqlite3.Connection] = None
        if self.db_path == ":memory:":
            self._persistent_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._persistent_conn.row_factory = sqlite3.Row
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._persistent_conn is not None:
            try:
                yield self._persistent_conn
                self._persistent_conn.commit()
            except Exception:
                self._persistent_conn.rollback()
                raise
            return

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        schema_file = Path(__file__).resolve().parents[2] / "migrations" / "001_initial_schema.sql"
        sql = schema_file.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(sql)

    def create_oauth_state(self, state_nonce: str, shop_domain: str, ttl_seconds: int = 600) -> None:
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(seconds=ttl_seconds)).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO oauth_states (state_nonce, shop_domain, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (state_nonce, shop_domain, expires, now.isoformat()),
            )

    def consume_oauth_state(self, state_nonce: str, shop_domain: str) -> bool:
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT shop_domain, expires_at FROM oauth_states WHERE state_nonce = ?",
                (state_nonce,),
            ).fetchone()
            conn.execute("DELETE FROM oauth_states WHERE state_nonce = ?", (state_nonce,))
            if not row:
                return False
            if row["shop_domain"] != shop_domain:
                return False
            exp_dt = datetime.fromisoformat(row["expires_at"])
            return exp_dt >= now

    def upsert_merchant(
        self,
        merchant_id: str,
        shop_domain: str,
        shopify_access_token: str,
        shopify_refresh_token: str = "",
        shopify_token_expires_at: str = "",
        klarna_api_mode: str = "v4",
        klarna_partner_account_id: Optional[str] = None,
        klarna_credentials: Optional[str] = None,
        klarna_webhook_secret: Optional[str] = None,
        paypal_client_id: Optional[str] = None,
        paypal_secret: Optional[str] = None,
        billing_tier: str = "growth_149",
        monthly_case_quota: int = 60,
        auto_accept_loss_minor: int = 2500,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO merchants (
                    id, shop_domain, shopify_access_token_enc, shopify_refresh_token_enc,
                    shopify_token_expires_at, klarna_api_mode,
                    klarna_partner_account_id, klarna_credentials_enc, klarna_webhook_secret_enc,
                    paypal_client_id, paypal_secret_enc, billing_tier, monthly_case_quota,
                    auto_accept_loss_minor, installed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    shop_domain=excluded.shop_domain,
                    shopify_access_token_enc=excluded.shopify_access_token_enc,
                    shopify_refresh_token_enc=CASE WHEN excluded.shopify_refresh_token_enc != '' THEN excluded.shopify_refresh_token_enc ELSE merchants.shopify_refresh_token_enc END,
                    shopify_token_expires_at=CASE WHEN excluded.shopify_token_expires_at != '' THEN excluded.shopify_token_expires_at ELSE merchants.shopify_token_expires_at END,
                    klarna_api_mode=excluded.klarna_api_mode,
                    klarna_partner_account_id=COALESCE(excluded.klarna_partner_account_id, merchants.klarna_partner_account_id),
                    klarna_credentials_enc=CASE WHEN excluded.klarna_credentials_enc != '' THEN excluded.klarna_credentials_enc ELSE merchants.klarna_credentials_enc END,
                    klarna_webhook_secret_enc=CASE WHEN excluded.klarna_webhook_secret_enc != '' THEN excluded.klarna_webhook_secret_enc ELSE merchants.klarna_webhook_secret_enc END,
                    paypal_client_id=COALESCE(excluded.paypal_client_id, merchants.paypal_client_id),
                    paypal_secret_enc=CASE WHEN excluded.paypal_secret_enc != '' THEN excluded.paypal_secret_enc ELSE merchants.paypal_secret_enc END,
                    billing_tier=excluded.billing_tier,
                    monthly_case_quota=excluded.monthly_case_quota,
                    auto_accept_loss_minor=excluded.auto_accept_loss_minor,
                    updated_at=excluded.updated_at
                """,
                (
                    merchant_id,
                    shop_domain,
                    self.cipher.encrypt(shopify_access_token),
                    self.cipher.encrypt(shopify_refresh_token) if shopify_refresh_token else "",
                    shopify_token_expires_at,
                    klarna_api_mode,
                    klarna_partner_account_id,
                    self.cipher.encrypt(klarna_credentials) if klarna_credentials else "",
                    self.cipher.encrypt(klarna_webhook_secret) if klarna_webhook_secret else "",
                    paypal_client_id,
                    self.cipher.encrypt(paypal_secret) if paypal_secret else "",
                    billing_tier,
                    monthly_case_quota,
                    auto_accept_loss_minor,
                    now,
                    now,
                ),
            )
        return self.get_merchant(merchant_id)

    def update_shopify_tokens(
        self, merchant_id: str, access_token: str, refresh_token: str, expires_at_iso: str
    ) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE merchants SET
                    shopify_access_token_enc = ?,
                    shopify_refresh_token_enc = CASE WHEN ? != '' THEN ? ELSE shopify_refresh_token_enc END,
                    shopify_token_expires_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    self.cipher.encrypt(access_token),
                    refresh_token,
                    self.cipher.encrypt(refresh_token) if refresh_token else "",
                    expires_at_iso,
                    now,
                    merchant_id,
                ),
            )

    def redact_merchant_by_shop(self, shop_domain: str) -> bool:
        """Mandatory Shopify GDPR shop/redact & app/uninstalled credential wipe."""
        now = utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE merchants SET
                    shopify_access_token_enc = '',
                    shopify_refresh_token_enc = '',
                    klarna_credentials_enc = '',
                    klarna_webhook_secret_enc = '',
                    paypal_secret_enc = '',
                    auto_submit_enabled = 0,
                    updated_at = ?
                WHERE shop_domain = ?
                """,
                (now, shop_domain),
            )
            return cur.rowcount > 0

    def get_merchant(self, merchant_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM merchants WHERE id = ?", (merchant_id,)).fetchone()
            if not row:
                raise KeyError(f"Merchant not found: {merchant_id}")
            return dict(row)

    def get_merchant_by_shop(self, shop_domain: str) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM merchants WHERE shop_domain = ?", (shop_domain,)).fetchone()
            return dict(row) if row else None

    def record_webhook_once(
        self, idempotency_key: str, provider: str, event_type: str, payload_sha256: str
    ) -> bool:
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT idempotency_key FROM webhook_events WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing:
                return False
            conn.execute(
                """
                INSERT INTO webhook_events (idempotency_key, provider, event_type, payload_sha256, processed_status, received_at)
                VALUES (?, ?, ?, ?, 'ACCEPTED', ?)
                """,
                (idempotency_key, provider, event_type, payload_sha256, utc_now_iso()),
            )
            return True

    def create_or_get_dispute(
        self, dispute_uuid: str, merchant_id: str, event: NormalizedDisputeEvent
    ) -> tuple[dict[str, Any], bool]:
        now = utc_now_iso()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM disputes WHERE provider = ? AND external_dispute_id = ?",
                (event.provider.value, event.external_dispute_id),
            ).fetchone()
            if existing:
                return dict(existing), False

            conn.execute(
                """
                INSERT INTO disputes (
                    id, merchant_id, provider, external_dispute_id, capture_or_txn_id,
                    framework, reason_code, state, amount_minor, currency,
                    deadline_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dispute_uuid,
                    merchant_id,
                    event.provider.value,
                    event.external_dispute_id,
                    event.capture_or_txn_id,
                    event.framework,
                    event.reason_code,
                    DisputeState.INITIATED.value,
                    event.amount_minor,
                    event.currency,
                    event.deadline_iso,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM disputes WHERE id = ?", (dispute_uuid,)).fetchone()
            return dict(row), True

    def update_dispute_resolution(
        self,
        dispute_id: str,
        *,
        state: DisputeState,
        shopify_order_id: Optional[str] = None,
        shopify_order_name: Optional[str] = None,
        triage_decision: Optional[str] = None,
        attachment_id: Optional[str] = None,
        pdf_sha256: Optional[str] = None,
        pdf_bytes: Optional[int] = None,
        rebuttal_source: Optional[str] = None,
        rebuttal_text: Optional[str] = None,
        increment_quota_for_merchant: Optional[str] = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        submitted_at = now if state in (DisputeState.REPRESENTMENT, DisputeState.ACCEPTED_LOSS) else None
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE disputes SET
                    state = ?,
                    shopify_order_id = COALESCE(?, shopify_order_id),
                    shopify_order_name = COALESCE(?, shopify_order_name),
                    triage_decision = COALESCE(?, triage_decision),
                    attachment_id = COALESCE(?, attachment_id),
                    pdf_sha256 = COALESCE(?, pdf_sha256),
                    pdf_bytes = COALESCE(?, pdf_bytes),
                    rebuttal_source = COALESCE(?, rebuttal_source),
                    rebuttal_text = COALESCE(?, rebuttal_text),
                    submitted_at = COALESCE(?, submitted_at),
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    state.value,
                    shopify_order_id,
                    shopify_order_name,
                    triage_decision,
                    attachment_id,
                    pdf_sha256,
                    pdf_bytes,
                    rebuttal_source,
                    rebuttal_text,
                    submitted_at,
                    now,
                    dispute_id,
                ),
            )
            if increment_quota_for_merchant:
                conn.execute(
                    "UPDATE merchants SET cases_used_this_cycle = cases_used_this_cycle + 1, updated_at = ? WHERE id = ?",
                    (now, increment_quota_for_merchant),
                )
            row = conn.execute("SELECT * FROM disputes WHERE id = ?", (dispute_id,)).fetchone()
            return dict(row)

    def append_audit_log(self, dispute_id: str, actor: str, action: str, details: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_logs (dispute_id, actor, action, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (dispute_id, actor, action, json.dumps(details, sort_keys=True), utc_now_iso()),
            )

    def list_disputes(self, merchant_id: Optional[str] = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if merchant_id:
                rows = conn.execute(
                    "SELECT * FROM disputes WHERE merchant_id = ? ORDER BY deadline_at ASC",
                    (merchant_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM disputes ORDER BY deadline_at ASC").fetchall()
            return [dict(r) for r in rows]

    def list_audit_logs(self, dispute_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE dispute_id = ? ORDER BY id ASC",
                (dispute_id,),
            ).fetchall()
            return [dict(r) for r in rows]

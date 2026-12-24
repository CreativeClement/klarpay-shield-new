# SHOPIFY APP STORE SUBMISSION KIT (2026 Rule 4.1–4.5 Compliant)

> **CRITICAL 2026 SHOPIFY REVIEW COMPLIANCE NOTES:**
> - **Rule 4.1.2 (July 2026):** App name leads with our unique brand identifier (`KlarPay Shield: Dispute PDF`) and matches `shopify.app.toml`.
> - **Rule 4.2 & 4.3:** Zero dollar prices, statistics, percentages, or testimonials appear anywhere in the text fields below (all pricing belongs strictly in the Shopify Partner **Managed Pricing** section).
> - **Rule 4.4 (March 2026):** All 1600x900 screenshots show clean cropped app UI with no browser tabs, no desktop wallpapers, and no dollar/percentage claims on feature banners.
> - **Jan 1, 2027 Security Rule:** OAuth flow explicitly requests `expiring=1` offline access tokens with automated `refresh_token` rotation.

---

## 1. App Name & Tagline
- **App Name (max 30 chars):** `KlarPay Shield: Dispute PDF` (27 chars)
- **App Introduction / Subtitle (max 100 chars):** `Automate Klarna Flow 2026 & PayPal dispute evidence PDFs using Shopify order and carrier data.` (94 chars)

## 2. App Details / Description (Copy-Paste)
KlarPay Shield connects your Shopify order and fulfillment records directly to Klarna Disputes Flow 2026 (Disputes API V4) and PayPal Customer Disputes API v1 so your team never misses an irreversible representment deadline.

When a customer opens a payment dispute for an order fulfilled through your store, KlarPay Shield automatically retrieves the matching Shopify order invoice, billing-to-shipping postal match, AVS metadata, repeat customer order count, and carrier delivery tracking proof.

### Key Capabilities
- **Automated Evidence Harvesting:** Pulls read-only Shopify order details, line items, fulfillment timestamps, and carrier tracking numbers immediately upon webhook notification.
- **Deterministic Readiness Triage:** Evaluates delivery scan status and deadline urgency before submission—holding in-transit parcels for automatic pre-deadline rechecks and respecting your configured auto-accept threshold on small claims.
- **Fact-Verified Rebuttal Generation:** Checks every order ID, capture reference, tracking number, date, and currency amount against raw Shopify order data before rendering the executive rebuttal.
- **Compliant Single-File PDF Dossiers:** Compiles structured A4 PDF evidence packets engineered to satisfy Klarna V4 single-submission formatting and file-size rules alongside PayPal Seller Protection documentation standards.
- **Embedded Admin Ledger:** Review live dispute states, audit logs, and cryptographic SHA-256 dossier checksums directly inside Shopify Admin.

## 3. Key Feature Bullets (Max 80 chars each)
1. `Auto-compile compliant PDF evidence dossiers for Klarna V4 & PayPal disputes`
2. `Sync read-only Shopify order, fulfillment, AVS, and carrier tracking records`
3. `Hold in-transit shipments automatically until carrier delivery is confirmed`
4. `Fact-verify every date, tracking number, and order total before submission`
5. `Configure custom auto-accept thresholds to resolve low-value claims cleanly`

## 4. URLs to Paste in Shopify Partner Dashboard
- **App URL:** `https://YOUR-RENDER-SERVICE.onrender.com/console`
- **Allowed Redirection URL:** `https://YOUR-RENDER-SERVICE.onrender.com/auth/shopify/callback`
- **Privacy Policy URL:** `https://YOUR-RENDER-SERVICE.onrender.com/privacy`
- **Terms of Service URL:** `https://YOUR-RENDER-SERVICE.onrender.com/terms`

## 5. Managed Pricing Plans (Enter ONLY in Partner Pricing Tab)
- **Plan 1 — Starter:** `$79 / every 30 days` | 7-day free trial | Up to 15 automated dispute dossiers per month
- **Plan 2 — Growth:** `$149 / every 30 days` | 7-day free trial | Up to 60 automated dispute dossiers per month
- **Plan 3 — Scale:** `$299 / every 30 days` | 7-day free trial | Unlimited automated dispute dossiers

## 6. Reviewer Testing Instructions (Copy-Paste into "Instructions for Reviewer")
1. Click **Install** on your Shopify Development Store to trigger the OAuth 2.0 expiring offline token flow (`/auth/shopify/install` -> `/auth/shopify/callback` with `expiring=1`).
2. Approve one of the Managed Pricing plans (7-day trial / test charge enabled for development stores).
3. Inside the embedded **KlarPay Shield** console in Shopify Admin, click **Simulate V4 Dispute** in the top-right header to preview an end-to-end representment ledger entry and inspect the Readiness Triage & Fee Estimator panels.
4. Under **Gateway API Connection & Auto-Deflect Rules**, enter test sandbox credentials (e.g., `PK_sandbox_test:secret_test` and webhook secret `whsec_test_123`) and click **Encrypt & Activate Webhooks** to verify App Bridge session-token authentication (`Authorization: Bearer <idToken>`) and encrypted credential persistence.
5. Uninstall the app from the development store to verify automatic `app/uninstalled` webhook execution and immediate credential redaction.

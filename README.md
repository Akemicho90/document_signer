# Activation Key Backend (Render + Paystack + Resend)

Zero-dependency Node.js backend that signs offline-verifiable **Ed25519** activation keys (`DS1.<payload>.<signature>`) and emails them via **Resend**.

## Key Format (Compatible with `document-signer`)

Every key is formatted as:

```text
DS1.<base64url(payloadJson)>.<base64url(ed25519Signature)>
```

- **Paid payload:** `{ email, name, plan: "paid", ref, product, issuedAt }`
- **Trial payload:** `{ email, name?, plan: "trial", product, issuedAt, expiresAt }`

`issuedAt` and `expiresAt` are Unix millisecond timestamps (`Date.now()`).

## Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Health check for Render (`200 { status: "ok" }`) |
| `POST` | `/webhooks/paystack` | Verifies `x-paystack-signature` (HMAC-SHA512), signs paid key, sends via Resend |
| `POST` | `/api/request-trial` | Accepts `{ "email": "...", "name"?: "..." }`, signs time-limited trial key, sends via Resend |

> **Why `/webhooks/paystack` waits for Resend before returning `200`:** Resend normally responds in < 1s (with an 8s timeout). Waiting ensures that if Resend experiences a temporary failure, the backend returns `500` so Paystack automatically retries delivery. Already-delivered references are deduplicated in memory so retries won't send duplicate emails within the same running instance.

## Environment Variables (Render Dashboard)

| Variable | Required | Description |
| :--- | :---: | :--- |
| `PAYSTACK_SECRET_KEY` | Yes | Paystack secret key (`sk_test_...` / `sk_live_...`) for HMAC-SHA512 webhook verification |
| `PRIVATE_SIGNING_KEY` | Yes | Ed25519 PKCS8 private key (compact base64 DER from `npm run keys:generate` or PEM) |
| `EMAIL_API_KEY` | Yes | Resend API key (`re_...`) |
| `SENDER_EMAIL` | Yes | Verified sender address (e.g. `Document Signer <keys@yourdomain.com>`) |
| `TRIAL_DURATION_DAYS` | No | Days a trial key stays valid (default: `7`) |
| `PRODUCT_ID` | No | Product identifier embedded in payloads (default: `document-signer-v1`) |
| `DOWNLOAD_URL` | No | Installer URL included in activation emails |
| `EXPECTED_AMOUNT` | No | Minimum payment in smallest unit (e.g. `1900` for `$19.00`) |
| `EXPECTED_CURRENCY` | No | Expected currency code (e.g. `USD`, `NGN`) |
| `ALLOWED_ORIGINS` | No | Comma-separated CORS allowlist for `/api/request-trial` (default: `*`) |
| `TRIAL_EMAIL_COOLDOWN_HOURS` | No | Per-email trial cooldown (default: `24`) |
| `TRIAL_IP_MAX_REQUESTS` | No | Max trial requests per IP per window (default: `5`) |
| `TRIAL_IP_WINDOW_MINUTES` | No | IP rate limit window in minutes (default: `15`) |

> Note: In-memory rate limits and webhook deduplication reset whenever a Render Free Tier service sleeps or redeploys.

## Local Usage & Testing

```powershell
# Generate a new Ed25519 keypair (or reuse the one you already generated for Netlify)
npm.cmd run keys:generate

# Run automated unit + HTTP integration tests
npm.cmd test

# Verify a generated key offline
node scripts/verify-key.mjs "<DS1...>" "<PUBLIC_KEY_BASE64>"

# Start server locally (reads env vars from your shell or --env-file=.env)
node --env-file=.env src/server.js
```

## Deploying to Render

1. Push this repository (or the `license-backend/` folder) to GitHub/GitLab.
2. In Render, create a new **Web Service** (or import `render.yaml` Blueprint):
   - **Root Directory:** *(leave empty — `package.json` is at the repo root)*
   - **Runtime:** Node (20+)
   - **Build Command:** *(leave empty — zero external dependencies)*
   - **Start Command:** `npm start`
   - **Health Check Path:** `/health`
   - **Plan:** Free
3. Add the required environment variables above in **Environment**.
4. Copy `https://<your-service>.onrender.com/webhooks/paystack` into **Paystack Dashboard → Settings → API Keys & Webhooks**.
5. Point your landing page trial form to `https://<your-service>.onrender.com/api/request-trial` and show a loading spinner to handle Render Free Tier cold starts (30–50s).

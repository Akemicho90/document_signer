import { getMissingEnvVars, loadConfig } from './config.js'
import { loadPrivateKey, signActivationKey, verifyPaystackSignature } from './crypto.js'
import { sendPaidLicenseEmail, sendTrialLicenseEmail } from './email.js'
import { ExpiringTracker } from './rateLimit.js'

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/
const DAY_MS = 86_400_000
const WEBHOOK_MAX_BYTES = 256 * 1024
const TRIAL_MAX_BYTES = 16 * 1024

class PayloadTooLargeError extends Error {
  constructor() {
    super('Request body too large')
    this.statusCode = 413
  }
}

function sendJson(res, statusCode, body, extraHeaders = {}) {
  const payload = JSON.stringify(body)
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  })
  res.end(payload)
}

function getCorsHeaders(req, allowedOrigins) {
  const requestOrigin = req.headers.origin
  const headers = {
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  }

  if (allowedOrigins.includes('*')) {
    headers['Access-Control-Allow-Origin'] = '*'
    return headers
  }

  if (requestOrigin && allowedOrigins.includes(requestOrigin)) {
    headers['Access-Control-Allow-Origin'] = requestOrigin
    headers.Vary = 'Origin'
  }
  return headers
}

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for']
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim()
  }
  return req.socket?.remoteAddress || 'unknown'
}

async function readRawBody(req, maxBytes) {
  const chunks = []
  let totalBytes = 0

  for await (const chunk of req) {
    totalBytes += chunk.length
    if (totalBytes > maxBytes) {
      throw new PayloadTooLargeError()
    }
    chunks.push(chunk)
  }

  return Buffer.concat(chunks)
}

function isValidEmail(email) {
  return typeof email === 'string' && email.length <= 254 && EMAIL_RE.test(email)
}

export function createApp({
  config = loadConfig(),
  fetchImpl = fetch,
  now = () => Date.now(),
  logger = console,
} = {}) {
  const processedRefs = new ExpiringTracker()
  const trialIpLimiter = new ExpiringTracker()
  const trialEmailCooldowns = new ExpiringTracker()

  // Lazily parse and cache the Ed25519 private key so missing env vars don't crash /health.
  let cachedPrivateKey = null
  let cachedPrivateKeySource = ''
  function getPrivateKey() {
    if (!cachedPrivateKey || cachedPrivateKeySource !== config.privateSigningKey) {
      cachedPrivateKey = loadPrivateKey(config.privateSigningKey)
      cachedPrivateKeySource = config.privateSigningKey
    }
    return cachedPrivateKey
  }

  async function handlePaystackWebhook(req, res) {
    if (req.method !== 'POST') {
      return sendJson(res, 405, { error: 'Method not allowed' })
    }

    const missing = getMissingEnvVars(config, [
      'PAYSTACK_SECRET_KEY',
      'PRIVATE_SIGNING_KEY',
      'EMAIL_API_KEY',
      'SENDER_EMAIL',
    ])
    if (missing.length > 0) {
      logger.error('Missing webhook env vars:', missing.join(', '))
      return sendJson(res, 500, {
        error: 'Webhook fulfillment is not fully configured on the server.',
      })
    }

    let rawBody
    try {
      rawBody = await readRawBody(req, WEBHOOK_MAX_BYTES)
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return sendJson(res, 413, { error: err.message })
      }
      return sendJson(res, 400, { error: 'Failed to read request body' })
    }

    const signature = req.headers['x-paystack-signature']
    if (!verifyPaystackSignature(rawBody, signature, config.paystackSecretKey)) {
      return sendJson(res, 401, { error: 'Invalid webhook signature' })
    }

    let eventBody
    try {
      eventBody = JSON.parse(rawBody.toString('utf8'))
    } catch {
      return sendJson(res, 400, { error: 'Invalid JSON payload' })
    }

    // Acknowledge non-charge events cleanly so Paystack stops retrying them.
    if (eventBody?.event !== 'charge.success' || !eventBody?.data) {
      return sendJson(res, 200, {
        received: true,
        ignored: eventBody?.event ?? 'unknown',
      })
    }

    const tx = eventBody.data
    const customerEmail = String(tx.customer?.email || '').trim().toLowerCase()
    const reference = String(tx.reference || tx.id || 'unknown').trim()

    if (!isValidEmail(customerEmail)) {
      return sendJson(res, 400, { error: 'Missing or invalid customer email in event' })
    }

    if (config.expectedCurrency && String(tx.currency || '').toUpperCase() !== config.expectedCurrency) {
      logger.warn(`Unexpected currency for ${reference}: ${tx.currency}`)
      return sendJson(res, 400, { error: 'Currency mismatch' })
    }

    if (config.expectedAmount !== null && Number(tx.amount ?? 0) < config.expectedAmount) {
      logger.warn(`Underpaid transaction ${reference}: ${tx.amount} < ${config.expectedAmount}`)
      return sendJson(res, 400, { error: 'Amount below license price' })
    }

    const nowMs = now()
    if (processedRefs.has(reference, nowMs)) {
      return sendJson(res, 200, { received: true, duplicate: true, reference })
    }

    const customFields = Array.isArray(tx.metadata?.custom_fields)
      ? tx.metadata.custom_fields
      : []
    const nameField = customFields.find((f) => f?.variable_name === 'customer_name')?.value
    const customerName =
      String(nameField || '').trim() ||
      [tx.customer?.first_name, tx.customer?.last_name].filter(Boolean).join(' ').trim() ||
      'Customer'

    try {
      const licenseKey = signActivationKey(getPrivateKey(), {
        email: customerEmail,
        name: customerName,
        plan: 'paid',
        ref: reference,
        product: config.productId,
        issuedAt: nowMs,
      })

      await sendPaidLicenseEmail({
        apiKey: config.emailApiKey,
        from: config.senderEmail,
        to: customerEmail,
        customerName,
        licenseKey,
        reference,
        downloadUrl: config.downloadUrl,
        fetchImpl,
      })

      processedRefs.mark(reference, DAY_MS, nowMs)
      return sendJson(res, 200, { received: true, fulfilled: true, reference })
    } catch (err) {
      logger.error('Paystack fulfillment error for reference', reference, err?.message || err)
      return sendJson(res, 500, { error: 'Failed to generate or deliver license key.' })
    }
  }

  async function handleTrialRequest(req, res) {
    const corsHeaders = getCorsHeaders(req, config.allowedOrigins)

    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        ...corsHeaders,
        'Access-Control-Max-Age': '86400',
        'X-Content-Type-Options': 'nosniff',
      })
      return res.end()
    }

    if (req.method !== 'POST') {
      return sendJson(res, 405, { error: 'Method not allowed' }, corsHeaders)
    }

    const missing = getMissingEnvVars(config, [
      'PRIVATE_SIGNING_KEY',
      'EMAIL_API_KEY',
      'SENDER_EMAIL',
    ])
    if (missing.length > 0) {
      logger.error('Missing trial env vars:', missing.join(', '))
      return sendJson(
        res,
        500,
        { error: 'Trial key service is not fully configured on the server.' },
        corsHeaders
      )
    }

    let rawBody
    try {
      rawBody = await readRawBody(req, TRIAL_MAX_BYTES)
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return sendJson(res, 413, { error: err.message }, corsHeaders)
      }
      return sendJson(res, 400, { error: 'Failed to read request body' }, corsHeaders)
    }

    let body
    try {
      body = JSON.parse(rawBody.toString('utf8'))
    } catch {
      return sendJson(res, 400, { error: 'Invalid JSON payload' }, corsHeaders)
    }

    const email = String(body?.email || '').trim().toLowerCase()
    const customerName = String(body?.name || '').trim().slice(0, 120)

    if (!isValidEmail(email)) {
      return sendJson(
        res,
        400,
        { error: 'Please provide a valid email address.' },
        corsHeaders
      )
    }

    const nowMs = now()
    const clientIp = getClientIp(req)
    const ipCheck = trialIpLimiter.consume(
      clientIp,
      config.trialIpMaxRequests,
      config.trialIpWindowMs,
      nowMs
    )
    if (!ipCheck.allowed) {
      return sendJson(
        res,
        429,
        { error: 'Too many trial requests. Please try again later.' },
        { ...corsHeaders, 'Retry-After': String(ipCheck.retryAfterSeconds) }
      )
    }

    if (trialEmailCooldowns.has(email, nowMs)) {
      return sendJson(
        res,
        429,
        { error: 'A trial key was already sent to this email recently. Please check your inbox.' },
        corsHeaders
      )
    }

    const issuedAt = nowMs
    const expiresAt = issuedAt + config.trialDurationDays * DAY_MS

    try {
      const licenseKey = signActivationKey(getPrivateKey(), {
        email,
        ...(customerName ? { name: customerName } : {}),
        plan: 'trial',
        product: config.productId,
        issuedAt,
        expiresAt,
      })

      await sendTrialLicenseEmail({
        apiKey: config.emailApiKey,
        from: config.senderEmail,
        to: email,
        customerName,
        licenseKey,
        durationDays: config.trialDurationDays,
        expiresAt,
        downloadUrl: config.downloadUrl,
        fetchImpl,
      })

      trialEmailCooldowns.mark(email, config.trialEmailCooldownMs, nowMs)
      return sendJson(
        res,
        200,
        {
          ok: true,
          message: `Your ${config.trialDurationDays}-day trial key has been sent to your email.`,
          expiresAt,
        },
        corsHeaders
      )
    } catch (err) {
      logger.error('Trial fulfillment error:', err?.message || err)
      return sendJson(
        res,
        500,
        { error: 'Failed to generate or send trial key. Please try again.' },
        corsHeaders
      )
    }
  }

  return async function handleRequest(req, res) {
    let pathname = '/'
    try {
      pathname = new URL(req.url || '/', 'http://localhost').pathname
    } catch {
      return sendJson(res, 400, { error: 'Invalid request URL' })
    }

    if ((pathname === '/' || pathname === '/health') && (req.method === 'GET' || req.method === 'HEAD')) {
      return sendJson(res, 200, {
        status: 'ok',
        service: 'document-signer-license-backend',
      })
    }

    if (pathname === '/webhooks/paystack') {
      return handlePaystackWebhook(req, res)
    }

    if (pathname === '/api/request-trial') {
      return handleTrialRequest(req, res)
    }

    return sendJson(res, 404, { error: 'Not found' })
  }
}

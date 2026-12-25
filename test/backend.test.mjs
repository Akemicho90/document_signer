import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import http from 'node:http'
import { after, before, describe, it } from 'node:test'
import { createApp } from '../src/app.js'
import {
  loadPrivateKey,
  signActivationKey,
  verifyActivationKey,
  verifyPaystackSignature,
} from '../src/crypto.js'

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
const PRIVATE_DER_B64 = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64')
const PRIVATE_PEM = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
const PUBLIC_DER_B64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64')

const FIXED_NOW = Date.UTC(2026, 11, 25, 12, 0, 0)
const DAY_MS = 86_400_000
const PAYSTACK_SECRET = 'sk_test_secret_12345'

function signPaystack(bodyString, secret = PAYSTACK_SECRET) {
  return crypto.createHmac('sha512', secret).update(bodyString, 'utf8').digest('hex')
}

function extractKeyFromEmailText(text) {
  const match = text.match(/DS1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/)
  return match ? match[0] : null
}

function createTestConfig(overrides = {}) {
  return {
    port: 0,
    paystackSecretKey: PAYSTACK_SECRET,
    privateSigningKey: PRIVATE_DER_B64,
    emailApiKey: 're_test_key',
    senderEmail: 'Document Signer <keys@example.com>',
    trialDurationDays: 7,
    productId: 'document-signer-v1',
    downloadUrl: 'https://example.com/DocumentSigner-Setup.exe',
    expectedAmount: 1900,
    expectedCurrency: 'USD',
    allowedOrigins: ['https://landing.example.com'],
    trialEmailCooldownMs: 24 * 60 * 60 * 1000,
    trialIpMaxRequests: 5,
    trialIpWindowMs: 15 * 60 * 1000,
    ...overrides,
  }
}

describe('crypto helpers', () => {
  it('loads Ed25519 private keys from DER base64, PEM, and escaped PEM', () => {
    const escapedPem = PRIVATE_PEM.replace(/\n/g, '\\n')
    for (const raw of [PRIVATE_DER_B64, PRIVATE_PEM, escapedPem]) {
      const key = loadPrivateKey(raw)
      const token = signActivationKey(key, { email: 'a@example.com', plan: 'paid', issuedAt: FIXED_NOW })
      const result = verifyActivationKey(token, PUBLIC_DER_B64, FIXED_NOW)
      assert.equal(result.valid, true)
      assert.equal(result.payload.email, 'a@example.com')
    }
  })

  it('rejects tampered payloads and expired trial keys', () => {
    const expiresAt = FIXED_NOW + 7 * DAY_MS
    const token = signActivationKey(PRIVATE_DER_B64, {
      email: 'trial@example.com',
      plan: 'trial',
      issuedAt: FIXED_NOW,
      expiresAt,
    })

    // Valid before expiry
    assert.equal(verifyActivationKey(token, PUBLIC_DER_B64, expiresAt - 1000).valid, true)

    // Invalid after expiry
    const expired = verifyActivationKey(token, PUBLIC_DER_B64, expiresAt + 1000)
    assert.equal(expired.valid, false)
    assert.equal(expired.reason, 'License key has expired')

    // Tampered payload rejected
    const [prefix, payloadB64, sigB64] = token.split('.')
    const tamperedPayload = Buffer.from(
      JSON.stringify({ email: 'hacker@example.com', plan: 'paid', issuedAt: FIXED_NOW })
    ).toString('base64url')
    const tampered = verifyActivationKey(`${prefix}.${tamperedPayload}.${sigB64}`, PUBLIC_DER_B64, FIXED_NOW)
    assert.equal(tampered.valid, false)
    assert.equal(tampered.reason, 'Signature verification failed')
  })

  it('verifies Paystack HMAC-SHA512 signatures strictly', () => {
    const body = Buffer.from('{"event":"charge.success"}', 'utf8')
    const validSig = signPaystack(body.toString('utf8'))
    assert.equal(verifyPaystackSignature(body, validSig, PAYSTACK_SECRET), true)
    assert.equal(verifyPaystackSignature(body, validSig, 'wrong_secret'), false)
    assert.equal(verifyPaystackSignature(body, 'not-hex', PAYSTACK_SECRET), false)
    assert.equal(verifyPaystackSignature(body, '', PAYSTACK_SECRET), false)
  })
})

describe('HTTP endpoints', () => {
  let server
  let baseUrl
  let sentEmails
  let nextEmailStatus
  let currentNow

  before(async () => {
    sentEmails = []
    nextEmailStatus = 200
    currentNow = FIXED_NOW

    const mockFetch = async (url, init) => {
      assert.equal(url, 'https://api.resend.com/emails')
      if (nextEmailStatus !== 200) {
        return new Response('Temporary Resend outage', { status: nextEmailStatus })
      }
      sentEmails.push(JSON.parse(init.body))
      return new Response(JSON.stringify({ id: `email_${sentEmails.length}` }), { status: 200 })
    }

    const silentLogger = { error() {}, warn() {}, log() {} }
    server = http.createServer(
      createApp({
        config: createTestConfig(),
        fetchImpl: mockFetch,
        now: () => currentNow,
        logger: silentLogger,
      })
    )

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    baseUrl = `http://127.0.0.1:${addr.port}`
  })

  after(async () => {
    await new Promise((resolve) => server.close(resolve))
  })

  it('responds 200 on GET /health', async () => {
    const res = await fetch(`${baseUrl}/health`)
    assert.equal(res.status, 200)
    const json = await res.json()
    assert.equal(json.status, 'ok')
  })

  it('rejects Paystack webhooks with invalid signature (401)', async () => {
    const raw = JSON.stringify({ event: 'charge.success', data: {} })
    const res = await fetch(`${baseUrl}/webhooks/paystack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-paystack-signature': '0'.repeat(128),
      },
      body: raw,
    })
    assert.equal(res.status, 401)
  })

  it('acknowledges non-charge.success events cleanly', async () => {
    const raw = JSON.stringify({ event: 'transfer.success', data: { id: 1 } })
    const res = await fetch(`${baseUrl}/webhooks/paystack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-paystack-signature': signPaystack(raw),
      },
      body: raw,
    })
    assert.equal(res.status, 200)
    const json = await res.json()
    assert.equal(json.ignored, 'transfer.success')
  })

  it('rejects underpaid or wrong-currency Paystack charges (400)', async () => {
    const raw = JSON.stringify({
      event: 'charge.success',
      data: {
        reference: 'REF-UNDERPAID',
        amount: 500,
        currency: 'USD',
        customer: { email: 'cheap@example.com' },
      },
    })
    const res = await fetch(`${baseUrl}/webhooks/paystack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-paystack-signature': signPaystack(raw),
      },
      body: raw,
    })
    assert.equal(res.status, 400)
  })

  it('signs and emails a paid key on valid charge.success, and deduplicates retries', async () => {
    const beforeCount = sentEmails.length
    const raw = JSON.stringify({
      event: 'charge.success',
      data: {
        reference: 'REF-PAID-001',
        amount: 1900,
        currency: 'USD',
        customer: { email: 'Buyer@Example.com', first_name: 'Ada', last_name: 'Lovelace' },
      },
    })

    const res1 = await fetch(`${baseUrl}/webhooks/paystack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-paystack-signature': signPaystack(raw),
      },
      body: raw,
    })
    assert.equal(res1.status, 200)
    assert.equal(sentEmails.length, beforeCount + 1)

    const email = sentEmails[sentEmails.length - 1]
    assert.deepEqual(email.to, ['buyer@example.com'])
    const key = extractKeyFromEmailText(email.text)
    assert.ok(key, 'Email should contain a DS1 activation key')

    const verified = verifyActivationKey(key, PUBLIC_DER_B64, currentNow + 365 * DAY_MS)
    assert.equal(verified.valid, true)
    assert.equal(verified.payload.plan, 'paid')
    assert.equal(verified.payload.email, 'buyer@example.com')
    assert.equal(verified.payload.name, 'Ada Lovelace')
    assert.equal(verified.payload.ref, 'REF-PAID-001')

    // Duplicate retry should return 200 without resending email
    const res2 = await fetch(`${baseUrl}/webhooks/paystack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-paystack-signature': signPaystack(raw),
      },
      body: raw,
    })
    assert.equal(res2.status, 200)
    const json2 = await res2.json()
    assert.equal(json2.duplicate, true)
    assert.equal(sentEmails.length, beforeCount + 1)
  })

  it('returns 500 when Resend fails so Paystack retries delivery', async () => {
    nextEmailStatus = 502
    const raw = JSON.stringify({
      event: 'charge.success',
      data: {
        reference: 'REF-RETRY-001',
        amount: 1900,
        currency: 'USD',
        customer: { email: 'retry@example.com' },
      },
    })

    const res = await fetch(`${baseUrl}/webhooks/paystack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-paystack-signature': signPaystack(raw),
      },
      body: raw,
    })
    nextEmailStatus = 200
    assert.equal(res.status, 500)

    // Subsequent retry succeeds
    const retryRes = await fetch(`${baseUrl}/webhooks/paystack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-paystack-signature': signPaystack(raw),
      },
      body: raw,
    })
    assert.equal(retryRes.status, 200)
  })

  it('handles CORS preflight on /api/request-trial', async () => {
    const res = await fetch(`${baseUrl}/api/request-trial`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://landing.example.com' },
    })
    assert.equal(res.status, 204)
    assert.equal(res.headers.get('access-control-allow-origin'), 'https://landing.example.com')
  })

  it('validates email, issues a 7-day trial key via Resend, never leaks key in JSON, and enforces cooldown', async () => {
    const badRes = await fetch(`${baseUrl}/api/request-trial`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'not-an-email' }),
    })
    assert.equal(badRes.status, 400)

    const beforeCount = sentEmails.length
    const okRes = await fetch(`${baseUrl}/api/request-trial`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://landing.example.com',
        'x-forwarded-for': '203.0.113.10',
      },
      body: JSON.stringify({ email: 'TrialUser@Example.com', name: 'Grace' }),
    })
    assert.equal(okRes.status, 200)
    const okText = await okRes.text()
    assert.equal(okText.includes('DS1.'), false, 'Response must not leak the activation key')
    const okJson = JSON.parse(okText)
    assert.equal(okJson.ok, true)
    assert.equal(okJson.expiresAt, currentNow + 7 * DAY_MS)
    assert.equal(sentEmails.length, beforeCount + 1)

    const email = sentEmails[sentEmails.length - 1]
    assert.deepEqual(email.to, ['trialuser@example.com'])
    const key = extractKeyFromEmailText(email.text)
    assert.ok(key, 'Trial email should contain a DS1 activation key')

    const verified = verifyActivationKey(key, PUBLIC_DER_B64, currentNow + 6 * DAY_MS)
    assert.equal(verified.valid, true)
    assert.equal(verified.payload.plan, 'trial')
    assert.equal(verified.payload.expiresAt, currentNow + 7 * DAY_MS)

    const expiredCheck = verifyActivationKey(key, PUBLIC_DER_B64, currentNow + 8 * DAY_MS)
    assert.equal(expiredCheck.valid, false)

    // Repeat request for same email hits cooldown (429)
    const repeatRes = await fetch(`${baseUrl}/api/request-trial`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-forwarded-for': '203.0.113.11',
      },
      body: JSON.stringify({ email: 'trialuser@example.com' }),
    })
    assert.equal(repeatRes.status, 429)
  })

  it('returns 404 for unknown routes', async () => {
    const res = await fetch(`${baseUrl}/does-not-exist`)
    assert.equal(res.status, 404)
  })
})

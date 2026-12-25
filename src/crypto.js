import crypto from 'node:crypto'

const KEY_PREFIX = 'DS1'
const SHA512_HEX_RE = /^[0-9a-f]{128}$/i

/**
 * Loads an Ed25519 private key from either:
 * - PKCS8 PEM string (including dashboard-escaped `\n` sequences)
 * - Compact base64-encoded PKCS8 DER string (from `npm run keys:generate`)
 */
export function loadPrivateKey(rawKey) {
  if (!rawKey || typeof rawKey !== 'string') {
    throw new Error('PRIVATE_SIGNING_KEY is missing or empty.')
  }

  const normalized = rawKey.trim().replace(/\\n/g, '\n')

  if (normalized.includes('BEGIN PRIVATE KEY')) {
    return crypto.createPrivateKey({
      key: normalized,
      format: 'pem',
      type: 'pkcs8',
    })
  }

  return crypto.createPrivateKey({
    key: Buffer.from(normalized, 'base64'),
    format: 'der',
    type: 'pkcs8',
  })
}

/**
 * Loads an Ed25519 public key from either SPKI PEM or base64-encoded SPKI DER.
 */
export function loadPublicKey(rawKey) {
  if (!rawKey || typeof rawKey !== 'string') {
    throw new Error('Public key is missing or empty.')
  }

  const normalized = rawKey.trim().replace(/\\n/g, '\n')

  if (normalized.includes('BEGIN PUBLIC KEY')) {
    return crypto.createPublicKey({
      key: normalized,
      format: 'pem',
      type: 'spki',
    })
  }

  return crypto.createPublicKey({
    key: Buffer.from(normalized, 'base64'),
    format: 'der',
    type: 'spki',
  })
}

/**
 * Signs an activation payload into an offline-verifiable key.
 * Format: DS1.<base64url(payloadJson)>.<base64url(ed25519Signature)>
 */
export function signActivationKey(privateKeyInput, payload) {
  const privateKey =
    typeof privateKeyInput === 'string' ? loadPrivateKey(privateKeyInput) : privateKeyInput

  const payloadEncoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')
  const signature = crypto.sign(null, Buffer.from(payloadEncoded, 'utf8'), privateKey)
  return `${KEY_PREFIX}.${payloadEncoded}.${signature.toString('base64url')}`
}

/**
 * Verifies an activation key completely offline and checks expiration for trial keys.
 */
export function verifyActivationKey(licenseKey, publicKeyInput, nowMs = Date.now()) {
  try {
    if (typeof licenseKey !== 'string') {
      return { valid: false, reason: 'Invalid key format' }
    }

    const parts = licenseKey.trim().split('.')
    if (parts.length !== 3 || parts[0] !== KEY_PREFIX) {
      return { valid: false, reason: 'Malformed key structure' }
    }

    const [, payloadEncoded, sigEncoded] = parts
    const publicKey =
      typeof publicKeyInput === 'string' ? loadPublicKey(publicKeyInput) : publicKeyInput

    const signatureValid = crypto.verify(
      null,
      Buffer.from(payloadEncoded, 'utf8'),
      publicKey,
      Buffer.from(sigEncoded, 'base64url')
    )

    if (!signatureValid) {
      return { valid: false, reason: 'Signature verification failed' }
    }

    const payload = JSON.parse(Buffer.from(payloadEncoded, 'base64url').toString('utf8'))
    if (
      payload &&
      payload.expiresAt !== undefined &&
      payload.expiresAt !== null &&
      Number.isFinite(Number(payload.expiresAt)) &&
      nowMs > Number(payload.expiresAt)
    ) {
      return { valid: false, reason: 'License key has expired', payload }
    }

    return { valid: true, payload }
  } catch (err) {
    return { valid: false, reason: err?.message || 'Verification error' }
  }
}

/**
 * Timing-safe verification of Paystack's `x-paystack-signature` (HMAC-SHA512 hex).
 */
export function verifyPaystackSignature(rawBody, signatureHeader, secretKey) {
  if (!secretKey || typeof signatureHeader !== 'string') return false
  const receivedHex = signatureHeader.trim()
  if (!SHA512_HEX_RE.test(receivedHex)) return false

  const expectedHex = crypto
    .createHmac('sha512', secretKey)
    .update(rawBody)
    .digest('hex')

  const expectedBuf = Buffer.from(expectedHex, 'hex')
  const receivedBuf = Buffer.from(receivedHex, 'hex')
  if (expectedBuf.length !== receivedBuf.length) return false

  return crypto.timingSafeEqual(expectedBuf, receivedBuf)
}

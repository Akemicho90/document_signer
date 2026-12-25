const DEFAULT_DOWNLOAD_URL =
  'https://github.com/your-org/document-signer/releases/latest/download/DocumentSigner-Setup.exe'

function parsePositiveInt(value, fallback) {
  if (value === undefined || value === null || String(value).trim() === '') {
    return fallback
  }
  const parsed = Number(value)
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback
  }
  return Math.floor(parsed)
}

function parseOptionalNumber(value) {
  if (value === undefined || value === null || String(value).trim() === '') {
    return null
  }
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : null
}

function parseOrigins(value) {
  if (!value || !String(value).trim()) return ['*']
  return String(value)
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean)
}

export function loadConfig(env = process.env) {
  const trialDurationDays = parsePositiveInt(env.TRIAL_DURATION_DAYS, 7)

  return {
    port: parsePositiveInt(env.PORT, 3000),
    paystackSecretKey: (env.PAYSTACK_SECRET_KEY || '').trim(),
    privateSigningKey: (env.PRIVATE_SIGNING_KEY || '').trim(),
    emailApiKey: (env.EMAIL_API_KEY || '').trim(),
    senderEmail: (env.SENDER_EMAIL || '').trim(),
    trialDurationDays,
    productId: (env.PRODUCT_ID || 'document-signer-v1').trim(),
    downloadUrl: (env.DOWNLOAD_URL || DEFAULT_DOWNLOAD_URL).trim(),
    expectedAmount: parseOptionalNumber(env.EXPECTED_AMOUNT),
    expectedCurrency: env.EXPECTED_CURRENCY ? env.EXPECTED_CURRENCY.trim().toUpperCase() : null,
    allowedOrigins: parseOrigins(env.ALLOWED_ORIGINS),
    trialEmailCooldownMs:
      parsePositiveInt(env.TRIAL_EMAIL_COOLDOWN_HOURS, 24) * 60 * 60 * 1000,
    trialIpMaxRequests: parsePositiveInt(env.TRIAL_IP_MAX_REQUESTS, 5),
    trialIpWindowMs: parsePositiveInt(env.TRIAL_IP_WINDOW_MINUTES, 15) * 60 * 1000,
  }
}

export function getMissingEnvVars(config, requiredKeys) {
  const map = {
    PAYSTACK_SECRET_KEY: config.paystackSecretKey,
    PRIVATE_SIGNING_KEY: config.privateSigningKey,
    EMAIL_API_KEY: config.emailApiKey,
    SENDER_EMAIL: config.senderEmail,
  }
  return requiredKeys.filter((key) => !map[key])
}

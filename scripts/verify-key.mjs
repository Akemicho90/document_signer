import { verifyActivationKey } from '../src/crypto.js'

const [, , licenseKey, publicKey] = process.argv

if (!licenseKey || !publicKey) {
  console.error('Usage: node scripts/verify-key.mjs "<DS1.payload.signature>" "<PUBLIC_KEY_BASE64>"')
  process.exit(1)
}

const result = verifyActivationKey(licenseKey, publicKey)
console.log(JSON.stringify(result, null, 2))
process.exit(result.valid ? 0 : 1)

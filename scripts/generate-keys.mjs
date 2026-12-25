import crypto from 'node:crypto'

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')

const privateDerBase64 = privateKey
  .export({ type: 'pkcs8', format: 'der' })
  .toString('base64')

const publicDerBase64 = publicKey
  .export({ type: 'spki', format: 'der' })
  .toString('base64')

console.log('\n=== Document Signer Ed25519 Activation Keypair ===\n')
console.log('1) PRIVATE_SIGNING_KEY -> Set ONLY in Render Environment (never commit or expose):')
console.log(privateDerBase64)
console.log('\n2) PUBLIC KEY -> Embed in your desktop/mobile app for offline verification:')
console.log(publicDerBase64)
console.log('\nKeep the private key secret!\n')

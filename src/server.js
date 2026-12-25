import http from 'node:http'
import { createApp } from './app.js'
import { getMissingEnvVars, loadConfig } from './config.js'

const config = loadConfig()
const missing = getMissingEnvVars(config, [
  'PAYSTACK_SECRET_KEY',
  'PRIVATE_SIGNING_KEY',
  'EMAIL_API_KEY',
  'SENDER_EMAIL',
])

if (missing.length > 0) {
  console.warn(
    `[license-backend] Warning: missing environment variables: ${missing.join(', ')}. ` +
      'Health checks will pass, but key endpoints will return 500 until configured.'
  )
}

const server = http.createServer(createApp({ config }))

server.listen(config.port, '0.0.0.0', () => {
  console.log(`[license-backend] Listening on port ${config.port}`)
})

function shutdown(signal) {
  console.log(`[license-backend] Received ${signal}, shutting down gracefully...`)
  server.close(() => process.exit(0))
  setTimeout(() => process.exit(1), 5000).unref()
}

process.on('SIGTERM', () => shutdown('SIGTERM'))
process.on('SIGINT', () => shutdown('SIGINT'))

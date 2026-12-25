const RESEND_ENDPOINT = 'https://api.resend.com/emails'
const EMAIL_TIMEOUT_MS = 8000

function escapeHtml(input) {
  return String(input)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function formatUtcDate(timestampMs) {
  return new Date(timestampMs).toUTCString().replace('GMT', 'UTC')
}

function buildEmailHtml({ title, intro, keyLabel, licenseKey, downloadUrl, footerLines }) {
  const safeTitle = escapeHtml(title)
  const safeIntro = escapeHtml(intro)
  const safeKeyLabel = escapeHtml(keyLabel)
  const safeKey = escapeHtml(licenseKey)
  const safeUrl = escapeHtml(downloadUrl)
  const safeFooter = footerLines.map((line) => `<div style="margin-top:8px;">${line}</div>`).join('')

  return `<!doctype html>
<html>
  <body style="margin:0;padding:32px 16px;background:#03050a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#f8fafc;">
    <div style="max-width:560px;margin:0 auto;background:#0c1222;border:1px solid rgba(255,255,255,0.1);border-radius:16px;padding:32px;">
      <div style="font-size:18px;font-weight:700;color:#ffffff;margin-bottom:8px;">
        ${safeTitle}
      </div>
      <p style="font-size:14px;line-height:1.6;color:#94a3b8;margin:0 0 24px;">
        ${safeIntro}
      </p>

      <div style="background:#050811;border:1px solid rgba(59,130,246,0.35);border-radius:12px;padding:16px;margin-bottom:24px;">
        <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.08em;color:#60a5fa;margin-bottom:8px;">
          ${safeKeyLabel}
        </div>
        <div style="font-family:'SFMono-Regular',Consolas,monospace;font-size:12px;line-height:1.5;color:#f8fafc;word-break:break-all;">
          ${safeKey}
        </div>
      </div>

      <a href="${safeUrl}" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:12px 24px;border-radius:999px;margin-bottom:24px;">
        Download Windows Installer (.exe)
      </a>

      <div style="border-top:1px solid rgba(255,255,255,0.08);padding-top:16px;font-size:12px;color:#64748b;line-height:1.6;">
        ${safeFooter}
      </div>
    </div>
  </body>
</html>`
}

async function sendResendEmail({ apiKey, from, to, subject, html, text, fetchImpl = fetch }) {
  const res = await fetchImpl(RESEND_ENDPOINT, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [to],
      subject,
      html,
      text,
    }),
    signal: AbortSignal.timeout(EMAIL_TIMEOUT_MS),
  })

  if (!res.ok) {
    const errText = await res.text().catch(() => 'Unknown email API error')
    throw new Error(`Resend API error (${res.status}): ${errText}`)
  }

  return res.json()
}

export async function sendPaidLicenseEmail({
  apiKey,
  from,
  to,
  customerName,
  licenseKey,
  reference,
  downloadUrl,
  fetchImpl,
}) {
  const safeName = customerName || 'Customer'
  const subject = 'Your Document Signer Offline License Key & Download Link'
  const intro = `Hi ${safeName}, your one-time lifetime license is ready. Paste the key below inside Document Signer to unlock the app permanently offline.`

  const html = buildEmailHtml({
    title: 'Thank you for purchasing Document Signer',
    intro,
    keyLabel: 'Your Offline License Key',
    licenseKey,
    downloadUrl,
    footerLines: [
      '<strong>How to activate:</strong> Install Document Signer, open Settings → Activate License, paste your key above, and click Activate. Works 100% offline.',
      `Receipt Reference: <span style="font-family:monospace;color:#94a3b8;">${escapeHtml(reference)}</span>`,
    ],
  })

  const text = [
    'Thank you for purchasing Document Signer!',
    '',
    intro,
    '',
    'Your Offline License Key:',
    licenseKey,
    '',
    `Download Windows Installer (.exe): ${downloadUrl}`,
    `Receipt Reference: ${reference}`,
  ].join('\n')

  return sendResendEmail({ apiKey, from, to, subject, html, text, fetchImpl })
}

export async function sendTrialLicenseEmail({
  apiKey,
  from,
  to,
  customerName,
  licenseKey,
  durationDays,
  expiresAt,
  downloadUrl,
  fetchImpl,
}) {
  const safeName = customerName || 'there'
  const expiryLabel = formatUtcDate(expiresAt)
  const subject = `Your ${durationDays}-Day Document Signer Trial Key`
  const intro = `Hi ${safeName}, here is your ${durationDays}-day offline trial key for Document Signer. Paste it inside the app to try all features offline until ${expiryLabel}.`

  const html = buildEmailHtml({
    title: `Your ${durationDays}-Day Trial Key is Ready`,
    intro,
    keyLabel: `Trial Activation Key (Expires ${expiryLabel})`,
    licenseKey,
    downloadUrl,
    footerLines: [
      '<strong>How to activate:</strong> Install Document Signer, open Settings → Activate License, paste your key above, and click Activate. Works 100% offline.',
      `This trial key expires automatically on <span style="color:#94a3b8;">${escapeHtml(expiryLabel)}</span>.`,
    ],
  })

  const text = [
    `Your ${durationDays}-Day Document Signer Trial Key is Ready`,
    '',
    intro,
    '',
    'Your Trial Activation Key:',
    licenseKey,
    '',
    `Expires: ${expiryLabel}`,
    `Download Windows Installer (.exe): ${downloadUrl}`,
  ].join('\n')

  return sendResendEmail({ apiKey, from, to, subject, html, text, fetchImpl })
}

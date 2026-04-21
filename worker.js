/**
 * AIC Exam Portal — OTP Proxy Worker
 * Cloudflare Worker: keeps Notify.lk credentials server-side
 *
 * Deploy at: https://otp-proxy.YOUR-SUBDOMAIN.workers.dev
 * Secrets (set via Cloudflare dashboard or wrangler secret put):
 *   NOTIFY_USER_ID   → your Notify.lk User ID
 *   NOTIFY_API_KEY   → your Notify.lk API Key
 *   NOTIFY_SERVICE_ID → your Notify.lk Service ID (e.g. NotifyDEMO)
 */

// Allowed origins — only your domains can call this proxy
const ALLOWED_ORIGINS = [
  'https://aigeneration.uk',
  'https://www.aigeneration.uk',
  'https://tecsrilankaworldwide.github.io',
  // Allow localhost for local testing
  'http://localhost',
  'http://127.0.0.1',
];

export default {
  async fetch(request, env) {

    const origin = request.headers.get('Origin') || '';

    // ── CORS preflight ────────────────────────────────────────────────────────
    if (request.method === 'OPTIONS') {
      return corsResponse(null, 204, origin);
    }

    // ── Only allow POST ───────────────────────────────────────────────────────
    if (request.method !== 'POST') {
      return corsResponse(JSON.stringify({ error: 'Method not allowed' }), 405, origin);
    }

    // ── CORS origin check ─────────────────────────────────────────────────────
    if (!ALLOWED_ORIGINS.includes(origin)) {
      return corsResponse(JSON.stringify({ error: 'Forbidden origin' }), 403, origin);
    }

    // ── Parse request body ────────────────────────────────────────────────────
    let body;
    try {
      body = await request.json();
    } catch {
      return corsResponse(JSON.stringify({ error: 'Invalid JSON body' }), 400, origin);
    }

    const { to, message } = body;

    // ── Validate inputs ───────────────────────────────────────────────────────
    if (!to || !message) {
      return corsResponse(JSON.stringify({ error: 'Missing required fields: to, message' }), 400, origin);
    }

    // Validate Sri Lanka phone number format: 94XXXXXXXXX (11 digits)
    if (!/^94[0-9]{9}$/.test(String(to))) {
      return corsResponse(JSON.stringify({ error: 'Invalid phone number format. Use 94XXXXXXXXX' }), 400, origin);
    }

    // OTP message must be short (prevent bulk SMS abuse)
    if (message.length > 160) {
      return corsResponse(JSON.stringify({ error: 'Message too long' }), 400, origin);
    }

    // Message must contain a 6-digit OTP pattern (basic abuse check)
    if (!/\b\d{6}\b/.test(message)) {
      return corsResponse(JSON.stringify({ error: 'Invalid OTP message format' }), 400, origin);
    }

    // ── Forward to Notify.lk ──────────────────────────────────────────────────
    const params = new URLSearchParams({
      user_id:    env.NOTIFY_USER_ID,
      api_key:    env.NOTIFY_API_KEY,
      service_id: env.NOTIFY_SERVICE_ID,
      to:         String(to),
      message:    message,
    });

    let notifyRes;
    try {
      notifyRes = await fetch('https://app.notify.lk/api/v1/send', {
        method:  'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body:    params.toString(),
      });
    } catch (err) {
      return corsResponse(JSON.stringify({ error: 'Failed to reach Notify.lk', detail: err.message }), 502, origin);
    }

    const result = await notifyRes.json();

    // ── Return Notify.lk response to browser ─────────────────────────────────
    return corsResponse(JSON.stringify(result), notifyRes.ok ? 200 : 502, origin);
  }
};

// ── Helper: build CORS response ───────────────────────────────────────────────
function corsResponse(body, status, origin) {
  const headers = {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin':  ALLOWED_ORIGINS.includes(origin) ? origin : 'null',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age':       '86400',
  };
  return new Response(body, { status, headers });
}

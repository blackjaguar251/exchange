import express from 'express'
import pg from 'pg'
import { mkdir, stat, unlink, writeFile } from 'node:fs/promises'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import geoip from 'geoip-lite'

const app = express()
const port = Number(process.env.PORT || 3001)
const p2pArmyUrl = 'https://p2p.army/v1/api/get_p2p_order_book'
const birrTrustVerifyUrl = process.env.BIRRTRUST_API_URL || process.env.BIRRTRUST_VERIFY_URL
const { Pool } = pg
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' || process.env.DATABASE_URL?.includes('neon.tech') ? { rejectUnauthorized: false } : undefined,
})
const refreshInterval = 3 * 60 * 60 * 1000
const sessionDurationMs = 365 * 24 * 60 * 60 * 1000
const analyticsSalt = process.env.ANALYTICS_SALT || process.env.DATABASE_URL || 'exchange-analytics-local-salt'
// Keep all filesystem uploads under one canonical directory.  Receipts are
// deliberately served through authenticated endpoints, while banners are
// exposed through the public /uploads/banners route below.
const uploadDirectory = path.join(path.dirname(fileURLToPath(import.meta.url)), 'uploadFile')
const userReceiptDirectory = path.join(uploadDirectory, 'user_receipt')
const bannerDirectory = path.join(uploadDirectory, 'banners')
const frontendDirectory = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'frontend')
const scryptAsync = promisify(crypto.scrypt)

function sessionTokenHash(token) {
  return crypto.createHash('sha256').update(token).digest('hex')
}

function analyticsHash(value) {
  return crypto.createHmac('sha256', analyticsSalt).update(String(value || '')).digest('hex')
}

function visitorDevice(userAgent = '') {
  if (/bot|crawler|spider|headless/i.test(userAgent)) return 'Bot'
  if (/tablet|ipad|playbook|silk/i.test(userAgent)) return 'Tablet'
  if (/mobile|android|iphone|ipod/i.test(userAgent)) return 'Mobile'
  return 'Desktop'
}

function visitorBrowser(userAgent = '') {
  if (/Edg\//i.test(userAgent)) return 'Edge'
  if (/Chrome\//i.test(userAgent)) return 'Chrome'
  if (/Firefox\//i.test(userAgent)) return 'Firefox'
  if (/Safari\//i.test(userAgent) && !/Chrome\//i.test(userAgent)) return 'Safari'
  if (/OPR\//i.test(userAgent)) return 'Opera'
  return 'Other'
}

function visitorOs(userAgent = '') {
  if (/Windows/i.test(userAgent)) return 'Windows'
  if (/Android/i.test(userAgent)) return 'Android'
  if (/iPhone|iPad|iPod/i.test(userAgent)) return 'iOS'
  if (/Mac OS X/i.test(userAgent)) return 'macOS'
  if (/Linux/i.test(userAgent)) return 'Linux'
  return 'Other'
}

function analyticsText(value, maxLength, fallback = '') {
  return String(value || fallback).trim().slice(0, maxLength)
}

function requestIp(request) {
  const forwarded = String(request.headers['x-forwarded-for'] || '').split(',')[0].trim()
  return forwarded || request.ip || request.socket?.remoteAddress || 'unknown'
}

const timezoneLocations = [
  [/^America\/New_York/, { countryCode: 'US', region: 'NY', city: 'New York', latitude: 40.7128, longitude: -74.0060 }],
  [/^America\/Detroit/, { countryCode: 'US', region: 'MI', city: 'Detroit', latitude: 42.3314, longitude: -83.0458 }],
  [/^America\/Indiana\//, { countryCode: 'US', region: 'IN', city: 'Indianapolis', latitude: 39.7684, longitude: -86.1581 }],
  [/^America\/Kentucky\//, { countryCode: 'US', region: 'KY', city: 'Louisville', latitude: 38.2527, longitude: -85.7585 }],
  [/^America\/Chicago/, { countryCode: 'US', region: 'IL', city: 'Chicago', latitude: 41.8781, longitude: -87.6298 }],
  [/^America\/Denver/, { countryCode: 'US', region: 'CO', city: 'Denver', latitude: 39.7392, longitude: -104.9903 }],
  [/^America\/Boise/, { countryCode: 'US', region: 'ID', city: 'Boise', latitude: 43.6150, longitude: -116.2023 }],
  [/^America\/Phoenix/, { countryCode: 'US', region: 'AZ', city: 'Phoenix', latitude: 33.4484, longitude: -112.0740 }],
  [/^America\/Los_Angeles/, { countryCode: 'US', region: 'CA', city: 'Los Angeles', latitude: 34.0522, longitude: -118.2437 }],
  [/^America\/(Anchorage|Adak)/, { countryCode: 'US', region: 'AK', city: 'Anchorage', latitude: 61.2181, longitude: -149.9003 }],
  [/^Pacific\/Honolulu/, { countryCode: 'US', region: 'HI', city: 'Honolulu', latitude: 21.3069, longitude: -157.8583 }],
]

function timezoneLocation(timezone) {
  return timezoneLocations.find(([pattern]) => pattern.test(String(timezone || '')))?.[1] || null
}

function approximateLocation(ip, timezone = '') {
  const normalized = String(ip || '').replace(/^::ffff:/, '')
  const location = geoip.lookup(normalized)
  if (location?.ll?.length === 2) return { countryCode: location.country || '', region: location.region || '', city: location.city || '', latitude: location.ll[0], longitude: location.ll[1] }
  return timezoneLocation(timezone) || { countryCode: '', region: '', city: '', latitude: null, longitude: null }
}

async function createSession(account) {
  const token = crypto.randomBytes(32).toString('hex')
  const expiresAt = new Date(Date.now() + sessionDurationMs)
  await pool.query('INSERT INTO exchange_sessions (token_hash, account_email, expires_at) VALUES ($1, $2, $3)', [sessionTokenHash(token), account.email, expiresAt])
  return { token, expiresAt: expiresAt.toISOString() }
}

app.use(express.json({ limit: '28mb' }))
app.use(express.static(frontendDirectory, { index: false }))
app.use('/uploads/banners', express.static(bannerDirectory, { fallthrough: false }))
app.use((_request, response, next) => {
  const origin = _request.headers.origin
  const allowedOrigins = new Set([
    process.env.FRONTEND_ORIGIN,
    'https://blackjaguar251.github.io',
    'http://localhost:5175',
    'http://127.0.0.1:5175',
  ].filter(Boolean))
  if (origin && allowedOrigins.has(origin)) {
    response.setHeader('Access-Control-Allow-Origin', origin)
    response.setHeader('Vary', 'Origin')
  }
  response.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')
  response.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization')
  if (_request.method === 'OPTIONS') return response.sendStatus(204)
  next()
})

app.post('/api/analytics/visit', async (request, response) => {
  const visitorId = String(request.body?.visitorId || '').trim()
  const page = String(request.body?.page || '/').slice(0, 300)
  if (!/^[a-f0-9-]{16,100}$/i.test(visitorId)) return response.status(400).json({ error: 'A valid visitor id is required' })
  try {
    let accountEmail = null
    const token = String(request.headers.authorization || '').replace(/^Bearer\s+/i, '').trim()
    if (token) {
      const session = await pool.query(`
        SELECT s.account_email, u.adminstatus
        FROM exchange_sessions s
        JOIN exchange_users u ON u.email = s.account_email
        WHERE s.token_hash = $1 AND s.expires_at > NOW()
      `, [sessionTokenHash(token)])
      if (session.rows[0]?.adminstatus) return response.status(202).json({ ok: true, skipped: true })
      accountEmail = session.rows[0]?.account_email || null
    }
    const userAgent = String(request.headers['user-agent'] || '').slice(0, 500)
    const details = request.body?.details || {}
    const language = analyticsText(details.language, 40)
    const timezone = analyticsText(details.timezone, 80)
    const location = approximateLocation(requestIp(request), timezone)
    const referrer = analyticsText(details.referrer, 500)
    const source = analyticsText(details.source, 80, 'Direct')
    const campaign = analyticsText(details.campaign, 120)
    const screenWidth = Math.max(0, Math.min(10000, Number(details.screenWidth) || 0))
    const screenHeight = Math.max(0, Math.min(10000, Number(details.screenHeight) || 0))
    const notedVisitor = screenWidth > 0 && screenHeight > 0 && timezone
      ? await pool.query(`
          SELECT e.visitor_key, e.country_code, e.region, e.city, e.latitude, e.longitude
          FROM exchange_visitor_events e
          JOIN exchange_visitor_notes n USING (visitor_key)
          WHERE n.note <> ''
            AND e.screen_width = $1
            AND e.screen_height = $2
            AND e.timezone = $3
          GROUP BY e.visitor_key, e.country_code, e.region, e.city, e.latitude, e.longitude, n.updated_at
          ORDER BY n.updated_at DESC
          LIMIT 1
        `, [screenWidth, screenHeight, timezone])
      : null
    const resolvedVisitorKey = notedVisitor?.rows[0]?.visitor_key || analyticsHash(visitorId)
    const matchedLocation = notedVisitor?.rows[0]
    const resolvedLocation = matchedLocation?.latitude !== null && matchedLocation?.longitude !== null
      ? { countryCode: matchedLocation.country_code, region: matchedLocation.region, city: matchedLocation.city, latitude: matchedLocation.latitude, longitude: matchedLocation.longitude }
      : location
    await pool.query(`
      INSERT INTO exchange_visitor_events
        (visitor_key, account_email, ip_fingerprint, device_type, browser, operating_system,
         language, timezone, screen_width, screen_height, referrer, traffic_source, campaign,
         country_code, region, city, latitude, longitude, page)
      VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, 0), NULLIF($10, 0), NULLIF($11, ''), NULLIF($12, ''), NULLIF($13, ''), NULLIF($14, ''), NULLIF($15, ''), NULLIF($16, ''), $17, $18, $19)
    `, [resolvedVisitorKey, accountEmail, analyticsHash(requestIp(request)), visitorDevice(userAgent), visitorBrowser(userAgent), visitorOs(userAgent), language, timezone, screenWidth, screenHeight, referrer, source, campaign, resolvedLocation.countryCode, resolvedLocation.region, resolvedLocation.city, resolvedLocation.latitude, resolvedLocation.longitude, page])
    return response.status(202).json({ ok: true })
  } catch (error) {
    // Analytics must never make the customer-facing site fail.
    return response.status(202).json({ ok: false })
  }
})

async function refreshUsdtToBirr() {
  if (!process.env.P2P_ARMY_API_KEY) {
    throw new Error('P2P Army API key is not configured')
  }

  const upstream = await fetch(p2pArmyUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-APIKEY': process.env.P2P_ARMY_API_KEY },
    body: JSON.stringify({ market: 'bingx', fiat: 'ETB', asset: 'USDT', side: 'SELL', limit: 5, amount: 100000 }),
    signal: AbortSignal.timeout(15000),
  })
  const data = await upstream.json().catch(() => ({}))
  if (!upstream.ok || !data.ads?.[4]?.price) throw new Error(data?.errText || 'Fewer than five BingX P2P sell prices returned')

  const fifthSellPrice = Number(data.ads[4].price)
  if (!Number.isFinite(fifthSellPrice) || fifthSellPrice <= 0) throw new Error('The fifth BingX P2P sell price is invalid')
  const lowerPrice = Math.floor(fifthSellPrice)
  const price = fifthSellPrice - lowerPrice >= 0.5 ? lowerPrice + 1 : lowerPrice
  await pool.query(`
    INSERT INTO usdtobirr (id, usdt, birr)
    VALUES (1, 1, $1)
    ON CONFLICT (id) DO UPDATE SET usdt = EXCLUDED.usdt, birr = EXCLUDED.birr, created_at = NOW()
  `, [price])
  console.log(`USDT/Birr database value updated: ${price}`)
}

app.get('/api/usdt-to-birr', async (_request, response) => {
  try {
    const result = await pool.query('SELECT birr, deduction, created_at FROM usdtobirr WHERE id = 1')
    if (!result.rows[0]) return response.status(404).json({ error: 'USDT/Birr value is not available yet' })
    return response.json(result.rows[0])
  } catch (error) {
    return response.status(500).json({ error: `Database unavailable: ${error.message}` })
  }
})

app.get('/api/rate', async (_request, response) => {
  try {
    const result = await pool.query('SELECT birr, deduction, created_at FROM usdtobirr WHERE id = 1')
    if (!result.rows[0]) return response.status(404).json({ error: 'Rate is not available yet' })
    return response.json(result.rows[0])
  } catch (error) {
    return response.status(500).json({ error: `Database unavailable: ${error.message}` })
  }
})

app.get('/api/admin/rate', requireAdmin, async (_request, response) => {
  try {
    const result = await pool.query('SELECT birr, deduction, created_at FROM usdtobirr WHERE id = 1')
    if (!result.rows[0]) return response.status(404).json({ error: 'Rate is not available yet' })
    return response.json(result.rows[0])
  } catch (error) {
    return response.status(500).json({ error: `Database unavailable: ${error.message}` })
  }
})

app.get('/api/admin/users', requireAdmin, async (_request, response) => {
  try {
    const result = await pool.query("SELECT email, full_name, phone_number, role, adminstatus, created_at FROM exchange_users WHERE role = 'user' AND adminstatus = FALSE ORDER BY created_at DESC")
    return response.json({ users: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `User list unavailable: ${error.message}` })
  }
})

app.get('/api/admin/administrators', requireAdmin, async (_request, response) => {
  try {
    const result = await pool.query("SELECT email, full_name, role, adminstatus, created_at FROM exchange_users WHERE adminstatus = TRUE ORDER BY created_at ASC")
    return response.json({ administrators: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Administrator list unavailable: ${error.message}` })
  }
})

app.put('/api/admin/accounts/:email/admin-status', requireAdmin, async (request, response) => {
  const email = String(request.params.email || '').trim().toLowerCase()
  const adminstatus = request.body?.adminstatus !== false
  try {
    const result = await pool.query("UPDATE exchange_users SET adminstatus = $1 WHERE email = $2 AND role IN ('user', 'agent') RETURNING email, full_name, role, adminstatus", [adminstatus, email])
    if (!result.rows[0]) return response.status(404).json({ error: 'Customer or agent account not found' })
    return response.json({ ok: true, account: result.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Administrator status could not be updated: ${error.message}` })
  }
})

app.delete('/api/admin/administrators/:email', requireAdmin, async (request, response) => {
  const email = String(request.params.email || '').trim().toLowerCase()
  if (email === request.authSession.account_email.toLowerCase()) return response.status(400).json({ error: 'You cannot delete the administrator account you are currently using.' })
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const count = await client.query('SELECT COUNT(*)::int AS count FROM exchange_users WHERE adminstatus = TRUE')
    if (count.rows[0].count <= 1) {
      await client.query('ROLLBACK')
      return response.status(409).json({ error: 'At least one administrator account must remain.' })
    }
    const account = await client.query('SELECT email FROM exchange_users WHERE email = $1 AND adminstatus = TRUE FOR UPDATE', [email])
    if (!account.rows[0]) {
      await client.query('ROLLBACK')
      return response.status(404).json({ error: 'Administrator account not found' })
    }
    await client.query('DELETE FROM exchange_sessions WHERE account_email = $1', [email])
    await client.query('DELETE FROM exchange_users WHERE email = $1', [email])
    await client.query('COMMIT')
    return response.json({ ok: true })
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    return response.status(500).json({ error: `Administrator account could not be deleted: ${error.message}` })
  } finally {
    client.release()
  }
})

app.delete('/api/admin/users/:email', requireAdmin, async (request, response) => {
  const email = String(request.params.email || '').trim().toLowerCase()
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const account = await client.query("SELECT email FROM exchange_users WHERE email = $1 AND role = 'user' AND adminstatus = FALSE FOR UPDATE", [email])
    if (!account.rows[0]) {
      await client.query('ROLLBACK')
      return response.status(404).json({ error: 'User account not found' })
    }
    const receipts = await client.query('SELECT id FROM exchange_receipts WHERE user_email = $1', [email])
    for (const receipt of receipts.rows) {
      await client.query('DELETE FROM exchange_receipt_verifications WHERE receipt_id = $1', [receipt.id])
      await client.query('DELETE FROM exchange_receipt_parts WHERE receipt_id = $1', [receipt.id])
    }
    await client.query('DELETE FROM exchange_receipts WHERE user_email = $1', [email])
    await client.query('DELETE FROM exchange_users WHERE email = $1', [email])
    await client.query('COMMIT')
    return response.json({ ok: true })
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    return response.status(500).json({ error: `User account could not be deleted: ${error.message}` })
  } finally {
    client.release()
  }
})

app.get('/api/admin/messages', requireAdmin, async (_request, response) => {
  try {
    const result = await pool.query(`
      SELECT m.id, m.user_email, COALESCE(u.full_name, m.user_email) AS user_name,
             m.message, m.attachment_original, m.attachment_mime, m.admin_reply, m.admin_reply_at,
             COALESCE((SELECT json_agg(json_build_object('id', r.id, 'reply', r.reply, 'created_at', r.created_at) ORDER BY r.created_at ASC) FROM exchange_support_replies r WHERE r.message_id = m.id), CASE WHEN m.admin_reply IS NOT NULL THEN json_build_array(json_build_object('id', 0, 'reply', m.admin_reply, 'created_at', m.admin_reply_at)) ELSE '[]'::json END) AS admin_replies,
             m.status, m.created_at, m.updated_at
      FROM exchange_support_messages m
      LEFT JOIN exchange_users u ON u.email = m.user_email
      ORDER BY m.created_at DESC
      LIMIT 500
    `)
    return response.json({ messages: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Admin messages unavailable: ${error.message}` })
  }
})

app.get('/api/admin/messages/:id/attachment', requireAdmin, async (request, response) => {
  try {
    const result = await pool.query('SELECT attachment_stored, attachment_original, attachment_mime FROM exchange_support_messages WHERE id = $1', [request.params.id])
    const attachment = result.rows[0]
    if (!attachment?.attachment_stored) return response.status(404).json({ error: 'Attachment not found' })
    const storedName = path.basename(attachment.attachment_stored)
    if (storedName !== attachment.attachment_stored || !storedName.startsWith('user-receipt-')) return response.status(404).json({ error: 'Attachment not found' })
    const filePath = path.resolve(userReceiptDirectory, storedName)
    if (path.dirname(filePath) !== path.resolve(userReceiptDirectory)) return response.status(404).json({ error: 'Attachment not found' })
    const fileInfo = await stat(filePath)
    if (!fileInfo.isFile()) return response.status(404).json({ error: 'Attachment not found' })
    const safeMime = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'application/pdf'])
    if (!safeMime.has(attachment.attachment_mime)) return response.status(415).json({ error: 'Unsupported attachment type' })
    const safeDownloadName = String(attachment.attachment_original || storedName).replace(/[^\x20-\x7E]|["/\\;]/g, '_')
    response.setHeader('Content-Type', attachment.attachment_mime)
    response.setHeader('Content-Disposition', `${request.query.download === '1' ? 'attachment' : 'inline'}; filename="${safeDownloadName}"`)
    response.setHeader('Cache-Control', 'private, no-store')
    response.setHeader('X-Content-Type-Options', 'nosniff')
    return response.sendFile(filePath, error => {
      if (error && !response.headersSent) response.status(404).json({ error: 'Attachment could not be opened' })
    })
  } catch (error) {
    if (error.code === 'ENOENT') return response.status(404).json({ error: 'Attachment file is missing' })
    return response.status(500).json({ error: `Attachment could not be opened: ${error.message}` })
  }
})

app.put('/api/admin/messages/:id/status', requireAdmin, async (request, response) => {
  const status = String(request.body?.status || '').trim().toLowerCase()
  if (!['unread', 'read', 'replied'].includes(status)) return response.status(400).json({ error: 'Choose a valid message status' })
  try {
    const result = await pool.query('UPDATE exchange_support_messages SET status = $1, updated_at = NOW() WHERE id = $2 RETURNING id, status, updated_at', [status, request.params.id])
    if (!result.rows[0]) return response.status(404).json({ error: 'Message not found' })
    return response.json({ ok: true, message: result.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Message status could not be updated: ${error.message}` })
  }
})

app.put('/api/admin/conversations/:email/read', requireAdmin, async (request, response) => {
  try {
    const result = await pool.query("UPDATE exchange_support_messages SET status = 'read', updated_at = NOW() WHERE user_email = $1 AND status = 'unread' RETURNING id", [request.params.email])
    return response.json({ ok: true, updated: result.rowCount })
  } catch (error) {
    return response.status(500).json({ error: `Conversation could not be marked read: ${error.message}` })
  }
})

app.post('/api/admin/messages/:id/reply', requireAdmin, async (request, response) => {
  const reply = String(request.body?.reply || '').trim()
  if (!reply || reply.length > 2000) return response.status(400).json({ error: 'Write a reply up to 2000 characters' })
  try {
    const saved = await pool.query('INSERT INTO exchange_support_replies (message_id, reply) SELECT id, $1 FROM exchange_support_messages WHERE id = $2 RETURNING id, message_id, reply, created_at', [reply, request.params.id])
    if (!saved.rows[0]) return response.status(404).json({ error: 'Message not found' })
    const result = await pool.query("UPDATE exchange_support_messages SET admin_reply = $1, admin_reply_at = $2, status = 'replied', updated_at = NOW() WHERE id = $3 RETURNING id, admin_reply, admin_reply_at, status, updated_at", [reply, saved.rows[0].created_at, request.params.id])
    return response.json({ ok: true, message: result.rows[0], reply: saved.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Reply could not be sent: ${error.message}` })
  }
})

app.get('/api/admin/pending-transactions', requireAdmin, async (_request, response) => {
  try {
    await pool.query("UPDATE exchange_pending_transactions SET status = 'expired', updated_at = NOW() WHERE status = 'awaiting_payment' AND expires_at <= NOW()")
    const result = await pool.query(`
      SELECT t.*, COALESCE(r.status, t.status) AS receipt_status, COALESCE(a.full_name, u.full_name, t.payment_agent_email) AS agent_name
      FROM exchange_pending_transactions t
      LEFT JOIN exchange_receipts r ON r.id = t.receipt_id
      LEFT JOIN exchange_users u ON u.email = t.payment_agent_email
      LEFT JOIN exchange_agents a ON a.user_email = t.payment_agent_email
      WHERE t.status IN ('awaiting_payment', 'payment_confirmed', 'receipt_submitted', 'expired')
        AND COALESCE(r.status, t.status) <> 'complete'
      ORDER BY t.created_at DESC
      LIMIT 500
    `)
    return response.json({ transactions: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Pending transactions unavailable: ${error.message}` })
  }
})

app.put('/api/admin/pending-transactions/:id/status', requireAdmin, async (request, response) => {
  const allowedStatuses = new Set(['awaiting_payment', 'payment_confirmed', 'receipt_submitted', 'expired', 'complete'])
  const status = String(request.body?.status || '').trim().toLowerCase()
  if (!allowedStatuses.has(status)) return response.status(400).json({ error: 'Choose a valid transaction status' })
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const pending = await client.query('SELECT * FROM exchange_pending_transactions WHERE id = $1 FOR UPDATE', [request.params.id])
    const transaction = pending.rows[0]
    if (!transaction) {
      await client.query('ROLLBACK')
      return response.status(404).json({ error: 'Pending transaction not found' })
    }
    const updated = await client.query(`
      UPDATE exchange_pending_transactions
      SET status = $1,
          confirmed_at = CASE WHEN $1 IN ('payment_confirmed', 'receipt_submitted', 'complete') THEN COALESCE(confirmed_at, NOW()) ELSE confirmed_at END,
          updated_at = NOW()
      WHERE id = $2
      RETURNING *
    `, [status, request.params.id])
    if (status === 'complete') {
      if (transaction.receipt_id) {
        await client.query("UPDATE exchange_receipts SET status = 'complete' WHERE id = $1", [transaction.receipt_id])
      } else {
        const receipt = await client.query(`
          INSERT INTO exchange_receipts
            (user_email, amount, payment_method, payment_agent_email, payment_recipient, sender_name, receiver_name,
             receiver_bank_name, receiver_bank_account, original_file, stored_file, mime_type, file_data, status, pending_transaction_id)
          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'admin-status-update', 'admin-status-update',
                  'application/octet-stream', NULL, 'complete', $10)
          RETURNING id
        `, [transaction.user_email, transaction.amount, transaction.payment_method, transaction.payment_agent_email,
          transaction.payment_recipient, transaction.sender_name, transaction.receiver_name, transaction.receiver_bank_name,
          transaction.receiver_bank_account, transaction.id])
        await client.query('UPDATE exchange_pending_transactions SET receipt_id = $1 WHERE id = $2', [receipt.rows[0].id, transaction.id])
      }
    } else if (transaction.receipt_id) {
      const receiptStatus = status === 'receipt_submitted' ? 'submitted' : status === 'expired' ? 'send_delayed' : 'submitted'
      await client.query('UPDATE exchange_receipts SET status = $1 WHERE id = $2', [receiptStatus, transaction.receipt_id])
    }
    await client.query('COMMIT')
    return response.json({ ok: true, transaction: updated.rows[0] })
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    if (error.code === '23505') return response.status(409).json({ error: 'This transaction already has a receipt record.' })
    return response.status(500).json({ error: `Transaction status could not be updated: ${error.message}` })
  } finally {
    client.release()
  }
})

app.get('/api/admin/agents', requireAdmin, async (_request, response) => {
  try {
    const result = await pool.query(`
      SELECT u.email, COALESCE(a.full_name, u.full_name, u.email) AS full_name, u.created_at,
             COALESCE(jsonb_agg(jsonb_build_object('id', p.id, 'method', p.method, 'details', p.details) ORDER BY p.id)
               FILTER (WHERE p.id IS NOT NULL), '[]'::jsonb) AS payment_details
      FROM exchange_users u
      LEFT JOIN exchange_agents a ON a.user_email = u.email
      LEFT JOIN exchange_agent_payment_details p ON p.agent_email = u.email
      WHERE u.role = 'agent' AND u.adminstatus = FALSE
      GROUP BY u.email, a.full_name, u.full_name, u.created_at
      ORDER BY u.created_at DESC
    `)
    return response.json({ agents: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Agent list unavailable: ${error.message}` })
  }
})

app.get('/api/admin/dashboard', requireAdmin, async (request, response) => {
  const periods = {
    day: { duration: '24 hours', bucket: 'hour', step: '1 hour' },
    week: { duration: '7 days', bucket: 'day', step: '1 day' },
    month: { duration: '30 days', bucket: 'day', step: '1 day' },
    year: { duration: '12 months', bucket: 'month', step: '1 month' },
  }
  const period = periods[String(request.query.period || 'week').toLowerCase()] || periods.week
  try {
    const stats = await pool.query(`
      WITH rate AS (
        SELECT CASE WHEN birr > 0 THEN deduction / birr ELSE 0 END AS profit_rate
        FROM usdtobirr
        WHERE id = 1
      ), profit_rows AS (
        SELECT amount,
               COALESCE(total_profit_amount, amount * (SELECT profit_rate FROM rate)) AS total_profit,
               COALESCE(agent_profit_amount, amount * (SELECT profit_rate FROM rate) / 2) AS agent_payout,
               COALESCE(profit_percentage, (SELECT profit_rate FROM rate) * 100) AS profit_percentage,
               COALESCE(agent_profit_percentage, (SELECT profit_rate FROM rate) * 50) AS agent_profit_percentage
        FROM exchange_pending_transactions
        WHERE agent_transfer_status = 'sent'
          AND agent_transfer_at >= NOW() - $1::interval
        UNION ALL
        SELECT r.amount,
               r.amount * (SELECT profit_rate FROM rate),
               r.amount * (SELECT profit_rate FROM rate) / 2,
               (SELECT profit_rate FROM rate) * 100,
               (SELECT profit_rate FROM rate) * 50
        FROM exchange_receipts r
        WHERE r.status = 'complete'
          AND r.created_at >= NOW() - $1::interval
          AND NOT EXISTS (
            SELECT 1
            FROM exchange_pending_transactions t
            WHERE t.agent_transfer_status = 'sent'
              AND (t.receipt_id = r.id OR t.id = r.pending_transaction_id)
          )
      )
      SELECT COUNT(*)::int AS transactions,
             COUNT(*) FILTER (WHERE status = 'complete')::int AS completed_transactions,
             COALESCE(SUM(amount), 0)::numeric AS volume,
             COALESCE(SUM(amount) FILTER (WHERE status = 'complete'), 0)::numeric AS completed_volume,
             COALESCE((SELECT SUM(total_profit) FROM profit_rows), 0)::numeric AS total_profit,
             COALESCE((SELECT SUM(agent_payout) FROM profit_rows), 0)::numeric AS agent_payout,
             COALESCE((SELECT AVG(profit_percentage) FROM profit_rows), 0)::numeric AS profit_percentage,
             COALESCE((SELECT AVG(agent_profit_percentage) FROM profit_rows), 0)::numeric AS agent_profit_percentage
      FROM exchange_receipts
      WHERE created_at >= NOW() - $1::interval
    `, [period.duration])
    const series = await pool.query(`
      WITH buckets AS (
        SELECT generate_series(
          date_trunc('${period.bucket}', NOW() - $1::interval),
          date_trunc('${period.bucket}', NOW()),
          $2::interval
        ) AS bucket
      ), activity AS (
        SELECT date_trunc('${period.bucket}', created_at) AS bucket,
               COUNT(*)::int AS transactions,
               COUNT(*) FILTER (WHERE status = 'complete')::int AS completed_transactions,
               COALESCE(SUM(amount), 0)::numeric AS volume,
               COALESCE(SUM(amount) FILTER (WHERE status = 'complete'), 0)::numeric AS completed_volume,
               0::numeric AS total_profit,
               0::numeric AS agent_payout
        FROM exchange_receipts
        WHERE created_at >= NOW() - $1::interval
        GROUP BY 1
      ), agent_activity AS (
        SELECT date_trunc('${period.bucket}', agent_transfer_at) AS bucket,
               COALESCE(SUM(total_profit_amount), 0)::numeric AS total_profit,
               COALESCE(SUM(agent_profit_amount), 0)::numeric AS agent_payout
        FROM exchange_pending_transactions
        WHERE agent_transfer_status = 'sent' AND agent_transfer_at >= NOW() - $1::interval
        GROUP BY 1
      )
      SELECT b.bucket, COALESCE(a.transactions, 0)::int AS transactions,
             COALESCE(a.completed_transactions, 0)::int AS completed_transactions,
             COALESCE(a.volume, 0)::numeric AS volume,
             COALESCE(a.completed_volume, 0)::numeric AS completed_volume,
             COALESCE(a.total_profit, 0)::numeric + COALESCE(ap.total_profit, 0)::numeric AS total_profit,
             COALESCE(a.agent_payout, 0)::numeric + COALESCE(ap.agent_payout, 0)::numeric AS agent_payout
      FROM buckets b LEFT JOIN activity a USING (bucket) LEFT JOIN agent_activity ap USING (bucket)
      ORDER BY b.bucket
    `, [period.duration, period.step])
    const agents = await pool.query(`
      SELECT COALESCE(u.full_name, u.email, t.payment_agent_email, 'Unassigned') AS name,
             COALESCE(t.payment_agent_email, 'unassigned') AS email,
             COUNT(*)::int AS transactions,
             COALESCE(SUM(t.amount), 0)::numeric AS volume,
             COALESCE(SUM(t.total_profit_amount), 0)::numeric AS total_profit,
             COALESCE(SUM(t.agent_profit_amount), 0)::numeric AS payout,
             COALESCE(AVG(t.profit_percentage), 0)::numeric AS profit_percentage,
             COALESCE(AVG(t.agent_profit_percentage), 0)::numeric AS agent_profit_percentage
      FROM exchange_pending_transactions t
      LEFT JOIN exchange_users u ON u.email = t.payment_agent_email
      WHERE t.agent_transfer_status = 'sent' AND t.agent_transfer_at >= NOW() - $1::interval
      GROUP BY u.full_name, u.email, t.payment_agent_email
      ORDER BY payout DESC, name
    `, [period.duration])
    return response.json({
      period: Object.keys(periods).find(key => periods[key] === period) || 'week',
      agentProfitShare: 0.5,
      stats: stats.rows[0],
      series: series.rows,
      agents: agents.rows,
    })
  } catch (error) {
    return response.status(500).json({ error: `Dashboard data unavailable: ${error.message}` })
  }
})

app.get('/api/admin/analytics', requireAdmin, async (request, response) => {
  const periods = { day: '24 hours', week: '7 days', month: '30 days', year: '12 months' }
  const period = String(request.query.period || 'week').toLowerCase()
  const duration = periods[period] || periods.week
  try {
    const [summary, devices, seriesResult, recent, locations] = await Promise.all([
      pool.query(`
        WITH current_visitors AS (
          SELECT visitor_key, COUNT(*) AS visits
          FROM exchange_visitor_events
          WHERE created_at >= NOW() - $1::interval
          GROUP BY visitor_key
        )
        SELECT COUNT(*)::int AS visits,
               COUNT(*) FILTER (WHERE account_email IS NOT NULL)::int AS registered_visits,
               COUNT(DISTINCT visitor_key)::int AS unique_visitors,
               COUNT(DISTINCT visitor_key) FILTER (WHERE visitor_key IN (SELECT visitor_key FROM current_visitors WHERE visits > 1))::int AS returning_visitors,
               COUNT(DISTINCT ip_fingerprint)::int AS ip_fingerprints
        FROM exchange_visitor_events
        WHERE created_at >= NOW() - $1::interval
      `, [duration]),
      pool.query(`
        SELECT device_type AS device, COUNT(DISTINCT visitor_key)::int AS visitors, COUNT(*)::int AS visits
        FROM exchange_visitor_events
        WHERE created_at >= NOW() - $1::interval
        GROUP BY device_type ORDER BY visitors DESC, device
      `, [duration]),
      pool.query(`
        SELECT date_trunc('day', bucket)::date AS date, SUM(visits)::int AS visits, SUM(unique_visitors)::int AS unique_visitors, SUM(new_visitors)::int AS new_visitors
        FROM (
          SELECT date_trunc('day', e.created_at) AS bucket, COUNT(*) AS visits, COUNT(DISTINCT e.visitor_key) AS unique_visitors,
                 COUNT(DISTINCT e.visitor_key) FILTER (WHERE first_seen.first_seen_at >= date_trunc('day', e.created_at)) AS new_visitors
          FROM exchange_visitor_events e
          JOIN (SELECT visitor_key, MIN(created_at) AS first_seen_at FROM exchange_visitor_events GROUP BY visitor_key) first_seen USING (visitor_key)
          WHERE e.created_at >= NOW() - $1::interval
          GROUP BY 1
        ) daily GROUP BY bucket ORDER BY bucket
      `, [duration]),
      pool.query(`
        SELECT visitor_key, MAX(ip_fingerprint) AS ip_fingerprint, MAX(device_type) AS device_type,
               MAX(browser) AS browser, MAX(operating_system) AS operating_system, MAX(language) AS language,
               MAX(timezone) AS timezone, MAX(screen_width)::int AS screen_width, MAX(screen_height)::int AS screen_height,
               MAX(referrer) AS referrer, MAX(traffic_source) AS traffic_source, MAX(campaign) AS campaign,
               MAX(country_code) AS country_code, MAX(region) AS region, MAX(city) AS city,
               MAX(latitude)::numeric AS latitude, MAX(longitude)::numeric AS longitude,
               COALESCE(MAX(n.note), '') AS admin_note,
               (ARRAY_AGG(page ORDER BY created_at ASC))[1] AS landing_page,
               COUNT(*)::int AS visits, BOOL_OR(account_email IS NOT NULL) AS registered,
               MAX(created_at) AS last_seen
        FROM exchange_visitor_events
        LEFT JOIN exchange_visitor_notes n USING (visitor_key)
        WHERE created_at >= NOW() - $1::interval
        GROUP BY visitor_key ORDER BY last_seen DESC LIMIT 50
      `, [duration]),
      pool.query(`
        WITH located_events AS (
          SELECT *,
                 CASE WHEN timezone LIKE 'America/%' OR timezone = 'Pacific/Honolulu' THEN 'US' ELSE NULLIF(country_code, '') END AS map_country_code,
                 COALESCE(NULLIF(city, ''), CASE
                   WHEN timezone LIKE 'America/New_York%' THEN 'New York'
                   WHEN timezone LIKE 'America/Detroit%' THEN 'Detroit'
                   WHEN timezone LIKE 'America/Indiana/%' THEN 'Indianapolis'
                   WHEN timezone LIKE 'America/Kentucky/%' THEN 'Louisville'
                   WHEN timezone LIKE 'America/Chicago%' THEN 'Chicago'
                   WHEN timezone LIKE 'America/Denver%' THEN 'Denver'
                   WHEN timezone LIKE 'America/Boise%' THEN 'Boise'
                   WHEN timezone LIKE 'America/Phoenix%' THEN 'Phoenix'
                   WHEN timezone LIKE 'America/Los_Angeles%' THEN 'Los Angeles'
                   WHEN timezone LIKE 'America/Anchorage%' OR timezone LIKE 'America/Adak%' THEN 'Anchorage'
                   WHEN timezone LIKE 'Pacific/Honolulu%' THEN 'Honolulu'
                 END) AS map_city,
                 COALESCE(latitude, CASE
                   WHEN timezone LIKE 'America/New_York%' THEN 40.7128
                   WHEN timezone LIKE 'America/Detroit%' THEN 42.3314
                   WHEN timezone LIKE 'America/Indiana/%' THEN 39.7684
                   WHEN timezone LIKE 'America/Kentucky/%' THEN 38.2527
                   WHEN timezone LIKE 'America/Chicago%' THEN 41.8781
                   WHEN timezone LIKE 'America/Denver%' THEN 39.7392
                   WHEN timezone LIKE 'America/Boise%' THEN 43.6150
                   WHEN timezone LIKE 'America/Phoenix%' THEN 33.4484
                   WHEN timezone LIKE 'America/Los_Angeles%' THEN 34.0522
                   WHEN timezone LIKE 'America/Anchorage%' OR timezone LIKE 'America/Adak%' THEN 61.2181
                   WHEN timezone LIKE 'Pacific/Honolulu%' THEN 21.3069
                 END) AS map_latitude,
                 COALESCE(longitude, CASE
                   WHEN timezone LIKE 'America/New_York%' THEN -74.0060
                   WHEN timezone LIKE 'America/Detroit%' THEN -83.0458
                   WHEN timezone LIKE 'America/Indiana/%' THEN -86.1581
                   WHEN timezone LIKE 'America/Kentucky/%' THEN -85.7585
                   WHEN timezone LIKE 'America/Chicago%' THEN -87.6298
                   WHEN timezone LIKE 'America/Denver%' THEN -104.9903
                   WHEN timezone LIKE 'America/Boise%' THEN -116.2023
                   WHEN timezone LIKE 'America/Phoenix%' THEN -112.0740
                   WHEN timezone LIKE 'America/Los_Angeles%' THEN -118.2437
                   WHEN timezone LIKE 'America/Anchorage%' OR timezone LIKE 'America/Adak%' THEN -149.9003
                   WHEN timezone LIKE 'Pacific/Honolulu%' THEN -157.8583
                 END) AS map_longitude
          FROM exchange_visitor_events
          WHERE created_at >= NOW() - $1::interval
        )
        SELECT map_country_code AS country_code, MAX(region) AS region, map_city AS city, MAX(timezone) AS timezone,
               AVG(map_latitude)::numeric AS latitude, AVG(map_longitude)::numeric AS longitude,
               COUNT(DISTINCT visitor_key)::int AS visitors, COUNT(*)::int AS visits
        FROM located_events
        WHERE map_country_code IN (
            'US',
            'DZ', 'AO', 'BJ', 'BW', 'BF', 'BI', 'CV', 'CM', 'CF', 'TD', 'KM', 'CG', 'CD', 'CI', 'DJ', 'EG', 'GQ', 'ER', 'SZ', 'ET', 'GA', 'GM', 'GH', 'GN', 'GW', 'KE', 'LS', 'LR', 'LY', 'MG', 'MW', 'ML', 'MR', 'MU', 'MA', 'MZ', 'NA', 'NE', 'NG', 'RW', 'ST', 'SN', 'SC', 'SL', 'SO', 'ZA', 'SS', 'SD', 'TZ', 'TG', 'TN', 'UG', 'ZM', 'ZW',
            'AR', 'BO', 'BR', 'CL', 'CO', 'EC', 'FK', 'GF', 'GY', 'PY', 'PE', 'SR', 'UY', 'VE'
          )
          AND map_latitude IS NOT NULL AND map_longitude IS NOT NULL
        GROUP BY map_country_code, map_city ORDER BY visitors DESC, map_country_code, map_city
      `, [duration]),
    ])
    const series = seriesResult.rows
    const recentDays = series.slice(-7)
    const averageNewVisitors = recentDays.length ? recentDays.reduce((total, item) => total + Number(item.new_visitors || 0), 0) / recentDays.length : 0
    const today = series[series.length - 1] || { new_visitors: 0, visits: 0, unique_visitors: 0 }
    const forecast = { expected_new_visitors_today: Math.round(averageNewVisitors * 10) / 10, new_visitors_today: Number(today.new_visitors || 0), returning_visitors_today: Math.max(0, Number(today.unique_visitors || 0) - Number(today.new_visitors || 0)), signal: averageNewVisitors >= 2 ? 'Likely visitor demand' : averageNewVisitors >= 0.5 ? 'Possible visitor demand' : 'Low visitor demand', confidence: recentDays.length >= 3 ? 'Based on recent daily activity' : 'Waiting for more daily activity' }
    return response.json({ period: periods[period] ? period : 'week', summary: summary.rows[0], devices: devices.rows, series, recent: recent.rows, locations: locations.rows, forecast })
  } catch (error) {
    return response.status(500).json({ error: `Visitor analytics unavailable: ${error.message}` })
  }
})

app.put('/api/admin/analytics/visitors/:visitorKey/note', requireAdmin, async (request, response) => {
  const visitorKey = String(request.params.visitorKey || '').trim()
  const note = String(request.body?.note || '').trim()
  if (!visitorKey || visitorKey.length > 128 || note.length > 500) return response.status(400).json({ error: 'Commentary must be 500 characters or fewer.' })
  try {
    const result = await pool.query(`
      INSERT INTO exchange_visitor_notes (visitor_key, note, updated_at)
      VALUES ($1, $2, NOW())
      ON CONFLICT (visitor_key) DO UPDATE SET note = EXCLUDED.note, updated_at = NOW()
      RETURNING visitor_key, note, updated_at
    `, [visitorKey, note])
    return response.json({ note: result.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Visitor commentary could not be saved: ${error.message}` })
  }
})

app.get('/api/admin/crypto-wallets', requireAdmin, async (_request, response) => {
  try {
    const result = await pool.query('SELECT id, asset, network, address, label, display_order, created_at, updated_at FROM exchange_crypto_wallets ORDER BY display_order ASC, id ASC')
    return response.json({ wallets: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Crypto wallets unavailable: ${error.message}` })
  }
})

app.post('/api/admin/crypto-wallets', requireAdmin, async (request, response) => {
  const asset = String(request.body?.asset || '').trim().toUpperCase()
  const network = String(request.body?.network || '').trim()
  const address = String(request.body?.address || '').trim()
  const label = String(request.body?.label || '').trim()
  if (!['USDT', 'USDC'].includes(asset) || !['Ethereum (ERC-20)', 'Binance (BEP-20)'].includes(network) || !/^[A-Za-z0-9:_-]{12,180}$/.test(address) || label.length > 80) {
    return response.status(400).json({ error: 'Enter a valid crypto type, network, wallet address, and optional label.' })
  }
  try {
    const result = await pool.query(`
      INSERT INTO exchange_crypto_wallets (asset, network, address, label, display_order)
      VALUES ($1, $2, $3, $4, COALESCE((SELECT MAX(display_order) + 1 FROM exchange_crypto_wallets), 0))
      RETURNING id, asset, network, address, label, display_order, created_at, updated_at
    `, [asset, network, address, label || null])
    return response.status(201).json({ wallet: result.rows[0] })
  } catch (error) {
    if (error.code === '23505') return response.status(409).json({ error: 'This wallet address is already saved for that asset and network.' })
    return response.status(500).json({ error: `Crypto wallet could not be saved: ${error.message}` })
  }
})

app.put('/api/admin/crypto-wallets/:id/move', requireAdmin, async (request, response) => {
  const direction = String(request.body?.direction || '').trim().toLowerCase()
  if (!['up', 'down'].includes(direction)) return response.status(400).json({ error: 'Choose up or down.' })
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const currentResult = await client.query('SELECT id, display_order FROM exchange_crypto_wallets WHERE id = $1 FOR UPDATE', [request.params.id])
    const current = currentResult.rows[0]
    if (!current) {
      await client.query('ROLLBACK')
      return response.status(404).json({ error: 'Crypto wallet not found' })
    }
    const neighborResult = await client.query(direction === 'up'
      ? 'SELECT id, display_order FROM exchange_crypto_wallets WHERE display_order < $1 ORDER BY display_order DESC, id DESC LIMIT 1 FOR UPDATE'
      : 'SELECT id, display_order FROM exchange_crypto_wallets WHERE display_order > $1 ORDER BY display_order ASC, id ASC LIMIT 1 FOR UPDATE', [current.display_order])
    const neighbor = neighborResult.rows[0]
    if (neighbor) {
      await client.query('UPDATE exchange_crypto_wallets SET display_order = $1, updated_at = NOW() WHERE id = $2', [neighbor.display_order, current.id])
      await client.query('UPDATE exchange_crypto_wallets SET display_order = $1, updated_at = NOW() WHERE id = $2', [current.display_order, neighbor.id])
    }
    const wallets = await client.query('SELECT id, asset, network, address, label, display_order, created_at, updated_at FROM exchange_crypto_wallets ORDER BY display_order ASC, id ASC')
    await client.query('COMMIT')
    return response.json({ wallets: wallets.rows })
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    return response.status(500).json({ error: `Crypto wallet order could not be updated: ${error.message}` })
  } finally {
    client.release()
  }
})

app.delete('/api/admin/crypto-wallets/:id', requireAdmin, async (request, response) => {
  try {
    const result = await pool.query('DELETE FROM exchange_crypto_wallets WHERE id = $1 RETURNING id', [request.params.id])
    if (!result.rows[0]) return response.status(404).json({ error: 'Crypto wallet not found' })
    return response.json({ ok: true })
  } catch (error) {
    return response.status(500).json({ error: `Crypto wallet could not be removed: ${error.message}` })
  }
})

app.get('/api/agent/pending-transactions', authenticate, async (request, response) => {
  if (request.authSession.role !== 'agent' || request.authSession.adminstatus) return response.status(403).json({ error: 'Agent account required' })
  try {
    const result = await pool.query(`
      SELECT t.id, t.reference, t.amount, t.sender_name, t.receiver_name, t.receiver_bank_name,
             t.receiver_bank_account, t.payment_method, t.payment_recipient, t.status,
             t.agent_transfer_status, t.agent_transfer_amount, t.agent_transfer_reference,
             t.agent_transfer_at, t.created_at, t.updated_at,
             COALESCE(u.full_name, t.user_email) AS customer_name,
             r.id AS receipt_id, r.original_file, r.status AS receipt_status
      FROM exchange_pending_transactions t
      JOIN exchange_users u ON u.email = t.user_email
      LEFT JOIN exchange_receipts r ON r.id = t.receipt_id
      WHERE t.payment_agent_email = $1
        AND t.status IN ('payment_confirmed', 'receipt_submitted', 'complete')
        AND COALESCE(t.agent_transfer_status, 'pending') <> 'sent'
      ORDER BY t.created_at DESC
      LIMIT 100
    `, [request.authSession.account_email])
    const rate = await pool.query('SELECT birr, deduction FROM usdtobirr WHERE id = 1')
    const marketRate = Number(rate.rows[0]?.birr || 0)
    const deduction = Number(rate.rows[0]?.deduction || 0)
    const walletRate = marketRate ? 1 - (deduction / marketRate / 2) : 1
    return response.json({ transactions: result.rows.map(item => ({ ...item, wallet_amount: Number(item.amount || 0) * walletRate, wallet_rate: walletRate })) })
  } catch (error) {
    return response.status(500).json({ error: `Agent transactions unavailable: ${error.message}` })
  }
})

app.get('/api/agent/crypto-wallets', authenticate, async (request, response) => {
  if (request.authSession.role !== 'agent' || request.authSession.adminstatus) return response.status(403).json({ error: 'Agent account required' })
  try {
    const result = await pool.query('SELECT id, asset, network, address, label, display_order FROM exchange_crypto_wallets ORDER BY display_order ASC, id ASC')
    return response.json({ wallets: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Wallet addresses unavailable: ${error.message}` })
  }
})

app.get('/api/agent/profit-history', authenticate, async (request, response) => {
  if (request.authSession.role !== 'agent' || request.authSession.adminstatus) return response.status(403).json({ error: 'Agent account required' })
  try {
    const result = await pool.query(`
      SELECT date_trunc('month', NOW()) AS month,
             COUNT(*)::int AS transfers,
             COALESCE(SUM(total_profit_amount), 0)::numeric AS total_profit,
             COALESCE(SUM(agent_profit_amount), 0)::numeric AS agent_profit,
             COALESCE(AVG(profit_percentage), 0)::numeric AS profit_percentage,
             COALESCE(AVG(agent_profit_percentage), 0)::numeric AS agent_profit_percentage
      FROM exchange_pending_transactions
      WHERE payment_agent_email = $1 AND agent_transfer_status = 'sent'
        AND agent_transfer_at >= date_trunc('month', NOW())
    `, [request.authSession.account_email])
    return response.json({ months: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Agent profit history unavailable: ${error.message}` })
  }
})

app.post('/api/agent/pending-transactions/:id/process', authenticate, async (request, response) => {
  if (request.authSession.role !== 'agent' || request.authSession.adminstatus) return response.status(403).json({ error: 'Agent account required' })
  try {
    const result = await pool.query(`
      UPDATE exchange_pending_transactions
      SET agent_transfer_status = 'processing', updated_at = NOW()
      WHERE id = $1 AND payment_agent_email = $2 AND status IN ('payment_confirmed', 'receipt_submitted', 'complete')
        AND COALESCE(agent_transfer_status, 'pending') = 'pending'
      RETURNING id, reference, agent_transfer_status, updated_at
    `, [request.params.id, request.authSession.account_email])
    if (!result.rows[0]) return response.status(409).json({ error: 'This transaction is no longer available to process.' })
    return response.json({ transaction: result.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Transaction could not be started: ${error.message}` })
  }
})

app.post('/api/agent/pending-transactions/:id/sent', authenticate, async (request, response) => {
  if (request.authSession.role !== 'agent' || request.authSession.adminstatus) return response.status(403).json({ error: 'Agent account required' })
  const amount = Number(request.body?.amount)
  const reference = String(request.body?.reference || '').trim()
  if (!Number.isFinite(amount) || amount <= 0 || reference.length > 180) return response.status(400).json({ error: 'Enter a valid wallet amount and optional transfer reference.' })
  try {
    const rate = await pool.query('SELECT birr, deduction FROM usdtobirr WHERE id = 1')
    const marketRate = Number(rate.rows[0]?.birr || 0)
    const deduction = Number(rate.rows[0]?.deduction || 0)
    const profitPercentage = marketRate > 0 ? (deduction / marketRate) * 100 : 0
    const agentProfitPercentage = profitPercentage / 2
    const transaction = await pool.query(`
      SELECT amount FROM exchange_pending_transactions
      WHERE id = $1 AND payment_agent_email = $2 AND agent_transfer_status = 'processing'
    `, [request.params.id, request.authSession.account_email])
    if (!transaction.rows[0]) return response.status(409).json({ error: 'Start processing this transaction before marking it sent.' })
    const transactionAmount = Number(transaction.rows[0].amount)
    const totalProfitAmount = transactionAmount * (profitPercentage / 100)
    const agentProfitAmount = transactionAmount * (agentProfitPercentage / 100)
    const result = await pool.query(`
      UPDATE exchange_pending_transactions
      SET agent_transfer_status = 'sent', agent_transfer_amount = $1, agent_transfer_reference = NULLIF($2, ''),
          profit_percentage = $5, agent_profit_percentage = $6,
          total_profit_amount = $7, agent_profit_amount = $8,
          agent_transfer_at = NOW(), updated_at = NOW()
      WHERE id = $3 AND payment_agent_email = $4 AND agent_transfer_status = 'processing'
      RETURNING id, reference, agent_transfer_status, agent_transfer_amount, agent_transfer_reference,
                profit_percentage, agent_profit_percentage, total_profit_amount, agent_profit_amount, agent_transfer_at
    `, [amount, reference, request.params.id, request.authSession.account_email, profitPercentage, agentProfitPercentage, totalProfitAmount, agentProfitAmount])
    if (!result.rows[0]) return response.status(409).json({ error: 'Start processing this transaction before marking it sent.' })
    return response.json({ transaction: result.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Transaction status could not be updated: ${error.message}` })
  }
})

app.post('/api/admin/agents', requireAdmin, async (request, response) => {
  const fullName = String(request.body?.fullName || '').trim()
  const email = String(request.body?.email || '').trim().toLowerCase()
  const password = String(request.body?.password || '')
  const paymentDetails = Array.isArray(request.body?.paymentDetails) ? request.body.paymentDetails.map(item => ({ method: String(item?.method || ''), details: String(item?.details || '').trim() })) : null
  if (!fullName || fullName.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8 || !paymentDetails || paymentDetails.length > 20 || paymentDetails.some(item => !['zelle', 'cashapp'].includes(item.method) || !item.details || item.details.length > 240)) {
    return response.status(400).json({ error: 'Enter a name, valid email, password of at least 8 characters, and valid payment details.' })
  }
  try {
    const passwordHash = await hashPassword(password)
    const client = await pool.connect()
    try {
      await client.query('BEGIN')
      await client.query('INSERT INTO exchange_users (email, full_name, role, password_hash, adminstatus) VALUES ($1, $2, \'agent\', $3, FALSE)', [email, fullName, passwordHash])
      await client.query('INSERT INTO exchange_agents (user_email, full_name, zelle_info, cashapp_info) VALUES ($1, $2, \'\', \'\')', [email, fullName])
      for (const payment of paymentDetails) {
        await client.query('INSERT INTO exchange_agent_payment_details (agent_email, method, details) VALUES ($1, $2, $3)', [email, payment.method, payment.details])
      }
      await client.query('COMMIT')
      return response.status(201).json({ ok: true, agent: { email, full_name: fullName, payment_details: paymentDetails } })
    } catch (error) {
      await client.query('ROLLBACK')
      if (error.code === '23505') return response.status(409).json({ error: 'An account with that email already exists' })
      throw error
    } finally {
      client.release()
    }
  } catch (error) {
    return response.status(500).json({ error: `Agent account could not be created: ${error.message}` })
  }
})

app.put('/api/admin/agents/:email', requireAdmin, async (request, response) => {
  const email = String(request.params.email || '').trim().toLowerCase()
  const fullName = String(request.body?.fullName || '').trim()
  const paymentDetails = Array.isArray(request.body?.paymentDetails) ? request.body.paymentDetails.map(item => ({ method: String(item?.method || ''), details: String(item?.details || '').trim() })) : null
  if (!fullName || fullName.length > 120 || !paymentDetails || paymentDetails.length > 20 || paymentDetails.some(item => !['zelle', 'cashapp'].includes(item.method) || !item.details || item.details.length > 240)) {
    return response.status(400).json({ error: 'Enter a name and valid payment details.' })
  }
  try {
    const client = await pool.connect()
    try {
      await client.query('BEGIN')
      const account = await client.query('UPDATE exchange_users SET full_name = $1 WHERE email = $2 AND role = \'agent\' AND adminstatus = FALSE RETURNING email, full_name, created_at', [fullName, email])
      if (!account.rows[0]) {
        await client.query('ROLLBACK')
        return response.status(404).json({ error: 'Agent account not found' })
      }
      await client.query(`
        INSERT INTO exchange_agents (user_email, full_name, zelle_info, cashapp_info)
        VALUES ($1, $2, '', '')
        ON CONFLICT (user_email) DO UPDATE SET full_name = EXCLUDED.full_name, zelle_info = EXCLUDED.zelle_info, cashapp_info = EXCLUDED.cashapp_info
      `, [email, fullName])
      await client.query('DELETE FROM exchange_agent_payment_details WHERE agent_email = $1', [email])
      for (const payment of paymentDetails) {
        await client.query('INSERT INTO exchange_agent_payment_details (agent_email, method, details) VALUES ($1, $2, $3)', [email, payment.method, payment.details])
      }
      await client.query('COMMIT')
      return response.json({ ok: true, agent: { ...account.rows[0], payment_details: paymentDetails } })
    } catch (error) {
      await client.query('ROLLBACK')
      throw error
    } finally {
      client.release()
    }
  } catch (error) {
    return response.status(500).json({ error: `Agent details could not be saved: ${error.message}` })
  }
})

app.delete('/api/admin/agents/:email', requireAdmin, async (request, response) => {
  const email = String(request.params.email || '').trim().toLowerCase()
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const account = await client.query("SELECT email FROM exchange_users WHERE email = $1 AND role = 'agent' AND adminstatus = FALSE FOR UPDATE", [email])
    if (!account.rows[0]) {
      await client.query('ROLLBACK')
      return response.status(404).json({ error: 'Agent account not found' })
    }
    const receipts = await client.query('SELECT id FROM exchange_receipts WHERE payment_agent_email = $1', [email])
    for (const receipt of receipts.rows) {
      await client.query('DELETE FROM exchange_receipt_verifications WHERE receipt_id = $1', [receipt.id])
      await client.query('DELETE FROM exchange_receipt_parts WHERE receipt_id = $1', [receipt.id])
    }
    await client.query('DELETE FROM exchange_receipts WHERE payment_agent_email = $1', [email])
    await client.query('DELETE FROM exchange_pending_transactions WHERE payment_agent_email = $1', [email])
    await client.query('DELETE FROM exchange_users WHERE email = $1', [email])
    await client.query('COMMIT')
    return response.json({ ok: true })
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    return response.status(500).json({ error: `Agent account could not be deleted: ${error.message}` })
  } finally {
    client.release()
  }
})

app.post('/api/admin/deduction', requireAdmin, async (request, response) => {
  const deduction = Number(request.body?.deduction)
  if (!Number.isFinite(deduction) || deduction < 0) return response.status(400).json({ error: 'Deduction must be a positive number or zero' })
  try {
    const result = await pool.query('UPDATE usdtobirr SET deduction = $1 WHERE id = 1 RETURNING birr, deduction, created_at', [deduction])
    if (!result.rows[0]) return response.status(404).json({ error: 'Rate is not available yet' })
    return response.json(result.rows[0])
  } catch (error) {
    return response.status(500).json({ error: `Deduction could not be saved: ${error.message}` })
  }
})

async function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = await scryptAsync(password, salt, 64)
  return `${salt}:${derived.toString('hex')}`
}

async function verifyPassword(password, stored) {
  const [salt, key] = String(stored).split(':')
  if (!salt || !key) return false
  const derived = await scryptAsync(password, salt, 64)
  return crypto.timingSafeEqual(Buffer.from(key, 'hex'), derived)
}

async function authenticate(request, response, next) {
  const token = request.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1]
  if (!token) {
    return response.status(401).json({ error: 'Please sign in again to continue' })
  }
  try {
    const result = await pool.query(`
      SELECT u.role, u.email AS account_email, COALESCE(u.phone_number, u.email) AS email,
             u.phone_number AS phone, u.full_name AS name, u.adminstatus, s.expires_at
      FROM exchange_sessions s
      JOIN exchange_users u ON u.email = s.account_email
      WHERE s.token_hash = $1 AND s.expires_at > NOW()
    `, [sessionTokenHash(token)])
    const session = result.rows[0]
    if (!session) {
      return response.status(401).json({ error: 'Please sign in again to continue' })
    }
    request.authSession = { ...session, expiresAt: new Date(session.expires_at).getTime() }
    request.authTokenHash = sessionTokenHash(token)
    next()
  } catch (error) {
    return response.status(503).json({ error: 'Sign-in service is temporarily unavailable. Please try again.' })
  }
}

function requireAdmin(request, response, next) {
  return authenticate(request, response, () => {
    if (!request.authSession.adminstatus) return response.status(403).json({ error: 'Administrator access required' })
    next()
  })
}

async function readPromotion() {
  const result = await pool.query('SELECT topic, images, updated_at FROM exchange_promotions WHERE id = 1')
  const promotion = result.rows[0] || { topic: '', images: [], updated_at: null }
  return { topic: promotion.topic || '', images: Array.isArray(promotion.images) ? promotion.images : [], updatedAt: promotion.updated_at }
}

app.get('/api/promotions', async (_request, response) => {
  try {
    return response.json(await readPromotion())
  } catch (error) {
    return response.status(500).json({ error: `Promotions unavailable: ${error.message}` })
  }
})

app.get('/api/admin/promotions', requireAdmin, async (_request, response) => {
  try {
    return response.json(await readPromotion())
  } catch (error) {
    return response.status(500).json({ error: `Promotions unavailable: ${error.message}` })
  }
})

app.put('/api/admin/promotions', requireAdmin, async (request, response) => {
  const topic = String(request.body?.topic || '').trim()
  const images = Array.isArray(request.body?.images) ? request.body.images.slice(0, 3) : []
  if (!topic || topic.length > 160 || images.length > 3) return response.status(400).json({ error: 'Enter a topic and up to three banner images' })
  try {
    await mkdir(bannerDirectory, { recursive: true })
    const previous = await readPromotion()
    const savedImages = []
    for (const item of images) {
      if (item?.url && /^\/uploads\/banners\/[A-Za-z0-9._-]+$/.test(String(item.url))) {
        savedImages.push({ url: String(item.url), name: String(item.name || 'Banner image') })
        continue
      }
      const match = String(item?.data || '').match(/^data:(image\/(?:png|jpeg|webp));base64,(.+)$/)
      if (!match) return response.status(400).json({ error: 'Use PNG, JPG, or WEBP banner images' })
      const fileBuffer = Buffer.from(match[2], 'base64')
      if (!fileBuffer.length || fileBuffer.length > 6 * 1024 * 1024) return response.status(400).json({ error: 'Each banner image must be smaller than 6 MB' })
      const extension = match[1] === 'image/png' ? '.png' : match[1] === 'image/webp' ? '.webp' : '.jpg'
      const savedName = `banner-${Date.now()}-${crypto.randomUUID()}${extension}`
      await writeFile(path.join(bannerDirectory, savedName), fileBuffer)
      savedImages.push({ url: `/uploads/banners/${savedName}`, name: String(item?.name || savedName) })
    }
    const saved = await pool.query(`
      INSERT INTO exchange_promotions (id, topic, images, updated_at)
      VALUES (1, $1, $2::jsonb, NOW())
      ON CONFLICT (id) DO UPDATE SET topic = EXCLUDED.topic, images = EXCLUDED.images, updated_at = NOW()
      RETURNING topic, images, updated_at
    `, [topic, JSON.stringify(savedImages)])
    for (const oldImage of previous.images) {
      if (oldImage?.url && !savedImages.some(image => image.url === oldImage.url)) await unlink(path.join(uploadDirectory, oldImage.url.replace(/^\/uploads\//, ''))).catch(() => {})
    }
    return response.json({ topic: saved.rows[0].topic, images: saved.rows[0].images, updatedAt: saved.rows[0].updated_at })
  } catch (error) {
    return response.status(500).json({ error: `Promotions could not be saved: ${error.message}` })
  }
})

app.post('/api/register', async (request, response) => {
  const name = String(request.body?.name || '').trim()
  const phone = String(request.body?.phone || '').trim()
  const password = String(request.body?.password || '')
  if (!name || !phone || !/^[+\d][\d\s().-]{6,}$/.test(phone) || password.length < 6) {
    return response.status(400).json({ error: 'Enter your name, a valid phone number, and a password with at least 6 characters' })
  }
  try {
    const existing = await pool.query('SELECT 1 FROM exchange_users WHERE email = $1 OR phone_number = $1', [phone])
    if (existing.rows[0]) return response.status(409).json({ error: 'That phone number is already registered' })
    const passwordHash = await hashPassword(password)
    await pool.query('INSERT INTO exchange_users (email, full_name, phone_number, role, password_hash, adminstatus) VALUES ($1, $2, $1, \'user\', $3, FALSE)', [phone, name, passwordHash])
    const session = await createSession({ email: phone })
    return response.status(201).json({ ok: true, role: 'user', email: phone, phone, name, adminstatus: false, ...session })
  } catch (error) {
    return response.status(500).json({ error: `Registration unavailable: ${error.message}` })
  }
})

app.post('/api/login', async (request, response) => {
  const { role, email, username, password } = request.body || {}
  const loginEmail = String(email || username || '').trim().toLowerCase()
  if (!['user', 'agent'].includes(role) || !loginEmail || !password?.trim()) {
    return response.status(400).json({ error: 'Role, username, and password are required' })
  }
  try {
    const result = await pool.query('SELECT email, full_name, phone_number, role, password_hash, adminstatus FROM exchange_users WHERE (email = $1 OR phone_number = $1) AND role = $2', [loginEmail, role])
    const account = result.rows[0]
    if (!account || !(await verifyPassword(password, account.password_hash))) return response.status(401).json({ error: 'Invalid email or password' })
    const session = await createSession({ email: account.email })
    return response.json({ ok: true, role: account.role, email: account.phone_number || account.email, phone: account.phone_number, name: account.full_name, adminstatus: account.adminstatus, ...session })
  } catch (error) {
    return response.status(500).json({ error: `Login unavailable: ${error.message}` })
  }
})

app.post('/api/logout', authenticate, async (request, response) => {
  try {
    await pool.query('DELETE FROM exchange_sessions WHERE token_hash = $1', [request.authTokenHash])
    return response.json({ ok: true })
  } catch (error) {
    return response.status(500).json({ error: 'Could not end the session' })
  }
})

const supportAttachmentTypes = new Map([
  ['.png', 'image/png'],
  ['.jpg', 'image/jpeg'],
  ['.jpeg', 'image/jpeg'],
  ['.webp', 'image/webp'],
  ['.gif', 'image/gif'],
  ['.pdf', 'application/pdf'],
])

function validateSupportAttachment(fileName, data) {
  const safeName = path.basename(String(fileName || '')).trim()
  const match = String(data || '').match(/^data:([^;]+);base64,(.+)$/)
  const extension = path.extname(safeName).toLowerCase()
  if (!safeName || safeName.length > 180 || !match || !supportAttachmentTypes.has(extension) || supportAttachmentTypes.get(extension) !== match[1].toLowerCase()) throw new Error('Attach a PNG, JPG, WEBP, GIF, or PDF file')
  const fileBuffer = Buffer.from(match[2], 'base64')
  if (!fileBuffer.length || fileBuffer.length > 8 * 1024 * 1024) throw new Error('The attachment must be smaller than 8 MB')
  const validSignature = extension === '.pdf'
    ? fileBuffer.subarray(0, 4).toString() === '%PDF'
    : extension === '.png'
      ? fileBuffer.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47]))
      : extension === '.jpg' || extension === '.jpeg'
        ? fileBuffer.subarray(0, 2).equals(Buffer.from([0xff, 0xd8]))
        : extension === '.webp'
          ? fileBuffer.subarray(0, 4).toString() === 'RIFF' && fileBuffer.subarray(8, 12).toString() === 'WEBP'
          : fileBuffer.subarray(0, 4).toString() === 'GIF8'
  if (!validSignature) throw new Error('The attachment content does not match its file type')
  return { safeName, mimeType: match[1].toLowerCase(), extension, fileBuffer }
}

app.get('/api/messages', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  try {
    const result = await pool.query(`
      SELECT m.id, m.message, m.attachment_original, m.attachment_mime, m.admin_reply, m.admin_reply_at,
             COALESCE((SELECT json_agg(json_build_object('id', r.id, 'reply', r.reply, 'created_at', r.created_at) ORDER BY r.created_at ASC) FROM exchange_support_replies r WHERE r.message_id = m.id), CASE WHEN m.admin_reply IS NOT NULL THEN json_build_array(json_build_object('id', 0, 'reply', m.admin_reply, 'created_at', m.admin_reply_at)) ELSE '[]'::json END) AS admin_replies,
             m.status, m.created_at, m.updated_at
      FROM exchange_support_messages m WHERE m.user_email = $1 ORDER BY m.created_at ASC
    `, [request.authSession.account_email])
    return response.json({ messages: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Messages unavailable: ${error.message}` })
  }
})

app.post('/api/messages', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  const message = String(request.body?.message || '').trim()
  const hasAttachment = Boolean(request.body?.fileName || request.body?.data)
  if ((!message && !hasAttachment) || message.length > 2000) return response.status(400).json({ error: 'Write a message or attach a file. Messages can be up to 2000 characters.' })
  let attachment = null
  let savedPath = null
  try {
    if (request.body?.fileName || request.body?.data) attachment = validateSupportAttachment(request.body.fileName, request.body.data)
    await mkdir(userReceiptDirectory, { recursive: true })
    let storedFile = null
    if (attachment) {
      storedFile = `user-receipt-${crypto.randomUUID()}${attachment.extension}`
      savedPath = path.join(userReceiptDirectory, storedFile)
      await writeFile(savedPath, attachment.fileBuffer, { flag: 'wx' })
    }
    const saved = await pool.query(`
      INSERT INTO exchange_support_messages (user_email, message, attachment_original, attachment_stored, attachment_mime, attachment_path, status)
      VALUES ($1, $2, $3, $4, $5, $6, 'unread')
      RETURNING id, message, attachment_original, attachment_mime, status, created_at, updated_at
    `, [request.authSession.account_email, message, attachment?.safeName || null, storedFile, attachment?.mimeType || null, storedFile ? `uploadFile/user_receipt/${storedFile}` : null])
    return response.status(201).json({ ok: true, message: saved.rows[0] })
  } catch (error) {
    if (savedPath) await unlink(savedPath).catch(() => {})
    return response.status(400).json({ error: error.message || 'Message could not be sent' })
  }
})

app.put('/api/account/profile', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  const name = String(request.body?.name || '').trim()
  const phone = String(request.body?.phone || '').trim()
  if (!name || name.length > 160 || !phone || !/^[+\d][\d\s().-]{6,}$/.test(phone)) return response.status(400).json({ error: 'Enter a valid name and phone number' })
  try {
    const result = await pool.query('UPDATE exchange_users SET full_name = $1, phone_number = $2 WHERE email = $3 RETURNING email, full_name, phone_number', [name, phone, request.authSession.account_email])
    if (!result.rows[0]) return response.status(404).json({ error: 'Account not found' })
    return response.json({ ok: true, profile: result.rows[0] })
  } catch (error) {
    if (error.code === '23505') return response.status(409).json({ error: 'That phone number is already in use' })
    return response.status(500).json({ error: `Account could not be updated: ${error.message}` })
  }
})

app.get('/api/recipients', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  try {
    const result = await pool.query('SELECT id, label, receiver_name, receiver_bank_name, receiver_bank_account, created_at, updated_at FROM exchange_saved_recipients WHERE owner_email = $1 ORDER BY updated_at DESC, id DESC', [request.authSession.account_email])
    return response.json({ recipients: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Saved recipients unavailable: ${error.message}` })
  }
})

app.post('/api/recipients', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  const label = String(request.body?.label || '').trim()
  const receiverName = String(request.body?.receiverName || '').trim()
  const receiverBankName = String(request.body?.receiverBankName || '').trim()
  const receiverBankAccount = String(request.body?.receiverBankAccount || '').trim()
  const bankOptions = ['Commercial Bank of Ethiopia', 'Dashen Bank', 'Wegagen Bank', 'Bank of Abyssinia']
  if (label.length > 80 || !receiverName || receiverName.length > 160 || !bankOptions.includes(receiverBankName) || !receiverBankAccount || receiverBankAccount.length > 120) return response.status(400).json({ error: 'Enter the recipient name, bank, and account number' })
  try {
    const result = await pool.query(`
      INSERT INTO exchange_saved_recipients (owner_email, label, receiver_name, receiver_bank_name, receiver_bank_account)
      VALUES ($1, $2, $3, $4, $5)
      ON CONFLICT (owner_email, receiver_name, receiver_bank_name, receiver_bank_account)
      DO UPDATE SET label = EXCLUDED.label, updated_at = NOW()
      RETURNING id, label, receiver_name, receiver_bank_name, receiver_bank_account, created_at, updated_at
    `, [request.authSession.account_email, label, receiverName, receiverBankName, receiverBankAccount])
    return response.status(201).json({ ok: true, recipient: result.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Recipient could not be saved: ${error.message}` })
  }
})

app.delete('/api/recipients/:id', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  try {
    const result = await pool.query('DELETE FROM exchange_saved_recipients WHERE id = $1 AND owner_email = $2 RETURNING id', [request.params.id, request.authSession.account_email])
    if (!result.rows[0]) return response.status(404).json({ error: 'Saved recipient not found' })
    return response.json({ ok: true })
  } catch (error) {
    return response.status(500).json({ error: `Recipient could not be removed: ${error.message}` })
  }
})

app.delete('/api/account', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  const password = String(request.body?.password || '')
  if (!password) return response.status(400).json({ error: 'Enter your password to delete the account' })
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const account = await client.query('SELECT password_hash FROM exchange_users WHERE email = $1 FOR UPDATE', [request.authSession.account_email])
    if (!account.rows[0] || !(await verifyPassword(password, account.rows[0].password_hash))) {
      await client.query('ROLLBACK')
      return response.status(401).json({ error: 'That password is incorrect' })
    }
    await client.query('DELETE FROM exchange_receipts WHERE user_email IN ($1, $2)', [request.authSession.account_email, request.authSession.email.toLowerCase()])
    await client.query('DELETE FROM exchange_sessions WHERE account_email = $1', [request.authSession.account_email])
    await client.query('DELETE FROM exchange_users WHERE email = $1', [request.authSession.account_email])
    await client.query('COMMIT')
    return response.json({ ok: true })
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    return response.status(500).json({ error: `Account could not be deleted: ${error.message}` })
  } finally {
    client.release()
  }
})

app.post('/api/pending-transactions', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required to start a transfer' })
  const { amount, paymentMethod, senderName, receiverName, receiverBankName, receiverBankAccount } = request.body || {}
  const numericAmount = Number(amount)
  const bankOptions = ['Commercial Bank of Ethiopia', 'Dashen Bank', 'Wegagen Bank', 'Bank of Abyssinia']
  if (!Number.isFinite(numericAmount) || numericAmount <= 0 || numericAmount > 10000000 || !['zelle', 'cashapp'].includes(paymentMethod) || !senderName?.trim() || senderName.trim().length > 160 || !receiverName?.trim() || receiverName.trim().length > 160 || !bankOptions.includes(receiverBankName) || !receiverBankAccount?.trim() || receiverBankAccount.trim().length > 120) {
    return response.status(400).json({ error: 'Enter a valid amount, names, bank, account number, and payment method.' })
  }
  const userEmail = request.authSession.email.toLowerCase()
  try {
    await pool.query("UPDATE exchange_pending_transactions SET status = 'expired', updated_at = NOW() WHERE user_email = $1 AND status = 'awaiting_payment' AND expires_at <= NOW()", [userEmail])
    const existing = await pool.query("SELECT id FROM exchange_pending_transactions WHERE user_email = $1 AND status IN ('awaiting_payment', 'payment_confirmed') ORDER BY created_at DESC LIMIT 1", [userEmail])
    if (existing.rows[0]) return response.status(409).json({ error: 'You already have a transfer in progress. Continue that transfer first.' })
    const payment = await pool.query(`
      SELECT p.agent_email, COALESCE(a.full_name, u.full_name, u.email) AS agent_name, p.details
      FROM exchange_agent_payment_details p
      JOIN exchange_users u ON u.email = p.agent_email AND u.role = 'agent' AND u.adminstatus = FALSE
      LEFT JOIN exchange_agents a ON a.user_email = p.agent_email
      WHERE p.method = $1
      ORDER BY random()
      LIMIT 1
    `, [paymentMethod])
    if (!payment.rows[0]) return response.status(400).json({ error: `No ${paymentMethod === 'cashapp' ? 'Cash App' : 'Zelle'} payment accounts are available yet. Please contact support.` })
    const destination = payment.rows[0]
    const reference = `TX-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`
    const saved = await pool.query(`
      INSERT INTO exchange_pending_transactions (reference, user_email, amount, payment_method, sender_name, receiver_name, receiver_bank_name, receiver_bank_account, payment_agent_email, payment_recipient, status, expires_at)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'awaiting_payment', NOW() + INTERVAL '1 hour')
      RETURNING *
    `, [reference, userEmail, numericAmount, paymentMethod, senderName.trim(), receiverName.trim(), receiverBankName, receiverBankAccount.trim(), destination.agent_email, destination.details])
    await pool.query(`
      INSERT INTO exchange_saved_recipients (owner_email, label, receiver_name, receiver_bank_name, receiver_bank_account)
      VALUES ($1, '', $2, $3, $4)
      ON CONFLICT (owner_email, receiver_name, receiver_bank_name, receiver_bank_account)
      DO UPDATE SET updated_at = NOW()
    `, [request.authSession.account_email, receiverName.trim(), receiverBankName, receiverBankAccount.trim()])
    return response.status(201).json({ transaction: { ...saved.rows[0], agent_name: destination.agent_name } })
  } catch (error) {
    if (error.code === '23505') return response.status(409).json({ error: 'A transfer is already in progress. Refresh to continue it.' })
    return response.status(500).json({ error: `Could not start the transfer: ${error.message}` })
  }
})

app.get('/api/pending-transactions/current', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  const userEmail = request.authSession.email.toLowerCase()
  try {
    await pool.query("UPDATE exchange_pending_transactions SET status = 'expired', updated_at = NOW() WHERE user_email = $1 AND status = 'awaiting_payment' AND expires_at <= NOW()", [userEmail])
    const result = await pool.query(`
      SELECT t.*, COALESCE(a.full_name, u.full_name, t.payment_agent_email) AS agent_name
      FROM exchange_pending_transactions t
      LEFT JOIN exchange_users u ON u.email = t.payment_agent_email
      LEFT JOIN exchange_agents a ON a.user_email = t.payment_agent_email
      WHERE t.user_email = $1 AND t.created_at > NOW() - INTERVAL '1 day'
      ORDER BY t.created_at DESC
      LIMIT 1
    `, [userEmail])
    const transaction = result.rows[0]
    if (!transaction || !['awaiting_payment', 'payment_confirmed', 'expired'].includes(transaction.status)) return response.json({ transaction: null })
    return response.json({ transaction })
  } catch (error) {
    return response.status(500).json({ error: `Transfer status unavailable: ${error.message}` })
  }
})

app.post('/api/pending-transactions/:id/confirm', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  const userEmail = request.authSession.email.toLowerCase()
  try {
    const confirmed = await pool.query(`
      UPDATE exchange_pending_transactions
      SET status = 'payment_confirmed', confirmed_at = NOW(), updated_at = NOW()
      WHERE id = $1 AND user_email = $2 AND status = 'awaiting_payment' AND expires_at > NOW()
      RETURNING *
    `, [request.params.id, userEmail])
    if (confirmed.rows[0]) return response.json({ transaction: confirmed.rows[0] })
    const existing = await pool.query('SELECT * FROM exchange_pending_transactions WHERE id = $1 AND user_email = $2', [request.params.id, userEmail])
    if (!existing.rows[0]) return response.status(404).json({ error: 'Transfer not found' })
    if (existing.rows[0].status === 'payment_confirmed') return response.json({ transaction: existing.rows[0] })
    if (existing.rows[0].status === 'awaiting_payment' && new Date(existing.rows[0].expires_at) <= new Date()) {
      await pool.query("UPDATE exchange_pending_transactions SET status = 'expired', updated_at = NOW() WHERE id = $1", [request.params.id])
      return response.status(410).json({ error: 'The one-hour payment window expired. Start a new transfer or contact support if you already sent the money.' })
    }
    return response.status(409).json({ error: 'This transfer can no longer be confirmed.' })
  } catch (error) {
    return response.status(500).json({ error: `Could not confirm payment: ${error.message}` })
  }
})

app.post('/api/pending-transactions/:id/receipt', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  const { fileName, data } = request.body || {}
  if (!fileName || !data) return response.status(400).json({ error: 'Choose a payment receipt first' })
  const match = String(data).match(/^data:([^;]+);base64,(.+)$/)
  if (!match) return response.status(400).json({ error: 'Receipt format is invalid' })
  const extension = path.extname(fileName).toLowerCase()
  if (!['.png', '.jpg', '.jpeg', '.webp', '.pdf'].includes(extension)) return response.status(400).json({ error: 'Use a PNG, JPG, WEBP, or PDF receipt' })
  const fileBuffer = Buffer.from(match[2], 'base64')
  if (!fileBuffer.length || fileBuffer.length > 8 * 1024 * 1024) return response.status(400).json({ error: 'Receipt must be smaller than 8 MB' })
  const client = await pool.connect()
  let savedPath = ''
  try {
    await client.query('BEGIN')
    const pending = await client.query('SELECT * FROM exchange_pending_transactions WHERE id = $1 AND user_email = $2 FOR UPDATE', [request.params.id, request.authSession.email.toLowerCase()])
    const transaction = pending.rows[0]
    if (!transaction) {
      await client.query('ROLLBACK')
      return response.status(404).json({ error: 'Transfer not found' })
    }
    if (transaction.status !== 'payment_confirmed') {
      await client.query('ROLLBACK')
      return response.status(409).json({ error: 'Confirm that you sent the money before uploading a receipt' })
    }
    await mkdir(userReceiptDirectory, { recursive: true })
    const savedName = `${Date.now()}-${crypto.randomUUID()}${extension}`
    savedPath = path.join(userReceiptDirectory, savedName)
    await writeFile(savedPath, fileBuffer)
    const receipt = await client.query(`
      INSERT INTO exchange_receipts (user_email, amount, payment_method, payment_agent_email, payment_recipient, sender_name, receiver_name, receiver_bank_name, receiver_bank_account, original_file, stored_file, mime_type, file_data, status, pending_transaction_id)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'submitted', $14)
      RETURNING id, created_at
    `, [transaction.user_email, transaction.amount, transaction.payment_method, transaction.payment_agent_email, transaction.payment_recipient, transaction.sender_name, transaction.receiver_name, transaction.receiver_bank_name, transaction.receiver_bank_account, fileName, savedName, match[1], fileBuffer, transaction.id])
    await client.query("UPDATE exchange_pending_transactions SET status = 'receipt_submitted', receipt_id = $2, updated_at = NOW() WHERE id = $1", [transaction.id, receipt.rows[0].id])
    await client.query('COMMIT')
    return response.status(201).json({ ok: true, transactionId: transaction.id, receiptId: receipt.rows[0].id, createdAt: receipt.rows[0].created_at })
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    if (savedPath) await unlink(savedPath).catch(() => {})
    return response.status(500).json({ error: `Receipt could not be saved: ${error.message}` })
  } finally {
    client.release()
  }
})

app.get('/api/payment-details', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user' && !request.authSession.adminstatus) return response.status(403).json({ error: 'Customer account required to view payment details' })
  const method = String(request.query.method || '').trim().toLowerCase()
  if (!['zelle', 'cashapp'].includes(method)) return response.status(400).json({ error: 'Choose Zelle or Cash App' })
  try {
    const result = await pool.query(`
      SELECT p.id, p.agent_email, COALESCE(a.full_name, u.full_name, u.email) AS agent_name, p.method, p.details
      FROM exchange_agent_payment_details p
      JOIN exchange_users u ON u.email = p.agent_email AND u.role = 'agent' AND u.adminstatus = FALSE
      LEFT JOIN exchange_agents a ON a.user_email = p.agent_email
      WHERE p.method = $1
      ORDER BY p.id
    `, [method])
    return response.json({ paymentDetails: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Payment details unavailable: ${error.message}` })
  }
})

app.post('/api/receipts', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user' && !request.authSession.adminstatus) return response.status(403).json({ error: 'Customer account required to submit a receipt' })
  const { username, amount, paymentMethod, paymentAgentEmail, paymentRecipient, senderName, receiverName, receiverBankName, receiverBankAccount, fileName, data } = request.body || {}
  if (!request.authSession.adminstatus && String(username || '').trim().toLowerCase() !== request.authSession.email.toLowerCase()) {
    return response.status(403).json({ error: 'You can only submit a receipt for your own account' })
  }
  const numericAmount = Number(amount)
  if (!username?.trim() || !Number.isFinite(numericAmount) || numericAmount <= 0 || !senderName?.trim() || !receiverName?.trim() || !receiverBankName?.trim() || !receiverBankAccount?.trim() || !['zelle', 'cashapp'].includes(paymentMethod) || !paymentAgentEmail?.trim() || !paymentRecipient?.trim() || !fileName || !data) {
    return response.status(400).json({ error: 'Amount, sender, receiver, bank details, payment method, and receipt are required' })
  }
  const match = String(data).match(/^data:([^;]+);base64,(.+)$/)
  if (!match) return response.status(400).json({ error: 'Receipt format is invalid' })
  const extension = path.extname(fileName).toLowerCase()
  if (!['.png', '.jpg', '.jpeg', '.webp', '.pdf'].includes(extension)) {
    return response.status(400).json({ error: 'Use a PNG, JPG, WEBP, or PDF receipt' })
  }
  try {
    const destination = await pool.query('SELECT 1 FROM exchange_agent_payment_details WHERE agent_email = $1 AND method = $2 AND details = $3', [paymentAgentEmail.trim().toLowerCase(), paymentMethod, paymentRecipient.trim()])
    if (!destination.rows[0]) return response.status(400).json({ error: 'Select a valid payment account' })
    await mkdir(userReceiptDirectory, { recursive: true })
    const fileBuffer = Buffer.from(match[2], 'base64')
    const savedName = `${Date.now()}-${crypto.randomUUID()}${extension}`
    await writeFile(path.join(userReceiptDirectory, savedName), fileBuffer)
    const saved = await pool.query('INSERT INTO exchange_receipts (user_email, amount, payment_method, payment_agent_email, payment_recipient, sender_name, receiver_name, receiver_bank_name, receiver_bank_account, original_file, stored_file, mime_type, file_data, status) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING id, created_at', [username.trim().toLowerCase(), numericAmount, paymentMethod, paymentAgentEmail.trim().toLowerCase(), paymentRecipient.trim(), senderName.trim(), receiverName.trim(), receiverBankName.trim(), receiverBankAccount.trim(), fileName, savedName, match[1], fileBuffer, 'submitted'])
    return response.status(201).json({ ok: true, id: saved.rows[0].id, fileName: savedName, paymentMethod, createdAt: saved.rows[0].created_at })
  } catch (error) {
    return response.status(500).json({ error: `Receipt could not be saved: ${error.message}` })
  }
})

app.put('/api/admin/receipts/:id/status', requireAdmin, async (request, response) => {
  const allowedStatuses = new Set(['submitted', 'send_delayed', 'contact_us', 'complete'])
  const status = String(request.body?.status || '').trim().toLowerCase()
  const transactionLink = String(request.body?.transactionLink || '').trim()
  if (!allowedStatuses.has(status)) return response.status(400).json({ error: 'Choose a valid receipt status' })
  if (transactionLink.length > 1000) return response.status(400).json({ error: 'Transaction link must be 1000 characters or fewer' })
  try {
    const result = await pool.query("UPDATE exchange_receipts SET status = $1, transaction_link = CASE WHEN $1 = 'complete' THEN NULLIF($3, '') ELSE transaction_link END WHERE id = $2 RETURNING id, status, transaction_link", [status, request.params.id, transactionLink])
    if (!result.rows[0]) return response.status(404).json({ error: 'Receipt not found' })
    return response.json({ ok: true, receipt: result.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Receipt status could not be updated: ${error.message}` })
  }
})

app.delete('/api/admin/receipts/:id/primary-link', requireAdmin, async (request, response) => {
  try {
    const removed = await pool.query("UPDATE exchange_receipts SET status = 'submitted', transaction_link = NULL WHERE id = $1 AND transaction_link IS NOT NULL RETURNING id, status, transaction_link", [request.params.id])
    if (!removed.rows[0]) return response.status(404).json({ error: 'Primary receipt link not found' })
    await pool.query('DELETE FROM exchange_receipt_verifications WHERE receipt_id = $1', [request.params.id])
    return response.json({ ok: true, receipt: removed.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Primary receipt link could not be removed: ${error.message}` })
  }
})

app.post('/api/admin/receipts/:id/parts', requireAdmin, async (request, response) => {
  const transactionLink = String(request.body?.transactionLink || '').trim()
  if (!transactionLink || transactionLink.length > 1000) return response.status(400).json({ error: 'Enter a transaction link up to 1000 characters' })
  try {
    const receipt = await pool.query("SELECT id FROM exchange_receipts WHERE id = $1 AND status = 'complete'", [request.params.id])
    if (!receipt.rows[0]) return response.status(404).json({ error: 'Completed receipt not found' })
    const saved = await pool.query('INSERT INTO exchange_receipt_parts (receipt_id, transaction_link) VALUES ($1, $2) ON CONFLICT (receipt_id, transaction_link) DO NOTHING RETURNING id, receipt_id, transaction_link, created_at', [request.params.id, transactionLink])
    if (!saved.rows[0]) return response.status(409).json({ error: 'That transaction link has already been added' })
    return response.status(201).json({ ok: true, part: saved.rows[0] })
  } catch (error) {
    return response.status(500).json({ error: `Additional receipt could not be saved: ${error.message}` })
  }
})

app.delete('/api/admin/receipts/:id/parts/:partId', requireAdmin, async (request, response) => {
  try {
    const removed = await pool.query('DELETE FROM exchange_receipt_parts WHERE id = $1 AND receipt_id = $2 RETURNING id', [request.params.partId, request.params.id])
    if (!removed.rows[0]) return response.status(404).json({ error: 'Additional receipt not found' })
    return response.json({ ok: true })
  } catch (error) {
    return response.status(500).json({ error: `Additional receipt could not be removed: ${error.message}` })
  }
})

app.get('/api/receipts', authenticate, async (request, response) => {
  const requestedEmail = String(request.query.email || '').trim().toLowerCase()
  const canViewAll = request.authSession.adminstatus || (request.authSession.role === 'agent' && request.query.role === 'agent')
  if (requestedEmail && !request.authSession.adminstatus && requestedEmail !== request.authSession.email.toLowerCase()) {
    return response.status(403).json({ error: 'You can only view receipts for your own account' })
  }
  const email = request.authSession.adminstatus ? requestedEmail : canViewAll ? '' : request.authSession.email.toLowerCase()
  try {
    const result = email
      ? await pool.query(`SELECT r.id, r.user_email, r.amount, r.payment_method, r.payment_agent_email, r.payment_recipient, r.sender_name, r.receiver_name, r.receiver_bank_name, r.receiver_bank_account, r.original_file, r.status, r.transaction_link, r.created_at, v.response_data AS verification_data, v.receiver_name AS verified_receiver_name, v.amount AS verified_amount, v.currency AS verified_currency, v.provider_status, v.verified_at, COALESCE(parts.items, '[]'::jsonb) AS receipt_parts FROM exchange_receipts r LEFT JOIN exchange_receipt_verifications v ON v.receipt_id = r.id LEFT JOIN LATERAL (SELECT jsonb_agg(jsonb_build_object('id', p.id, 'transactionLink', p.transaction_link, 'verification', p.response_data, 'createdAt', p.created_at) ORDER BY p.id) AS items FROM exchange_receipt_parts p WHERE p.receipt_id = r.id) parts ON TRUE WHERE r.user_email = $1 ORDER BY r.created_at DESC`, [email])
      : await pool.query(`SELECT r.id, r.user_email, r.amount, r.payment_method, r.payment_agent_email, r.payment_recipient, r.sender_name, r.receiver_name, r.receiver_bank_name, r.receiver_bank_account, r.original_file, r.status, r.transaction_link, r.created_at, v.response_data AS verification_data, v.receiver_name AS verified_receiver_name, v.amount AS verified_amount, v.currency AS verified_currency, v.provider_status, v.verified_at, COALESCE(parts.items, '[]'::jsonb) AS receipt_parts FROM exchange_receipts r LEFT JOIN exchange_receipt_verifications v ON v.receipt_id = r.id LEFT JOIN LATERAL (SELECT jsonb_agg(jsonb_build_object('id', p.id, 'transactionLink', p.transaction_link, 'verification', p.response_data, 'createdAt', p.created_at) ORDER BY p.id) AS items FROM exchange_receipt_parts p WHERE p.receipt_id = r.id) parts ON TRUE ORDER BY r.created_at DESC`)
    return response.json({ receipts: result.rows })
  } catch (error) {
    return response.status(500).json({ error: `Receipt history unavailable: ${error.message}` })
  }
})

app.post('/api/receipts/:id/verify', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  if (!process.env.BIRRTRUST_API_KEY || !birrTrustVerifyUrl) return response.status(503).json({ error: 'Receipt verification is not configured' })

  try {
    const result = await pool.query(`
      SELECT id, transaction_link, status
      FROM exchange_receipts
      WHERE id = $1 AND user_email = $2
    `, [request.params.id, request.authSession.email.toLowerCase()])
    const receipt = result.rows[0]
    if (!receipt) return response.status(404).json({ error: 'Receipt not found' })
    if (receipt.status !== 'complete') return response.status(409).json({ error: 'Only completed receipts can be verified' })
    if (!receipt.transaction_link) return response.status(409).json({ error: 'This completed receipt has no transaction link yet' })

    const cached = await pool.query(`
      SELECT response_data
      FROM exchange_receipt_verifications
      WHERE receipt_id = $1 AND transaction_link = $2
    `, [receipt.id, receipt.transaction_link])
    if (cached.rows[0]?.response_data) return response.json({ verification: cached.rows[0].response_data, cached: true })

    const upstream = await fetch(birrTrustVerifyUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.BIRRTRUST_API_KEY },
      body: JSON.stringify({ transactionLink: receipt.transaction_link }),
    })
    const data = await upstream.json().catch(() => ({}))
    if (!upstream.ok) return response.status(upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502).json({ error: data?.message || 'The receipt could not be verified' })
    await pool.query(`
      INSERT INTO exchange_receipt_verifications
        (receipt_id, transaction_link, response_data, receiver_name, amount, currency, provider_status, verified_at)
      VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, NOW())
      ON CONFLICT (receipt_id) DO UPDATE SET
        transaction_link = EXCLUDED.transaction_link,
        response_data = EXCLUDED.response_data,
        receiver_name = EXCLUDED.receiver_name,
        amount = EXCLUDED.amount,
        currency = EXCLUDED.currency,
        provider_status = EXCLUDED.provider_status,
        verified_at = NOW()
    `, [receipt.id, receipt.transaction_link, JSON.stringify(data), data?.receiver ?? null, data?.amount ?? null, data?.currency ?? null, data?.providerStatus ?? null])
    return response.json({ verification: data })
  } catch (error) {
    return response.status(502).json({ error: `Receipt verification unavailable: ${error.message}` })
  }
})

app.post('/api/receipts/:id/parts/:partId/verify', authenticate, async (request, response) => {
  if (request.authSession.role !== 'user') return response.status(403).json({ error: 'Customer account required' })
  if (!process.env.BIRRTRUST_API_KEY || !birrTrustVerifyUrl) return response.status(503).json({ error: 'Receipt verification is not configured' })
  try {
    const result = await pool.query(`
      SELECT p.id, p.transaction_link, p.response_data
      FROM exchange_receipt_parts p
      JOIN exchange_receipts r ON r.id = p.receipt_id
      WHERE p.id = $1 AND p.receipt_id = $2 AND r.user_email = $3 AND r.status = 'complete'
    `, [request.params.partId, request.params.id, request.authSession.email.toLowerCase()])
    const part = result.rows[0]
    if (!part) return response.status(404).json({ error: 'Split receipt not found' })
    if (part.response_data) return response.json({ verification: part.response_data, cached: true })

    const upstream = await fetch(birrTrustVerifyUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.BIRRTRUST_API_KEY },
      body: JSON.stringify({ transactionLink: part.transaction_link }),
    })
    const data = await upstream.json().catch(() => ({}))
    if (!upstream.ok) return response.status(upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502).json({ error: data?.message || 'The split receipt could not be verified' })
    await pool.query('UPDATE exchange_receipt_parts SET response_data = $1::jsonb WHERE id = $2', [JSON.stringify(data), part.id])
    return response.json({ verification: data })
  } catch (error) {
    return response.status(502).json({ error: `Split receipt verification unavailable: ${error.message}` })
  }
})

app.use((request, response, next) => {
  if (request.method === 'GET' && !request.path.startsWith('/api/') && request.accepts('html')) {
    return response.sendFile(path.join(frontendDirectory, 'index.html'))
  }
  next()
})

app.listen(port, '0.0.0.0', async () => {
  console.log(`Exchange backend listening on port ${port}`)
  try {
    await pool.query('CREATE TABLE IF NOT EXISTS usdtobirr (id BIGINT PRIMARY KEY, usdt NUMERIC(20,8) NOT NULL, birr NUMERIC(20,8) NOT NULL, deduction NUMERIC(20,8) NOT NULL DEFAULT 9, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())')
    await pool.query('ALTER TABLE usdtobirr ADD COLUMN IF NOT EXISTS deduction NUMERIC(20,8) NOT NULL DEFAULT 9')
    await pool.query('CREATE TABLE IF NOT EXISTS exchange_users (email TEXT PRIMARY KEY, role TEXT NOT NULL CHECK (role IN (\'agent\', \'user\')), password_hash TEXT NOT NULL, adminstatus BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())')
    await pool.query('ALTER TABLE exchange_users ADD COLUMN IF NOT EXISTS full_name TEXT')
    await pool.query('ALTER TABLE exchange_users ADD COLUMN IF NOT EXISTS phone_number TEXT')
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_support_messages (
      id BIGSERIAL PRIMARY KEY,
      user_email TEXT NOT NULL REFERENCES exchange_users(email) ON DELETE CASCADE,
      message TEXT NOT NULL,
      attachment_original TEXT,
      attachment_stored TEXT,
      attachment_mime TEXT,
      attachment_path TEXT,
      status TEXT NOT NULL DEFAULT 'unread' CHECK (status IN ('unread', 'read', 'replied')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`)
    // Keep the database path portable and aligned with the canonical folder.
    // The API resolves the filename against userReceiptDirectory and never
    // trusts this value for filesystem access.
    await pool.query("UPDATE exchange_support_messages SET attachment_path = 'uploadFile/user_receipt/' || attachment_stored WHERE attachment_stored IS NOT NULL")
    await pool.query('ALTER TABLE exchange_support_messages ADD COLUMN IF NOT EXISTS admin_reply TEXT')
    await pool.query('ALTER TABLE exchange_support_messages ADD COLUMN IF NOT EXISTS admin_reply_at TIMESTAMPTZ')
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_support_replies (
      id BIGSERIAL PRIMARY KEY,
      message_id BIGINT NOT NULL REFERENCES exchange_support_messages(id) ON DELETE CASCADE,
      reply TEXT NOT NULL CHECK (char_length(reply) BETWEEN 1 AND 2000),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`)
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_support_replies_message_idx ON exchange_support_replies (message_id, created_at ASC)')
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_support_messages_user_idx ON exchange_support_messages (user_email, created_at DESC)')
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_support_messages_status_idx ON exchange_support_messages (status, created_at DESC)')
    await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS exchange_users_phone_number_idx ON exchange_users (phone_number) WHERE phone_number IS NOT NULL')
    await pool.query('ALTER TABLE exchange_users ADD COLUMN IF NOT EXISTS adminstatus BOOLEAN NOT NULL DEFAULT FALSE')
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_visitor_events (
      id BIGSERIAL PRIMARY KEY,
      visitor_key TEXT NOT NULL,
      account_email TEXT,
      ip_fingerprint TEXT NOT NULL,
      device_type TEXT NOT NULL CHECK (device_type IN ('Mobile', 'Tablet', 'Desktop', 'Bot')),
      browser TEXT NOT NULL DEFAULT 'Other',
      operating_system TEXT NOT NULL DEFAULT 'Other',
      language TEXT,
      timezone TEXT,
      screen_width INTEGER,
      screen_height INTEGER,
      referrer TEXT,
      traffic_source TEXT NOT NULL DEFAULT 'Direct',
      campaign TEXT,
      country_code TEXT,
      region TEXT,
      city TEXT,
      latitude NUMERIC(9,6),
      longitude NUMERIC(9,6),
      page TEXT NOT NULL DEFAULT '/',
      user_agent TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`)
    await pool.query("ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS browser TEXT NOT NULL DEFAULT 'Other'")
    await pool.query("ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS operating_system TEXT NOT NULL DEFAULT 'Other'")
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS language TEXT')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS timezone TEXT')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS screen_width INTEGER')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS screen_height INTEGER')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS referrer TEXT')
    await pool.query("ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS traffic_source TEXT NOT NULL DEFAULT 'Direct'")
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS campaign TEXT')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS country_code TEXT')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS region TEXT')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS city TEXT')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS latitude NUMERIC(9,6)')
    await pool.query('ALTER TABLE exchange_visitor_events ADD COLUMN IF NOT EXISTS longitude NUMERIC(9,6)')
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_visitor_events_created_idx ON exchange_visitor_events (created_at DESC)')
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_visitor_events_visitor_idx ON exchange_visitor_events (visitor_key, created_at DESC)')
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_visitor_notes (
      visitor_key TEXT PRIMARY KEY,
      note TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`)
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_promotions (
      id INTEGER PRIMARY KEY,
      topic TEXT NOT NULL DEFAULT '',
      images JSONB NOT NULL DEFAULT '[]'::jsonb,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`)
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_crypto_wallets (
      id BIGSERIAL PRIMARY KEY,
      asset TEXT NOT NULL CHECK (asset ~ '^[A-Z0-9]{2,12}$'),
      network TEXT NOT NULL CHECK (char_length(network) BETWEEN 2 AND 40),
      address TEXT NOT NULL CHECK (char_length(address) BETWEEN 12 AND 180),
      label TEXT,
      display_order INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (asset, network, address)
    )`)
    await pool.query('ALTER TABLE exchange_crypto_wallets ADD COLUMN IF NOT EXISTS display_order INTEGER NOT NULL DEFAULT 0')
    await pool.query(`WITH ordered AS (
      SELECT id, ROW_NUMBER() OVER (ORDER BY created_at ASC, id ASC) - 1 AS position
      FROM exchange_crypto_wallets
    ) UPDATE exchange_crypto_wallets w SET display_order = ordered.position FROM ordered WHERE w.id = ordered.id AND w.display_order = 0`)
    await pool.query(`
      INSERT INTO exchange_crypto_wallets (asset, network, address, label)
      VALUES ('USDT', 'Ethereum (ERC-20)', '0x4ed3f9dfa33f4391a68a8651777b1e9d7f8e1603', 'Primary receiving wallet')
      ON CONFLICT (asset, network, address) DO NOTHING
    `)
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_saved_recipients (
      id BIGSERIAL PRIMARY KEY,
      owner_email TEXT NOT NULL REFERENCES exchange_users(email) ON DELETE CASCADE,
      label TEXT NOT NULL DEFAULT '',
      receiver_name TEXT NOT NULL,
      receiver_bank_name TEXT NOT NULL,
      receiver_bank_account TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (owner_email, receiver_name, receiver_bank_name, receiver_bank_account)
    )`)
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_saved_recipients_owner_idx ON exchange_saved_recipients (owner_email, updated_at DESC)')
    await pool.query('CREATE TABLE IF NOT EXISTS exchange_sessions (token_hash TEXT PRIMARY KEY, account_email TEXT NOT NULL REFERENCES exchange_users(email) ON DELETE CASCADE, expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())')
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_sessions_expires_idx ON exchange_sessions (expires_at)')
    await pool.query('DELETE FROM exchange_sessions WHERE expires_at <= NOW()')
    await pool.query('CREATE TABLE IF NOT EXISTS exchange_agents (user_email TEXT PRIMARY KEY REFERENCES exchange_users(email) ON DELETE CASCADE, full_name TEXT NOT NULL, zelle_info TEXT NOT NULL DEFAULT \'\', cashapp_info TEXT NOT NULL DEFAULT \'\', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())')
    await pool.query('ALTER TABLE exchange_agents ADD COLUMN IF NOT EXISTS full_name TEXT')
    await pool.query('UPDATE exchange_agents a SET full_name = COALESCE(NULLIF(u.full_name, \'\'), u.email) FROM exchange_users u WHERE u.email = a.user_email AND (a.full_name IS NULL OR a.full_name = \'\')')
    await pool.query('ALTER TABLE exchange_agents ALTER COLUMN full_name SET NOT NULL')
    await pool.query('CREATE TABLE IF NOT EXISTS exchange_agent_payment_details (id BIGSERIAL PRIMARY KEY, agent_email TEXT NOT NULL REFERENCES exchange_agents(user_email) ON DELETE CASCADE, method TEXT NOT NULL CHECK (method IN (\'zelle\', \'cashapp\')), details TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())')
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_agent_payment_details_agent_idx ON exchange_agent_payment_details (agent_email, id)')
    await pool.query('CREATE TABLE IF NOT EXISTS exchange_receipts (id BIGSERIAL PRIMARY KEY, user_email TEXT NOT NULL, payment_method TEXT NOT NULL CHECK (payment_method IN (\'zelle\', \'cashapp\')), original_file TEXT NOT NULL, stored_file TEXT NOT NULL, mime_type TEXT NOT NULL DEFAULT \'application/octet-stream\', file_data BYTEA, status TEXT NOT NULL DEFAULT \'submitted\', transaction_link TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())')
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_pending_transactions (
      id BIGSERIAL PRIMARY KEY,
      reference TEXT NOT NULL UNIQUE,
      user_email TEXT NOT NULL REFERENCES exchange_users(email) ON DELETE CASCADE,
      amount NUMERIC(20,8) NOT NULL CHECK (amount > 0),
      payment_method TEXT NOT NULL CHECK (payment_method IN ('zelle', 'cashapp')),
      sender_name TEXT NOT NULL,
      receiver_name TEXT NOT NULL,
      receiver_bank_name TEXT NOT NULL,
      receiver_bank_account TEXT NOT NULL,
      payment_agent_email TEXT NOT NULL,
      payment_recipient TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'awaiting_payment' CHECK (status IN ('awaiting_payment', 'payment_confirmed', 'receipt_submitted', 'expired', 'complete')),
      expires_at TIMESTAMPTZ NOT NULL,
      confirmed_at TIMESTAMPTZ,
      receipt_id BIGINT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`)
    await pool.query("ALTER TABLE exchange_pending_transactions ADD COLUMN IF NOT EXISTS agent_transfer_status TEXT NOT NULL DEFAULT 'pending'")
    await pool.query('ALTER TABLE exchange_pending_transactions ADD COLUMN IF NOT EXISTS agent_transfer_amount NUMERIC(20,8)')
    await pool.query('ALTER TABLE exchange_pending_transactions ADD COLUMN IF NOT EXISTS agent_transfer_reference TEXT')
    await pool.query('ALTER TABLE exchange_pending_transactions ADD COLUMN IF NOT EXISTS agent_transfer_at TIMESTAMPTZ')
    await pool.query('ALTER TABLE exchange_pending_transactions ADD COLUMN IF NOT EXISTS profit_percentage NUMERIC(12,8)')
    await pool.query('ALTER TABLE exchange_pending_transactions ADD COLUMN IF NOT EXISTS agent_profit_percentage NUMERIC(12,8)')
    await pool.query('ALTER TABLE exchange_pending_transactions ADD COLUMN IF NOT EXISTS total_profit_amount NUMERIC(20,8)')
    await pool.query('ALTER TABLE exchange_pending_transactions ADD COLUMN IF NOT EXISTS agent_profit_amount NUMERIC(20,8)')
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_pending_transactions_user_idx ON exchange_pending_transactions (user_email, created_at DESC)')
    await pool.query('CREATE INDEX IF NOT EXISTS exchange_pending_transactions_status_idx ON exchange_pending_transactions (status, expires_at)')
    await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS exchange_pending_one_open_per_user ON exchange_pending_transactions (user_email) WHERE status IN ('awaiting_payment', 'payment_confirmed')")
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS pending_transaction_id BIGINT REFERENCES exchange_pending_transactions(id)')
    await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS exchange_receipts_pending_transaction_idx ON exchange_receipts (pending_transaction_id) WHERE pending_transaction_id IS NOT NULL')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS sender_name TEXT')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS receiver_name TEXT')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS amount NUMERIC(20,8)')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS receiver_bank_name TEXT')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS receiver_bank_account TEXT')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS payment_agent_email TEXT')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS payment_recipient TEXT')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS transaction_link TEXT')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS mime_type TEXT NOT NULL DEFAULT \'application/octet-stream\'')
    await pool.query('ALTER TABLE exchange_receipts ADD COLUMN IF NOT EXISTS file_data BYTEA')
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_receipt_verifications (
      receipt_id BIGINT PRIMARY KEY REFERENCES exchange_receipts(id) ON DELETE CASCADE,
      transaction_link TEXT NOT NULL,
      response_data JSONB NOT NULL,
      receiver_name TEXT,
      amount NUMERIC(30,8),
      currency TEXT,
      provider_status TEXT,
      verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`)
    await pool.query(`CREATE TABLE IF NOT EXISTS exchange_receipt_parts (
      id BIGSERIAL PRIMARY KEY,
      receipt_id BIGINT NOT NULL REFERENCES exchange_receipts(id) ON DELETE CASCADE,
      transaction_link TEXT NOT NULL,
      response_data JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (receipt_id, transaction_link)
    )`)
    for (const account of [{ email: 'agent@exchange.com', role: 'agent', adminstatus: false }, { email: 'user@exchange.com', role: 'user', adminstatus: false }]) {
      const passwordHash = await hashPassword('12811281')
      await pool.query('INSERT INTO exchange_users (email, role, password_hash, adminstatus) VALUES ($1, $2, $3, $4) ON CONFLICT (email) DO UPDATE SET adminstatus = EXCLUDED.adminstatus', [account.email, account.role, passwordHash, account.adminstatus])
    }
    await pool.query(`
      INSERT INTO exchange_agents (user_email, full_name, zelle_info, cashapp_info)
      SELECT email, COALESCE(NULLIF(full_name, ''), email), '', '' FROM exchange_users WHERE role = 'agent' AND adminstatus = FALSE
      ON CONFLICT (user_email) DO NOTHING
    `)
    const paymentMigration = await pool.connect()
    try {
      await paymentMigration.query('BEGIN')
      await paymentMigration.query(`
        INSERT INTO exchange_agent_payment_details (agent_email, method, details)
        SELECT user_email, 'zelle', BTRIM(zelle_info) FROM exchange_agents WHERE BTRIM(zelle_info) <> ''
        UNION ALL
        SELECT user_email, 'cashapp', BTRIM(cashapp_info) FROM exchange_agents WHERE BTRIM(cashapp_info) <> ''
      `)
      await paymentMigration.query("UPDATE exchange_agents SET zelle_info = '', cashapp_info = '' WHERE zelle_info <> '' OR cashapp_info <> ''")
      await paymentMigration.query('COMMIT')
    } catch (error) {
      await paymentMigration.query('ROLLBACK')
      throw error
    } finally {
      paymentMigration.release()
    }
    refreshUsdtToBirr().catch((error) => console.error('Initial USDT/Birr refresh failed:', error.message))
  } catch (error) { console.error('Backend initialization failed:', error.message) }
  setInterval(() => refreshUsdtToBirr().catch((error) => console.error('Scheduled USDT/Birr refresh failed:', error.message)), refreshInterval)
})

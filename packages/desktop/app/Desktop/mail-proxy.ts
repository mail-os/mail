import type { AgentHandler } from '@stacksjs/desktop-build'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, extname, join } from 'node:path'
import {
  DEFAULT_MAIL_SERVER_URL,
  extractSessionCookies,
  MailAccountStore,
  normalizeServerUrl,
  sanitizeAccountForClient,
} from './accounts'
import type { MailDesktopSettings } from './accounts'

export interface MailDesktopAgentOptions {
  store?: MailAccountStore
  accountsFilePath?: string
  fetcher?: typeof fetch
  version?: string
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'private, no-store',
    },
  })
}

const SAFE_DIRECT_OPEN_EXTENSIONS = new Set([
  '.pdf',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.txt',
  '.csv',
  '.md',
  '.json',
])

function isCrossSiteRequest(req: Request): boolean {
  const secFetchSite = req.headers.get('sec-fetch-site')?.toLowerCase()
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'same-site' && secFetchSite !== 'none')
    return true
  const origin = req.headers.get('origin')
  if (origin) {
    try {
      const parsed = new URL(origin)
      const loopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '[::1]'
      if (!loopback)
        return true
    }
    catch {
      return true
    }
  }
  return false
}

function isSafeUpstreamSubpath(rawSubpath: string): boolean {
  if (!rawSubpath.startsWith('/') || rawSubpath.includes('\\') || rawSubpath.includes('\0'))
    return false
  if (/%2e|%2f|%5c|%00/i.test(rawSubpath))
    return false
  let decoded: string
  try {
    decoded = decodeURIComponent(rawSubpath)
  }
  catch {
    return false
  }
  if (decoded.includes('\\') || decoded.includes('\0') || /%2e|%2f|%5c|%00/i.test(decoded))
    return false
  for (const segment of decoded.split('/')) {
    if (segment === '..' || segment === '.')
      return false
  }
  return true
}

function isRedirectResponse(res: Response): boolean {
  return res.status >= 300 && res.status < 400
}

function quarantineAttachment(dest: string): void {
  if (typeof Bun === 'undefined' || process.platform !== 'darwin')
    return
  try {
    const hexTime = Math.floor(Date.now() / 1000).toString(16)
    const value = `0081;${hexTime};Mail OS;`
    Bun.spawnSync(['xattr', '-w', 'com.apple.quarantine', value, '--', dest], {
      stdout: 'ignore',
      stderr: 'ignore',
    })
  }
  catch {}
}

async function readJsonBody<T>(req: Request): Promise<T | null> {
  const ct = req.headers.get('content-type')?.toLowerCase() ?? ''
  if (!ct.includes('application/json'))
    return null
  try {
    return await req.json() as T
  }
  catch {
    return null
  }
}

export function createMailDesktopAgentHandler(options: MailDesktopAgentOptions = {}): AgentHandler {
  const store = options.store ?? new MailAccountStore(options.accountsFilePath)
  const doFetch = options.fetcher ?? globalThis.fetch.bind(globalThis)
  const version = options.version ?? '0.3.26'

  return async (req: Request): Promise<Response> => {
    if (isCrossSiteRequest(req))
      return json({ error: 'forbidden', message: 'Cross-origin requests are not allowed.' }, 403)

    const url = new URL(req.url)
    const path = url.pathname

    if (path === '/__desktop/health' && req.method === 'GET') {
      const snap = store.snapshot()
      return json({
        ok: true,
        service: 'mail-os-desktop',
        version,
        accountsCount: snap.accounts.length,
        activeAccountId: snap.activeAccountId,
      })
    }

    if (path === '/__desktop/accounts' && req.method === 'GET')
      return json(store.snapshot())

    if (path === '/__desktop/accounts/sign-in' && req.method === 'POST') {
      const body = await readJsonBody<{
        serverUrl?: string
        username?: string
        password?: string
        factor?: string
        newPassword?: string
        name?: string
      }>(req)

      if (!body || !body.username?.trim() || !body.password)
        return json({ error: 'missing_credentials', message: 'Enter your email address and password.' }, 400)

      let serverUrl: string
      try {
        serverUrl = normalizeServerUrl(body.serverUrl || DEFAULT_MAIL_SERVER_URL)
      }
      catch (err) {
        return json({ error: 'invalid_url', message: err instanceof Error ? err.message : 'Invalid mail server URL.' }, 400)
      }

      const payload: Record<string, string> = {
        username: body.username.trim(),
        password: body.password,
      }
      if (body.factor?.trim())
        payload.factor = body.factor.trim()
      if (body.newPassword)
        payload.newPassword = body.newPassword

      let loginRes: Response
      try {
        loginRes = await doFetch(`${serverUrl}/webmail/auth/login`, {
          method: 'POST',
          redirect: 'manual',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'Origin': serverUrl,
            'Referer': `${serverUrl}/login`,
          },
          body: JSON.stringify(payload),
        })
      }
      catch (err) {
        return json({
          error: 'unreachable',
          message: err instanceof Error ? `Could not reach ${serverUrl}: ${err.message}` : `Could not reach ${serverUrl}.`,
        }, 502)
      }

      if (isRedirectResponse(loginRes)) {
        return json({
          error: 'unexpected_redirect',
          message: 'Mail server attempted to redirect sign-in request.',
        }, 502)
      }

      const loginData = await loginRes.json().catch(() => ({})) as Record<string, unknown>
      if (!loginRes.ok) {
        return json({
          error: String(loginData.error || loginData.code || 'sign_in_failed'),
          message: String(loginData.message || (loginData.error === 'invalid_credentials'
            ? 'Invalid email or password.'
            : 'Sign in failed. Please check your credentials.')),
        }, loginRes.status)
      }

      if (loginData.password_changed) {
        return json({
          ok: true,
          passwordChanged: true,
          message: 'Password updated. Sign in with your new password.',
        })
      }

      const cookie = extractSessionCookies(loginRes.headers)
      if (!cookie) {
        return json({
          error: 'missing_session',
          message: 'Server authenticated the request but did not issue a session cookie.',
        }, 502)
      }

      // Confirm canonical mailbox identity via /webmail/auth/me
      let username = body.username.trim()
      let email = username
      let canManageMailboxes = false
      try {
        const meRes = await doFetch(`${serverUrl}/webmail/auth/me`, {
          method: 'GET',
          redirect: 'manual',
          headers: {
            Accept: 'application/json',
            Cookie: cookie,
            Origin: serverUrl,
          },
        })
        if (meRes.ok) {
          const meData = await meRes.json().catch(() => ({})) as { user?: { username?: string, email?: string, can_manage_mailboxes?: boolean } }
          if (meData.user?.username)
            username = meData.user.username
          if (meData.user?.email)
            email = meData.user.email
          canManageMailboxes = Boolean(meData.user?.can_manage_mailboxes)
        }
      }
      catch {}

      const stored = store.upsertAccount({
        serverUrl,
        username,
        email,
        name: body.name,
        cookie,
        canManageMailboxes,
      })

      return json({
        ok: true,
        account: sanitizeAccountForClient(stored),
        ...store.snapshot(),
      })
    }

    if (path === '/__desktop/accounts/select' && req.method === 'POST') {
      const body = await readJsonBody<{ id?: string }>(req)
      if (!body?.id)
        return json({ error: 'missing_id', message: 'Account id is required.' }, 400)
      return json(store.selectAccount(body.id))
    }

    if (path === '/__desktop/accounts/profile' && req.method === 'PUT') {
      const body = await readJsonBody<{ id?: string, name?: string, signature?: string, color?: string }>(req)
      if (!body?.id)
        return json({ error: 'missing_id', message: 'Account id is required.' }, 400)
      return json(store.updateProfile(body.id, body))
    }

    if (path === '/__desktop/accounts/remove' && req.method === 'POST') {
      const body = await readJsonBody<{ id?: string }>(req)
      if (!body?.id)
        return json({ error: 'missing_id', message: 'Account id is required.' }, 400)
      const removed = store.removeAccount(body.id)
      if (removed?.cookie) {
        try {
          await doFetch(`${removed.serverUrl}/webmail/auth/logout`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
              'Content-Type': 'application/json',
              'Cookie': removed.cookie,
              'Origin': removed.serverUrl,
              'X-Webmail-Account': encodeURIComponent(removed.username),
            },
            body: '{}',
          })
        }
        catch {}
      }
      return json(store.snapshot())
    }

    if (path === '/__desktop/accounts/verify' && req.method === 'POST') {
      const body = await readJsonBody<{ id?: string }>(req)
      const account = store.getActiveAccount(body?.id)
      if (!account)
        return json({ ok: false, authenticated: false, error: 'no_account', message: 'No mailbox account connected.' }, 404)

      const started = Date.now()
      try {
        const res = await doFetch(`${account.serverUrl}/webmail/auth/me`, {
          method: 'GET',
          redirect: 'manual',
          headers: {
            'Accept': 'application/json',
            'Cookie': account.cookie,
            'Origin': account.serverUrl,
            'X-Webmail-Account': encodeURIComponent(account.username),
          },
        })
        const latencyMs = Date.now() - started
        const data = await res.json().catch(() => ({})) as Record<string, unknown>
        if (!res.ok) {
          return json({
            ok: false,
            authenticated: false,
            status: res.status,
            latencyMs,
            serverUrl: account.serverUrl,
            message: String(data.message || 'Session expired. Sign in again.'),
          })
        }
        return json({
          ok: true,
          authenticated: true,
          latencyMs,
          serverUrl: account.serverUrl,
          user: data.user ?? { username: account.username, email: account.email },
        })
      }
      catch (err) {
        return json({
          ok: false,
          authenticated: false,
          latencyMs: Date.now() - started,
          serverUrl: account.serverUrl,
          message: err instanceof Error ? err.message : 'Could not reach mail server.',
        })
      }
    }

    if (path === '/__desktop/settings' && req.method === 'PUT') {
      const body = await readJsonBody<Partial<MailDesktopSettings>>(req)
      if (!body)
        return json({ error: 'invalid_body', message: 'Expected JSON settings payload.' }, 400)
      return json(store.updateSettings(body))
    }

    // Save an authenticated attachment to ~/Downloads (with sanitized filename) and open it natively on macOS
    if (path === '/__desktop/attachments/open' && req.method === 'POST') {
      const body = await readJsonBody<{
        uid?: number
        folder?: string
        index?: number
        filename?: string
        reference?: string | null
        accountId?: string
        revealOnly?: boolean
      }>(req)
      const account = store.getActiveAccount(body?.accountId)
      if (!account)
        return json({ error: 'no_account', message: 'No mail account connected.' }, 401)
      if (typeof body?.index !== 'number' || (!body?.reference && (typeof body?.uid !== 'number' || !body?.folder)))
        return json({ error: 'invalid_attachment', message: 'Missing message reference or attachment index.' }, 400)

      const qs = new URLSearchParams({ index: String(body.index) })
      if (body.reference) {
        qs.set('reference', body.reference)
      }
      else {
        qs.set('uid', String(body.uid))
        qs.set('folder', String(body.folder))
      }

      const upstreamUrl = `${account.serverUrl}/webmail/api/attachment?${qs.toString()}`
      let upstreamRes: Response
      try {
        upstreamRes = await doFetch(upstreamUrl, {
          method: 'GET',
          redirect: 'manual',
          headers: {
            'Origin': account.serverUrl,
            'Referer': `${account.serverUrl}/`,
            'X-Webmail-Account': encodeURIComponent(account.username),
            ...(account.cookie ? { Cookie: account.cookie } : {}),
          },
        })
      }
      catch (err) {
        return json({
          error: 'download_failed',
          message: err instanceof Error ? err.message : 'Failed to download attachment.',
        }, 502)
      }

      if (isRedirectResponse(upstreamRes))
        return json({ error: 'download_failed', message: 'Mail server attempted to redirect attachment download.' }, 502)
      if (!upstreamRes.ok)
        return json({ error: 'download_failed', message: `Server returned HTTP ${upstreamRes.status}.` }, upstreamRes.status)

      const cleaned = basename(String(body.filename || `attachment-${body.index}`)).replace(/[\\/\0<>:"|?*]+/g, '_')
      const rawName = (!cleaned || cleaned === '.' || cleaned === '..') ? `attachment-${body.index}` : cleaned
      const downloadsDir = join(homedir(), 'Downloads', 'Mail OS')
      mkdirSync(downloadsDir, { recursive: true })
      let dest = join(downloadsDir, rawName)
      if (existsSync(dest)) {
        const dot = rawName.lastIndexOf('.')
        const stamp = Date.now()
        dest = dot > 0
          ? join(downloadsDir, `${rawName.slice(0, dot)}-${stamp}${rawName.slice(dot)}`)
          : join(downloadsDir, `${rawName}-${stamp}`)
      }
      const bytes = new Uint8Array(await upstreamRes.arrayBuffer())
      writeFileSync(dest, bytes, { mode: 0o600 })
      quarantineAttachment(dest)
      const ext = extname(dest).toLowerCase()
      const canDirectOpen = SAFE_DIRECT_OPEN_EXTENSIONS.has(ext)
      if (typeof Bun !== 'undefined' && process.platform === 'darwin') {
        try {
          if (!body.revealOnly && canDirectOpen) {
            Bun.spawn(['open', '--', dest], { stdout: 'ignore', stderr: 'ignore' })
          }
          else if (!body.revealOnly) {
            // Never launch untrusted executable/handler extensions directly; reveal in Finder instead.
            Bun.spawn(['open', '-R', '--', dest], { stdout: 'ignore', stderr: 'ignore' })
          }
        }
        catch {}
      }
      return json({ ok: true, path: dest, filename: basename(dest), size: bytes.byteLength, revealedOnly: body.revealOnly || !canDirectOpen })
    }

    // Authenticated reverse proxy: /__desktop/mail/* -> {account.serverUrl}/webmail/*
    if (path.startsWith('/__desktop/mail/')) {
      const accountIdParam = url.searchParams.get('accountId')
      const account = store.getActiveAccount(accountIdParam)
      if (!account) {
        return json({
          error: 'no_account',
          message: 'No mail account connected. Sign in to continue.',
        }, 401)
      }

      const upstreamSubpath = path.slice('/__desktop/mail'.length)
      if (!isSafeUpstreamSubpath(upstreamSubpath))
        return json({ error: 'invalid_path', message: 'Invalid upstream mail path.' }, 400)

      const upstreamParams = new URLSearchParams(url.searchParams)
      upstreamParams.delete('accountId')
      const qs = upstreamParams.toString()
      const upstreamUrl = `${account.serverUrl}/webmail${upstreamSubpath}${qs ? `?${qs}` : ''}`
      const parsedUpstream = new URL(upstreamUrl)
      if (parsedUpstream.origin !== account.serverUrl || !parsedUpstream.pathname.startsWith('/webmail/'))
        return json({ error: 'invalid_path', message: 'Upstream mail path escaped /webmail scope.' }, 400)

      const forwardHeaders = new Headers()
      forwardHeaders.set('Accept', req.headers.get('accept') || 'application/json')
      forwardHeaders.set('Origin', account.serverUrl)
      forwardHeaders.set('Referer', `${account.serverUrl}/`)
      forwardHeaders.set('X-Webmail-Account', encodeURIComponent(account.username))
      if (account.cookie)
        forwardHeaders.set('Cookie', account.cookie)

      const contentType = req.headers.get('content-type')
      if (contentType)
        forwardHeaders.set('Content-Type', contentType)
      const revision = req.headers.get('if-match')
      if (revision)
        forwardHeaders.set('If-Match', revision)

      let bodyBytes: ArrayBuffer | undefined
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        try {
          bodyBytes = await req.arrayBuffer()
        }
        catch {}
      }

      let upstreamRes: Response
      try {
        upstreamRes = await doFetch(upstreamUrl, {
          method: req.method,
          redirect: 'manual',
          headers: forwardHeaders,
          body: bodyBytes && bodyBytes.byteLength > 0 ? bodyBytes : undefined,
        })
      }
      catch (err) {
        return json({
          error: 'upstream_unreachable',
          message: err instanceof Error ? `Mail server unreachable: ${err.message}` : 'Mail server unreachable.',
        }, 502)
      }

      if (isRedirectResponse(upstreamRes))
        return json({ error: 'unexpected_redirect', message: 'Mail server returned an unexpected redirect.' }, 502)

      const refreshedCookie = extractSessionCookies(upstreamRes.headers)
      if (refreshedCookie)
        store.updateCookie(account.id, refreshedCookie)

      const resHeaders = new Headers()
      const upstreamCt = upstreamRes.headers.get('content-type')
      if (upstreamCt)
        resHeaders.set('Content-Type', upstreamCt)
      const disposition = upstreamRes.headers.get('content-disposition')
      if (disposition)
        resHeaders.set('Content-Disposition', disposition)
      resHeaders.set('Cache-Control', 'private, no-store')

      const payload = await upstreamRes.arrayBuffer()
      return new Response(payload, {
        status: upstreamRes.status,
        headers: resHeaders,
      })
    }

    return json({ error: 'not_found', message: `Unknown desktop endpoint: ${path}` }, 404)
  }
}

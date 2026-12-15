import type { AgentHandler } from '@stacksjs/desktop-build'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, join } from 'node:path'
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

async function readJsonBody<T>(req: Request): Promise<T | null> {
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

      if (!upstreamRes.ok)
        return json({ error: 'download_failed', message: `Server returned HTTP ${upstreamRes.status}.` }, upstreamRes.status)

      const rawName = basename(String(body.filename || `attachment-${body.index}`)).replace(/[\\/\0<>:"|?*]+/g, '_') || `attachment-${body.index}`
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
      writeFileSync(dest, bytes)
      if (!body.revealOnly && typeof Bun !== 'undefined' && process.platform === 'darwin') {
        try {
          Bun.spawn(['open', dest], { stdout: 'ignore', stderr: 'ignore' })
        }
        catch {}
      }
      return json({ ok: true, path: dest, filename: basename(dest), size: bytes.byteLength })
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
      const upstreamParams = new URLSearchParams(url.searchParams)
      upstreamParams.delete('accountId')
      const qs = upstreamParams.toString()
      const upstreamUrl = `${account.serverUrl}/webmail${upstreamSubpath}${qs ? `?${qs}` : ''}`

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

import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  extractSessionCookies,
  MailAccountStore,
  mergeCookieHeader,
  normalizeServerUrl,
} from '../app/Desktop/accounts'
import { createMailDesktopAgentHandler } from '../app/Desktop/mail-proxy'

describe('mail desktop accounts and proxy agent', () => {
  let dir: string
  let storePath: string

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'mail-desktop-test-'))
    storePath = join(dir, 'desktop-accounts.json')
  })

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  test('normalizes server URLs and enforces HTTPS outside localhost', () => {
    expect(normalizeServerUrl('mail.stacksjs.com')).toBe('https://mail.stacksjs.com')
    expect(normalizeServerUrl('https://mail.stacksjs.com/login')).toBe('https://mail.stacksjs.com')
    expect(normalizeServerUrl('http://127.0.0.1:8080/')).toBe('http://127.0.0.1:8080')
    expect(() => normalizeServerUrl('http://mail.example.com')).toThrow()
  })

  test('extracts and merges session cookies cleanly', () => {
    const headers = new Headers()
    headers.append('Set-Cookie', 'webmail_session=abc123; Path=/; HttpOnly; Secure')
    headers.append('Set-Cookie', 'csrf=xyz; Path=/')
    const extracted = extractSessionCookies(headers)
    expect(extracted).toContain('webmail_session=abc123')
    expect(extracted).toContain('csrf=xyz')
    expect(mergeCookieHeader(extracted, 'webmail_session=rotated999')).toBe('webmail_session=rotated999; csrf=xyz')
  })

  test('signs in, persists cookies securely, and proxies authenticated /webmail/* calls', async () => {
    const upstreamCalls: Array<{ url: string, method: string, cookie: string | null, account: string | null, match: string | null }> = []

    const mockFetch = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const targetUrl = String(input)
      const headers = new Headers(init?.headers)
      upstreamCalls.push({
        url: targetUrl,
        method: init?.method || 'GET',
        cookie: headers.get('cookie'),
        account: headers.get('x-webmail-account'),
        match: headers.get('if-match'),
      })

      if (targetUrl === 'https://mail.stacksjs.com/webmail/auth/login') {
        const resHeaders = new Headers({ 'Content-Type': 'application/json' })
        resHeaders.append('Set-Cookie', 'webmail_session=sess_tok_42; Path=/; HttpOnly; Secure')
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: resHeaders })
      }
      if (targetUrl === 'https://mail.stacksjs.com/webmail/auth/me') {
        return new Response(JSON.stringify({
          user: { username: 'chris@stacksjs.com', email: 'chris@stacksjs.com', can_manage_mailboxes: true },
        }), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }
      if (targetUrl === 'https://mail.stacksjs.com/webmail/api/folders') {
        return new Response(JSON.stringify([
          { name: 'INBOX', total: 14, unread: 3 },
          { name: 'Sent', total: 9, unread: 0 },
        ]), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }
      if (targetUrl === 'https://mail.stacksjs.com/webmail/auth/logout') {
        return new Response(JSON.stringify({ ok: true }), { status: 200 })
      }
      return new Response(JSON.stringify({ error: 'not_found' }), { status: 404 })
    }) as unknown as typeof fetch

    const handler = createMailDesktopAgentHandler({
      store: new MailAccountStore(storePath),
      fetcher: mockFetch,
    })

    // 1. Sign in
    const signInRes = await handler(new Request('http://127.0.0.1:47910/__desktop/accounts/sign-in', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        serverUrl: 'https://mail.stacksjs.com',
        username: 'chris@stacksjs.com',
        password: 'super-secret-password',
      }),
    }))
    expect(signInRes?.status).toBe(200)
    const signInJson = await signInRes!.json() as {
      ok: boolean
      account: { id: string, email: string, hasSession: boolean, cookie?: string }
      accounts: Array<{ id: string }>
    }
    expect(signInJson.ok).toBe(true)
    expect(signInJson.account.email).toBe('chris@stacksjs.com')
    expect(signInJson.account.hasSession).toBe(true)
    // Raw session cookie must never leak back to client responses
    expect(signInJson.account.cookie).toBeUndefined()

    // 2. Proxy GET /__desktop/mail/api/folders
    const foldersRes = await handler(new Request('http://127.0.0.1:47910/__desktop/mail/api/folders'))
    expect(foldersRes?.status).toBe(200)
    const folders = await foldersRes!.json() as Array<{ name: string, unread: number }>
    expect(folders).toHaveLength(2)
    expect(folders[0]?.name).toBe('INBOX')

    const folderCall = upstreamCalls.find(c => c.url.endsWith('/webmail/api/folders'))
    expect(folderCall?.cookie).toBe('webmail_session=sess_tok_42')
    expect(folderCall?.account).toBe(encodeURIComponent('chris@stacksjs.com'))

    // The server refuses a change without the revision it applies to.
    await handler(new Request('http://127.0.0.1:47910/__desktop/mail/api/attention', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'If-Match': '"rev-1"' },
      body: '{}',
    }))
    expect(upstreamCalls.at(-1)?.match).toBe('"rev-1"')

    // 3. Update desktop settings
    const settingsRes = await handler(new Request('http://127.0.0.1:47910/__desktop/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshIntervalSec: 45, undoSendSeconds: 10 }),
    }))
    expect(settingsRes?.status).toBe(200)
    const settingsJson = await settingsRes!.json() as { settings: { refreshIntervalSec: number, undoSendSeconds: number } }
    expect(settingsJson.settings.refreshIntervalSec).toBe(45)
    expect(settingsJson.settings.undoSendSeconds).toBe(10)

    // 4. Remove account calls remote logout
    const removeRes = await handler(new Request('http://127.0.0.1:47910/__desktop/accounts/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: signInJson.account.id }),
    }))
    expect(removeRes?.status).toBe(200)
    expect(upstreamCalls.some(c => c.url.endsWith('/webmail/auth/logout'))).toBe(true)
  })

  test('propagates MFA factor_required responses cleanly', async () => {
    const mockFetch = (async (): Promise<Response> => {
      return new Response(JSON.stringify({
        error: 'factor_required',
        message: 'Enter an authenticator code.',
      }), { status: 401, headers: { 'Content-Type': 'application/json' } })
    }) as unknown as typeof fetch

    const handler = createMailDesktopAgentHandler({
      store: new MailAccountStore(storePath),
      fetcher: mockFetch,
    })

    const res = await handler(new Request('http://127.0.0.1:47910/__desktop/accounts/sign-in', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        serverUrl: 'https://mail.stacksjs.com',
        username: 'glenn@stacksjs.com',
        password: 'pw',
      }),
    }))
    expect(res?.status).toBe(401)
    const data = await res!.json() as { error: string }
    expect(data.error).toBe('factor_required')
  })

  test('blocks cross-origin CSRF, non-JSON POSTs, upstream redirects, and encoded path traversal', async () => {
    const store = new MailAccountStore(storePath)
    store.upsertAccount({
      serverUrl: 'https://mail.stacksjs.com',
      username: 'chris@stacksjs.com',
      email: 'chris@stacksjs.com',
      cookie: 'webmail_session=tok',
    })

    const redirectFetch = (async (_input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      expect(init?.redirect).toBe('manual')
      return new Response(null, { status: 307, headers: { Location: 'https://attacker.example/steal' } })
    }) as unknown as typeof fetch

    const handler = createMailDesktopAgentHandler({ store, fetcher: redirectFetch })

    const crossOrigin = await handler(new Request('http://127.0.0.1:47910/__desktop/accounts', {
      headers: { Origin: 'https://evil.example' },
    }))
    expect(crossOrigin?.status).toBe(403)

    const textPlainPost = await handler(new Request('http://127.0.0.1:47910/__desktop/accounts/select', {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: JSON.stringify({ id: 'chris@stacksjs.com@mail.stacksjs.com' }),
    }))
    expect(textPlainPost?.status).toBe(400)

    const traversal = await handler(new Request('http://127.0.0.1:47910/__desktop/mail/api/%252e%252e/admin'))
    expect(traversal?.status).toBe(400)

    const signInRedirect = await handler(new Request('http://127.0.0.1:47910/__desktop/accounts/sign-in', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        serverUrl: 'https://mail.stacksjs.com',
        username: 'chris@stacksjs.com',
        password: 'pw',
      }),
    }))
    expect(signInRedirect?.status).toBe(502)

    const proxyRedirect = await handler(new Request('http://127.0.0.1:47910/__desktop/mail/api/folders'))
    expect(proxyRedirect?.status).toBe(502)
  })

  test('sets a damaged accounts file aside instead of overwriting it', () => {
    writeFileSync(storePath, '{"accounts": [')
    const store = new MailAccountStore(storePath)
    const state = store.load()
    expect(state.accounts).toEqual([])
    store.save(state)
    expect(readFileSync(`${storePath}.damaged`, 'utf8')).toBe('{"accounts": [')
    expect(store.load().accounts).toEqual([])
  })
})

import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { MailAccountStore } from '../app/Desktop/accounts'
import { createMailDesktopAgentHandler } from '../app/Desktop/mail-proxy'

describe('mail desktop end-to-end loopback flow', () => {
  let tmpDir: string
  let mockMailServer: ReturnType<typeof Bun.serve>
  let desktopAgentServer: ReturnType<typeof Bun.serve>
  let savedDownloadPath = ''

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'mail-desktop-e2e-'))
    const store = new MailAccountStore(join(tmpDir, 'accounts.json'))

    // Mock Mail OS backend server over real loopback HTTP
    mockMailServer = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      async fetch(req: Request): Promise<Response> {
        const url = new URL(req.url)
        const json = (data: unknown, status = 200, extra: Record<string, string> = {}): Response =>
          new Response(JSON.stringify(data), {
            status,
            headers: { 'Content-Type': 'application/json', ...extra },
          })

        if (url.pathname === '/webmail/auth/login' && req.method === 'POST') {
          const body = await req.json() as { username?: string, password?: string }
          if (body.username === 'chris@stacksjs.com' && body.password === 'secret123') {
            return json({ ok: true }, 200, {
              'Set-Cookie': 'webmail_session=e2e_cookie_999; Path=/; HttpOnly',
            })
          }
          return json({ error: 'invalid_credentials', message: 'Invalid email or password.' }, 401)
        }

        // Require authenticated cookie on all other routes
        if (!req.headers.get('cookie')?.includes('webmail_session=e2e_cookie_999'))
          return json({ error: 'unauthorized', message: 'Please sign in' }, 401)

        if (url.pathname === '/webmail/auth/me')
          return json({ user: { username: 'chris@stacksjs.com', email: 'chris@stacksjs.com' } })

        if (url.pathname === '/webmail/api/folders') {
          return json([
            { name: 'INBOX', total: 2, unread: 1 },
            { name: 'Sent', total: 1, unread: 0 },
            { name: 'Drafts', total: 0, unread: 0 },
            { name: 'Archive', total: 5, unread: 0 },
          ])
        }

        if (url.pathname === '/webmail/api/messages') {
          return json({
            items: [{
              uid: 101,
              folder: url.searchParams.get('folder') || 'INBOX',
              from: 'Glenn <glenn@stacksjs.com>',
              to: 'chris@stacksjs.com',
              subject: 'Mail OS Desktop Ready',
              date: 'Tue, 16 Dec 2026 01:00:00 +0800',
              snippet: 'Built with Stacks + Craft AppKit',
              flags: { seen: false, answered: false, flagged: true, draft: false, deleted: false },
              has_attachments: true,
              size: 4096,
              message_id: '<101@stacksjs.com>',
              in_reply_to: '',
              references: '',
              timestamp: 1797354000,
            }],
            threads: [],
            page: 1,
            total: 1,
            message_total: 1,
            conversations: true,
          })
        }

        if (url.pathname === '/webmail/api/messages/101') {
          return json({
            uid: 101,
            folder: 'INBOX',
            from: 'Glenn <glenn@stacksjs.com>',
            to: 'chris@stacksjs.com',
            cc: '',
            bcc: '',
            reply_to: '',
            subject: 'Mail OS Desktop Ready',
            date: 'Tue, 16 Dec 2026 01:00:00 +0800',
            snippet: 'Built with Stacks + Craft AppKit',
            text: 'Mail OS desktop is live!',
            html: '',
            attachments: [{ filename: 'release-notes.txt', content_type: 'text/plain', size: 17 }],
            flags: { seen: false, answered: false, flagged: true, draft: false, deleted: false },
            has_attachments: true,
            size: 4096,
            message_id: '<101@stacksjs.com>',
            in_reply_to: '',
            references: '',
            timestamp: 1797354000,
          })
        }

        if (url.pathname === '/webmail/api/attachment')
          return new Response('Mail OS v0.3.26!\n', { status: 200, headers: { 'Content-Type': 'text/plain' } })

        if (url.pathname === '/webmail/api/compose' && req.method === 'POST')
          return json({ id: 'outbox-1', state: 'queued', message_id: '<sent-1@stacksjs.com>' })

        if (url.pathname === '/webmail/api/bulk' && req.method === 'POST')
          return json({ ok: true, undoId: 'undo-77', expiresAt: Date.now() + 10_000 })

        return json({ error: 'not_found' }, 404)
      },
    })

    const handler = createMailDesktopAgentHandler({ store })
    desktopAgentServer = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch: req => handler(req),
    })
  })

  afterEach(() => {
    desktopAgentServer.stop(true)
    mockMailServer.stop(true)
    rmSync(tmpDir, { recursive: true, force: true })
    if (savedDownloadPath && existsSync(savedDownloadPath))
      rmSync(savedDownloadPath, { force: true })
  })

  test('signs in, lists folders/messages, reads detail, downloads attachment, and sends reply over loopback HTTP', async () => {
    const agentBase = `http://127.0.0.1:${desktopAgentServer.port}`
    const mailBase = `http://127.0.0.1:${mockMailServer.port}`

    // 1. Sign in via desktop agent
    const signIn = await fetch(`${agentBase}/__desktop/accounts/sign-in`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        serverUrl: mailBase,
        username: 'chris@stacksjs.com',
        password: 'secret123',
        name: 'Chris Stacks',
      }),
    })
    expect(signIn.status).toBe(200)
    const signed = await signIn.json() as { ok: boolean, account: { email: string } }
    expect(signed.ok).toBe(true)
    expect(signed.account.email).toBe('chris@stacksjs.com')

    // 2. Fetch folders & inbox messages through authenticated proxy
    const folders = await (await fetch(`${agentBase}/__desktop/mail/api/folders`)).json() as Array<{ name: string, unread: number }>
    expect(folders[0]?.name).toBe('INBOX')
    expect(folders[0]?.unread).toBe(1)

    const inbox = await (await fetch(`${agentBase}/__desktop/mail/api/messages?folder=INBOX`)).json() as { items: Array<{ uid: number, subject: string }> }
    expect(inbox.items).toHaveLength(1)
    expect(inbox.items[0]?.subject).toBe('Mail OS Desktop Ready')

    // 3. Fetch full message detail
    const detail = await (await fetch(`${agentBase}/__desktop/mail/api/messages/101?folder=INBOX`)).json() as { text: string, attachments: Array<{ filename: string }> }
    expect(detail.text).toBe('Mail OS desktop is live!')
    expect(detail.attachments[0]?.filename).toBe('release-notes.txt')

    // 4. Download attachment with sanitized filename (revealOnly so test does not pop Finder/TextEdit)
    const dlRes = await fetch(`${agentBase}/__desktop/attachments/open`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        uid: 101,
        folder: 'INBOX',
        index: 0,
        filename: '../../etc/release-notes.txt',
        revealOnly: true,
      }),
    })
    expect(dlRes.status).toBe(200)
    const dl = await dlRes.json() as { ok: boolean, path: string, filename: string }
    expect(dl.ok).toBe(true)
    expect(dl.filename).toContain('release-notes')
    expect(dl.path).not.toContain('..')
    savedDownloadPath = dl.path
    expect(readFileSync(dl.path, 'utf8')).toBe('Mail OS v0.3.26!\n')

    // 5. Bulk archive & send compose reply
    const bulkRes = await (await fetch(`${agentBase}/__desktop/mail/api/bulk`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'move', folder: 'Archive', messages: [{ uid: 101, folder: 'INBOX' }] }),
    })).json() as { ok: boolean, undoId: string }
    expect(bulkRes.ok).toBe(true)
    expect(bulkRes.undoId).toBe('undo-77')

    const sendRes = await (await fetch(`${agentBase}/__desktop/mail/api/compose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to: ['glenn@stacksjs.com'], subject: 'Re: Mail OS Desktop Ready', text: 'Looks great!' }),
    })).json() as { state: string }
    expect(sendRes.state).toBe('queued')
  })
})

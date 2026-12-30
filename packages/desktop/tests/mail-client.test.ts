import { describe, expect, test } from 'bun:test'
import {
  buildReplyDraft,
  computeInboxHealthScore,
  createAddressBookContact,
  createEmptyDraft,
  decideSenderReview,
  draftChanged,
  extractReadableBody,
  fetchMessages,
  fetchUpcomingCalendarEvents,
  filterAndSortMessages,
  formatBytes,
  formatCount,
  formatEventStart,
  formatRelativeDate,
  htmlToReadableText,
  MailClientError,
  openMailDraft,
  parseRecipientList,
  parseSenderDisplay,
  readEventText,
  saveMailDraft,
  sendMailMessage,
  sendWasRefused,
  updateMessageAttention,
} from '../resources/native/mail-client'
import type { MailMessageDetail, MailMessageSummary } from '../resources/native/mail-types'

describe('mail desktop client utilities', () => {
  test('converts HTML-only emails into clean readable native text', () => {
    const html = `
      <html><head><style>body { color: red; }</style></head>
      <body>
        <p>Hello &amp; welcome!</p>
        <div>Here&apos;s the plan:</div>
        <ul><li>Ship Mail OS</li><li>Replace Apple Mail</li></ul>
        <script>alert('xss')</script>
      </body></html>
    `
    const plain = htmlToReadableText(html)
    expect(plain).toContain('Hello & welcome!')
    expect(plain).toContain('Here\'s the plan:')
    expect(plain).toContain('• Ship Mail OS')
    expect(plain).not.toContain('color: red')
    expect(plain).not.toContain('alert')
  })

  test('parses sender display names, addresses, and initials', () => {
    const sender = parseSenderDisplay('"Chris Breuer" <chris@stacksjs.com>')
    expect(sender.name).toBe('Chris Breuer')
    expect(sender.address).toBe('chris@stacksjs.com')
    expect(sender.initials).toBe('CB')

    const bare = parseSenderDisplay('hello@mail-os.org')
    expect(bare.name).toBe('hello')
    expect(bare.address).toBe('hello@mail-os.org')
  })

  test('builds Reply, Reply All, and Forward drafts with Reply-To awareness', () => {
    const detail: MailMessageDetail = {
      uid: 42,
      folder: 'INBOX',
      from: 'Chris Breuer <chris@stacksjs.com>',
      to: 'Glenn <glenn@stacksjs.com>, Team <team@stacksjs.com>',
      cc: 'Ops <ops@stacksjs.com>',
      bcc: '',
      reply_to: 'reply-chris@stacksjs.com',
      subject: 'Desktop Mail App',
      date: 'Tue, 15 Dec 2026 09:20:00 +0800',
      snippet: 'Let us build it',
      text: 'Let us build Mail OS desktop.',
      html: '',
      attachments: [],
      flags: { seen: true, answered: false, flagged: false, draft: false, deleted: false },
      has_attachments: false,
      size: 1200,
      message_id: '<msg-42@stacksjs.com>',
      in_reply_to: '',
      references: '<msg-41@stacksjs.com>',
      timestamp: 1797297600,
    }

    const reply = buildReplyDraft(detail, 'reply', 'glenn@stacksjs.com')
    expect(reply.to).toBe('reply-chris@stacksjs.com')
    expect(reply.cc).toBe('')
    expect(reply.subject).toBe('Re: Desktop Mail App')
    expect(reply.inReplyTo).toBe('<msg-42@stacksjs.com>')
    expect(reply.references).toContain('<msg-42@stacksjs.com>')
    expect(reply.body).toContain('> Let us build Mail OS desktop.')

    const replyAll = buildReplyDraft(detail, 'replyAll', 'glenn@stacksjs.com')
    expect(replyAll.to).toBe('reply-chris@stacksjs.com')
    expect(replyAll.cc).toContain('team@stacksjs.com')
    expect(replyAll.cc).toContain('ops@stacksjs.com')
    expect(replyAll.cc).not.toContain('glenn@stacksjs.com')

    const fwd = buildReplyDraft(detail, 'forward', 'glenn@stacksjs.com')
    expect(fwd.to).toBe('')
    expect(fwd.subject).toBe('Fwd: Desktop Mail App')
    expect(fwd.body).toContain('Forwarded message')
  })

  test('computes inbox health score and formats dates, counts, and recipients', () => {
    expect(computeInboxHealthScore({ unread: 0, pendingScreener: 0, flagged: 0 }).label).toBe('INBOX ZERO')
    expect(computeInboxHealthScore({ unread: 3, pendingScreener: 0, flagged: 1 }).score).toBe(89)
    expect(parseRecipientList('Chris <chris@stacksjs.com>, CHRIS@stacksjs.com; glenn@stacksjs.com')).toEqual([
      'chris@stacksjs.com',
      'glenn@stacksjs.com',
    ])
    expect(formatBytes(2048)).toBe('2.0 KB')
    expect(formatCount(1500)).toBe('1.5k')
    expect(formatRelativeDate(1000, 1030_000)).toBe('Just now')
    expect(readEventText({ target: { value: 'hello' } })).toBe('hello')
    expect(extractReadableBody({ text: '', html: '<p>Hi</p>', snippet: 'fallback' })).toBe('Hi')
  })

  test('filters and sorts message lists accurately', () => {
    const items: MailMessageSummary[] = [
      {
        uid: 1,
        folder: 'INBOX',
        from: 'Alice <alice@example.com>',
        to: 'me@stacksjs.com',
        subject: 'Invoice #101',
        date: '2026-12-15',
        snippet: 'Attached PDF',
        flags: { seen: true, answered: false, flagged: true, draft: false, deleted: false },
        has_attachments: true,
        size: 500,
        message_id: '<1>',
        in_reply_to: '',
        references: '',
        timestamp: 100,
      },
      {
        uid: 2,
        folder: 'INBOX',
        from: 'Bob <bob@example.com>',
        to: 'me@stacksjs.com',
        subject: 'Sprint kickoff',
        date: '2026-12-15',
        snippet: 'Ready to go',
        flags: { seen: false, answered: false, flagged: false, draft: false, deleted: false },
        has_attachments: false,
        size: 300,
        message_id: '<2>',
        in_reply_to: '',
        references: '',
        timestamp: 200,
      },
    ]

    expect(filterAndSortMessages(items, { filter: 'unread' }).map(m => m.uid)).toEqual([2])
    expect(filterAndSortMessages(items, { filter: 'flagged' }).map(m => m.uid)).toEqual([1])
    expect(filterAndSortMessages(items, { query: 'invoice' }).map(m => m.uid)).toEqual([1])
    expect(filterAndSortMessages(items, { sort: 'oldest' }).map(m => m.uid)).toEqual([1, 2])
    expect(filterAndSortMessages(items, { sort: 'unreadFirst' }).map(m => m.uid)).toEqual([2, 1])
  })
})

describe('mail desktop requests', () => {
  function recorder(reply: (path: string) => Response | Promise<Response> = () => Response.json({ ok: true })) {
    const calls: Array<{ path: string, method: string, match: string | null, body: any }> = []
    const fetcher = (async (input: string | URL | Request, init?: RequestInit) => {
      const path = String(input).replace(/^https?:\/\/[^/]+/, '')
      calls.push({ path, method: init?.method || 'GET', match: new Headers(init?.headers).get('if-match'), body: init?.body ? JSON.parse(String(init.body)) : null })
      return reply(path)
    }) as typeof fetch
    return { calls, fetcher }
  }
  const message = { uid: 9, folder: 'INBOX', reference: 'ref-9', revision: '"rev-9"' }

  test('sends without leftover recipient text and keeps one id across retries', async () => {
    const { calls, fetcher } = recorder()
    const draft = { ...createEmptyDraft(), to: '"Doe, Jane" <jane@example.test>, bob@example.test', subject: 'Hi', body: 'Hello' }
    await sendMailMessage(draft, { sendId: 'one-id', delaySeconds: 5 }, fetcher)
    await sendMailMessage(draft, { sendId: 'one-id' }, fetcher)
    expect(calls.map(call => call.body.sendId)).toEqual(['one-id', 'one-id'])
    expect(calls[0]!.body.to).toEqual(['jane@example.test', 'bob@example.test'])
    expect(calls[0]!.body.recipientInputs).toEqual({ to: '', cc: '', bcc: '' })
    expect(sendMailMessage({ ...draft, cc: 'unfinished' }, { sendId: 'x' }, fetcher)).rejects.toThrow('Check this email address: unfinished')
    expect(sendWasRefused(new MailClientError('no', 400, 'bad'))).toBe(true)
    expect(sendWasRefused(new MailClientError('down', 502, 'upstream_unreachable'))).toBe(false)
    expect(sendWasRefused(new TypeError('network'))).toBe(false)
  })

  test('resuming a saved draft keeps its identity, attachments and formatting', async () => {
    const saved = { to: ['jane@example.test'], cc: [], bcc: [], subject: 'Report', text: 'Body', html: '<b>Body</b>', inReplyTo: '<a@x>', references: '<a@x>', recipientInputs: { to: 'half', cc: '', bcc: '' }, attachments: [{ filename: 'q4.pdf', contentType: 'application/pdf', uploadId: 'up-1' }], replyContext: null, senderId: '12' }
    const { calls, fetcher } = recorder(path => path.includes('/drafts?') ? Response.json({ draftId: 'draft-1', revision: 3, uid: 9, state: 'saved', message: saved }) : Response.json({ ok: true, uid: 9, draftId: 'draft-1', revision: 4 }))
    const draft = await openMailDraft(message as MailMessageDetail, fetcher)
    expect(draft.to).toBe('jane@example.test, half')
    await saveMailDraft(draft, fetcher)
    await saveMailDraft({ ...draft, body: 'Changed' }, fetcher)
    expect(calls[1]!.body).toMatchObject({ draftId: 'draft-1', draftRevision: 3, draftUid: 9, to: ['jane@example.test'], recipientInputs: { to: 'half' }, html: '<b>Body</b>', senderId: '12', attachments: saved.attachments })
    expect(calls[2]!.body).toMatchObject({ text: 'Changed', html: '', attachments: saved.attachments })
    expect(draftChanged(draft, draft)).toBe(false)
    expect(draftChanged({ ...draft, body: 'Changed' }, draft)).toBe(true)
  })

  test('a draft from another app opens as text, but not when that would drop its attachments', async () => {
    const { fetcher } = recorder(() => Response.json({ message: 'Not found' }, { status: 404 }))
    const detail = { ...message, to: 'a@example.test', subject: 'S', text: 'T', html: '', attachments: [] } as unknown as MailMessageDetail
    expect(await openMailDraft(detail, fetcher)).toMatchObject({ to: 'a@example.test', body: 'T', draftUid: 9, draftId: null })
    expect(openMailDraft({ ...detail, attachments: [{ filename: 'f', content_type: 'x/y', size: 1 }] }, fetcher)).rejects.toThrow('attachments from another mail app')
  })

  test('attention, sender review, contacts, filters and calendar follow the server contract', async () => {
    const { calls, fetcher } = recorder()
    await updateMessageAttention(message, { kind: 'snoozed', enabled: true, deadline: 1_800_000_000 }, fetcher)
    expect(calls.at(-1)).toMatchObject({ method: 'PUT', match: '"rev-9"', body: { reference: 'ref-9', kind: 'snoozed', enabled: true, deadline: 1_800_000_000 } })
    await decideSenderReview({ reference: 'ref-9', revision: '"rev-9"', verified: false, rule_revision: 2 }, 'allow', fetcher)
    expect(calls.at(-1)).toMatchObject({ match: '"rev-9"', body: { action: 'allow', reference: 'ref-9', apply_to_sender: false, rule_revision: 2 } })
    await createAddressBookContact({ name: 'Ada', email: 'ada@example.test' }, fetcher)
    expect(calls.at(-1)).toMatchObject({ path: '/__desktop/mail/api/address-book', body: { kind: 'contact', name: 'Ada', emails: ['ada@example.test'], note: '' } })
    expect(Object.keys(calls.at(-1)!.body)).not.toContain('book')
    await fetchMessages({ flagged: true, unread: true, attachments: true }, fetcher)
    expect(calls.at(-1)!.path).toContain('unread=true&flagged=true&attachments=true')
    await fetchUpcomingCalendarEvents(fetcher)
    expect(calls.at(-1)!.path).toMatch(/start=\d{10}&end=\d{10}$/)
  })

  test('shows when a coming event starts', () => {
    const now = new Date(2026, 11, 29, 9).getTime()
    expect(formatEventStart({ start: new Date(2026, 11, 29, 15).getTime() / 1000, all_day: false }, now)).toMatch(/^Today 3:00\sPM$/)
    expect(formatEventStart({ start: new Date(2026, 11, 30, 8, 30).getTime() / 1000, all_day: false }, now)).toMatch(/^Tomorrow 8:30\sAM$/)
    expect(formatEventStart({ start: Date.UTC(2027, 0, 1) / 1000, all_day: true }, now)).toBe('Fri, Jan 1')
  })
})

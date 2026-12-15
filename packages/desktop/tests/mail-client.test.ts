import { describe, expect, test } from 'bun:test'
import {
  buildReplyDraft,
  computeInboxHealthScore,
  extractReadableBody,
  filterAndSortMessages,
  formatBytes,
  formatCount,
  formatRelativeDate,
  htmlToReadableText,
  parseRecipientList,
  parseSenderDisplay,
  readEventText,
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

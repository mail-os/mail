import type { ComposePayload, DraftDocument, MessageDetail, OutboxItem } from './functions/mail-types'
import { expect, test } from 'bun:test'
import { useWebmail } from './functions/use-webmail'

for (const lostAcknowledgement of [false, true]) {
  test(`sending an edited draft closes its obsolete reader (${lostAcknowledgement ? 'recovered acknowledgement' : 'normal acknowledgement'})`, async () => {
    const previous = globalThis.fetch
    const username = 'owned@example.test'
    const message: MessageDetail = { uid: 7, folder: 'Drafts', from: username, to: username, cc: '', bcc: '', reply_to: '', subject: 'Saved draft', date: new Date().toISOString(), snippet: 'Saved text', text: 'Saved text', html: '', size: 32, flags: { seen: true, answered: false, flagged: false, draft: true, deleted: false }, has_attachments: false, attachments: [], message_id: '<draft@example.test>', in_reply_to: '', references: '', timestamp: 1, matches_filters: true }
    const payload: ComposePayload = { to: [username], cc: [], bcc: [], subject: message.subject, text: message.text, html: '', inReplyTo: '', references: '', draftUid: 7, draftId: 'abcdefghijklmnop', draftRevision: 1, saveToken: 'saved', recipientInputs: { to: '', cc: '', bcc: '' }, attachments: [], replyContext: null }
    const document: DraftDocument = { draftId: payload.draftId!, revision: 1, uid: 7, state: 'saved', message: payload }
    let queued: OutboxItem | null = null
    let confirmationAvailable = !lostAcknowledgement
    globalThis.fetch = (async (input: RequestInfo | URL, options?: RequestInit) => {
      const path = String(input)
      let result: unknown
      if (path === '/webmail/auth/me') result = { user: { username, email: username } }
      else if (path === '/webmail/api/config') result = { maxFileBytes: 1024, maxTotalBytes: 1024, maxCount: 2, maxMessageBytes: 4096, undoSendSeconds: 10 }
      else if (path === '/webmail/api/folders') result = []
      else if (path.startsWith('/webmail/api/messages?')) result = { items: queued ? [] : [message], threads: [], page: 1, total: queued ? 0 : 1, message_total: queued ? 0 : 1, conversations: false }
      else if (path === '/webmail/api/drafts?uid=7') result = document
      else if (path === '/webmail/api/compose') {
        const submitted = JSON.parse(String(options?.body)) as ComposePayload
        queued = { id: submitted.sendId!, state: 'pending', dueAt: Math.floor(Date.now() / 1000) + 10, serverTime: Math.floor(Date.now() / 1000), message: submitted, result: null, error: null }
        if (lostAcknowledgement) throw new TypeError('Connection interrupted after queue acceptance')
        result = queued
      }
      else if (path.startsWith('/webmail/api/outbox/')) {
        if (!confirmationAvailable) return Response.json({ message: 'Temporarily unavailable' }, { status: 503 })
        result = queued
      }
      else if (path.startsWith('/webmail/api/outbox?')) result = {
        items: [],
        counts: { upcoming: queued ? 1 : 0, review: 0, history: 0 },
        nextCursor: null,
        tracked: queued,
        serverTime: Math.floor(Date.now() / 1000),
      }
      else throw new Error(`Unexpected request ${path}`)
      return Response.json(result)
    }) as typeof fetch
    const mail = useWebmail({
      composer: { current: null }, password: { current: null }, confirmation: { current: null },
      fileInput: { current: null }, selectAll: { current: null }, messageList: { current: null },
      messageReader: { current: null }, shortcutsDialog: { current: null }, collectionsDialog: { current: null },
      contactsDialog: { current: null }, navigate: () => {}, nextTick: callback => callback(),
    })
    try {
      await mail.mount()
      mail.selected.set(message)
      await mail.editDraft()
      await mail.send()
      if (lostAcknowledgement) {
        expect(mail.sendUncertain()).toBe(true)
        expect(mail.selected()?.uid).toBe(7)
        confirmationAvailable = true
        await mail.confirmPendingSend()
      }
      expect(mail.selected()).toBeNull()
      expect(mail.composing()).toBe(false)
      expect(mail.sendUncertain()).toBe(false)
      expect(mail.pendingSend()?.state).toBe('pending')
    }
    finally { mail.destroy(); globalThis.fetch = previous }
  })
}

test('a stale draft save clears the old account even while a read is in flight', async () => {
  const username = 'first@example.test'
  const previous = globalThis.fetch
  const navigation: string[] = []
  let finishContacts!: (response: Response) => void
  const pendingContacts = new Promise<Response>(resolve => { finishContacts = resolve })
  const requests: string[] = []
  globalThis.fetch = (async (input: RequestInfo | URL, options?: RequestInit) => {
    const path = String(input)
    requests.push(path)
    if (path === '/webmail/auth/me') return Response.json({ user: { username, email: username } })
    expect(new Headers(options?.headers).get('X-Webmail-Account')).toBe(encodeURIComponent(username))
    if (path === '/webmail/api/config') return Response.json({ undoSendSeconds: 10 })
    if (path.startsWith('/webmail/api/outbox?')) return Response.json({
      items: [], counts: { upcoming: 0, review: 0, history: 0 }, nextCursor: null, tracked: null, serverTime: 1,
    })
    if (path.startsWith('/webmail/api/messages?')) return Response.json({ items: [], threads: [], page: 1, total: 0 })
    if (path === '/webmail/api/address-book') return pendingContacts
    if (path === '/webmail/api/drafts') return Response.json({ error: 'account_changed' }, { status: 409 })
    return Response.json([])
  }) as typeof fetch
  const mail = useWebmail({
    composer: { current: null }, password: { current: null }, confirmation: { current: null },
    fileInput: { current: null }, selectAll: { current: null }, messageList: { current: null },
    messageReader: { current: null }, shortcutsDialog: { current: null }, collectionsDialog: { current: null },
    contactsDialog: { current: null }, navigate: path => { navigation.push(path) }, nextTick: callback => callback(),
  })
  try {
    await mail.mount()
    const read = mail.showContacts()
    await mail.compose()
    mail.subject.set('The previous account’s draft')
    await mail.saveDraft()
    finishContacts(Response.json({ book: 'contacts', books: ['contacts'], cards: [] }))
    await read
    expect(navigation).toEqual(['/login'])
    expect(mail.user()).toBeNull()
    expect(mail.subject()).toBe('')
    expect(mail.addressBook()).toBeNull()
    const count = requests.length
    await mail.showContacts()
    expect(requests).toHaveLength(count)
  }
  finally { mail.destroy(); globalThis.fetch = previous }
})

test('an older Outbox response cannot overwrite the selected view', async () => {
  const previous = globalThis.fetch
  const username = 'owned@example.test'
  let finishUpcoming!: (response: Response) => void
  const pendingUpcoming = new Promise<Response>(resolve => { finishUpcoming = resolve })
  const page = (items: unknown[] = []) => ({
    items, counts: { upcoming: 125, review: 1, history: 0 }, nextCursor: null, tracked: null, serverTime: 1,
  })
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const path = String(input)
    if (path === '/webmail/auth/me') return Response.json({ user: { username, email: username } })
    if (path === '/webmail/api/config') return Response.json({ undoSendSeconds: 10 })
    if (path === '/webmail/api/outbox?view=upcoming') return pendingUpcoming
    if (path === '/webmail/api/outbox?view=review') return Response.json(page([{ id: 'failed', state: 'failed' }]))
    if (path === '/webmail/api/outbox?view=overview') return Response.json(page())
    if (path.startsWith('/webmail/api/messages?')) return Response.json({ items: [], threads: [], page: 1, total: 0 })
    return Response.json([])
  }) as typeof fetch
  const mail = useWebmail({
    composer: { current: null }, password: { current: null }, confirmation: { current: null },
    fileInput: { current: null }, selectAll: { current: null }, messageList: { current: null },
    messageReader: { current: null }, shortcutsDialog: { current: null }, collectionsDialog: { current: null },
    contactsDialog: { current: null }, navigate: () => {}, nextTick: callback => callback(),
  })
  try {
    await mail.mount()
    const upcoming = mail.showOutbox()
    await mail.selectOutboxView('review')
    finishUpcoming(Response.json(page([{ id: 'scheduled', state: 'pending' }])))
    await upcoming
    expect(mail.outboxSection()).toBe('review')
    expect(mail.outbox().map(item => item.id)).toEqual(['failed'])
    expect(mail.outboxCount()).toBe(126)
    expect(mail.outboxLoading()).toBe(false)
  }
  finally { mail.destroy(); globalThis.fetch = previous }
})

const quietPorts = {
  composer: { current: null }, password: { current: null }, confirmation: { current: null },
  fileInput: { current: null }, selectAll: { current: null }, messageList: { current: null },
  messageReader: { current: null }, shortcutsDialog: { current: null }, collectionsDialog: { current: null },
  contactsDialog: { current: null }, navigate: () => {}, nextTick: (callback: () => void) => callback(),
}

function received(uid: number, from: string): MessageDetail {
  return { uid, folder: 'INBOX', from, to: 'owned@example.test', cc: '', bcc: '', reply_to: '', subject: `From ${from}`, date: 'Tue, 29 Dec 2026 10:00:00 +0000', snippet: '', text: `Text ${uid}`, html: '', size: 32, flags: { seen: true, answered: false, flagged: false, draft: false, deleted: false }, has_attachments: false, attachments: [], message_id: `<${uid}@example.test>`, in_reply_to: '', references: '', timestamp: uid, matches_filters: true }
}

test('Undo Send works while the lists are still refreshing, and Discard waits for an unconfirmed send', async () => {
  const previous = globalThis.fetch
  const username = 'owned@example.test'
  let queued: OutboxItem | null = null
  let cancelled = 0
  let trashed = 0
  let lose = false
  let release!: () => void
  const held = new Promise<void>(resolve => { release = resolve })
  globalThis.fetch = (async (input: RequestInfo | URL, options?: RequestInit) => {
    const path = String(input)
    if (path === '/webmail/auth/me') return Response.json({ user: { username, email: username } })
    if (path === '/webmail/api/config') return Response.json({ undoSendSeconds: 10, maxCount: 2 })
    if (path === '/webmail/api/drafts') return Response.json({ uid: 7, draftId: 'abcdefghijklmnop', revision: 1 })
    if (path.startsWith('/webmail/api/drafts?')) return Response.json({ message: 'Gone' }, { status: 404 })
    if (path === '/webmail/api/bulk') { trashed += 1; return Response.json({ ok: true, results: [{ ok: true }], undoId: null, expiresAt: null }) }
    if (path === '/webmail/api/compose') {
      if (lose) throw new TypeError('Connection lost')
      const message = JSON.parse(String(options?.body)) as ComposePayload
      queued = { id: message.sendId!, state: 'pending', dueAt: Math.floor(Date.now() / 1000) + 10, serverTime: Math.floor(Date.now() / 1000), message, result: null, error: null }
      return Response.json(queued)
    }
    if (path.startsWith('/webmail/api/outbox/')) {
      if (lose) return Response.json({ message: 'Unavailable' }, { status: 503 })
      if (options?.method === 'DELETE') cancelled += 1
      return Response.json(queued)
    }
    if (path.startsWith('/webmail/api/outbox?')) {
      if (queued && !cancelled) await held
      return Response.json({ items: [], counts: { upcoming: 0, review: 0, history: 0 }, nextCursor: null, tracked: null, serverTime: 1 })
    }
    if (path.startsWith('/webmail/api/messages?')) return Response.json({ items: [], threads: [], page: 1, total: 0 })
    return Response.json([])
  }) as typeof fetch
  const mail = useWebmail(quietPorts)
  try {
    await mail.mount()
    await mail.compose()
    mail.toInput.set('friend@example.test')
    mail.subject.set('Hello')
    const sending = mail.send()
    for (let i = 0; i < 200 && !mail.pendingSend(); i++) await Bun.sleep(5)
    expect(mail.pendingSend()?.state).toBe('pending')
    await mail.cancelSend()
    expect(cancelled).toBe(1)
    release()
    await sending

    lose = true
    await mail.send()
    expect(mail.sendUncertain()).toBe(true)
    mail.showConfirmation('discard')
    await mail.confirmAction()
    expect(trashed).toBe(0)
    expect(mail.composing()).toBe(true)
    expect(mail.composeError()).toContain('Check whether this message was sent')
  }
  finally { release(); mail.destroy(); globalThis.fetch = previous }
})

test('a reply goes to the message on screen, never to one that is still opening', async () => {
  const previous = globalThis.fetch
  const username = 'owned@example.test'
  let release!: () => void
  const held = new Promise<void>(resolve => { release = resolve })
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const path = String(input)
    if (path === '/webmail/auth/me') return Response.json({ user: { username, email: username } })
    if (path === '/webmail/api/config') return Response.json({ undoSendSeconds: 10 })
    if (path.startsWith('/webmail/api/messages/2')) { await held; return Response.json(received(2, 'second@example.test')) }
    if (path.startsWith('/webmail/api/messages?')) return Response.json({ items: [], threads: [], page: 1, total: 0 })
    return Response.json([])
  }) as typeof fetch
  const mail = useWebmail(quietPorts)
  try {
    await mail.mount()
    mail.selected.set(received(1, 'first@example.test'))
    const opening = mail.openListMessage(received(2, 'second@example.test'))
    await mail.compose('reply')
    expect(mail.composing()).toBe(false)
    release()
    await opening
    await mail.compose('reply')
    expect(mail.toRecipients().map(item => item.address)).toEqual(['second@example.test'])
    expect(mail.body()).toContain('> Text 2')
  }
  finally { release(); mail.destroy(); globalThis.fetch = previous }
})

import { getAgentBaseUrl } from './desktop-sync'
import type {
  MailAccount,
  MailAccountsSnapshot,
  MailAddressBookResponse,
  MailAttentionStatus,
  MailAttentionView,
  MailBulkAction,
  MailBulkResult,
  MailCalendarEvent,
  MailComposeDraft,
  MailContact,
  MailDesktopSettings,
  MailDraftDocument,
  MailFolder,
  MailInboxRule,
  MailInboxRulesResponse,
  MailMessageDetail,
  MailMessagePage,
  MailMessageRef,
  MailMessageSummary,
  MailOutboxPage,
  MailSenderReviewItem,
  MailSenderReviewPage,
  MailSenderReviewStatus,
  ParsedSender,
} from './mail-types'

export const DEFAULT_MAIL_URL = 'https://mail.stacksjs.com'

const AVATAR_PALETTE = [
  '#2563eb',
  '#7c3aed',
  '#0d9488',
  '#d97706',
  '#db2777',
  '#059669',
  '#4f46e5',
  '#dc2626',
] as const

export class MailClientError extends Error {
  constructor(message: string, readonly status: number, readonly code: string) {
    super(message)
  }
}

export function readEventText(event: unknown): string {
  if (typeof event === 'string')
    return event
  if (event && typeof event === 'object') {
    const e = event as Record<string, any>
    if (typeof e.value === 'string')
      return e.value
    if (typeof e.text === 'string')
      return e.text
    if (typeof e.target?.value === 'string')
      return e.target.value
    if (typeof e.detail?.value === 'string')
      return e.detail.value
  }
  return ''
}

function apiUrl(path: string): string {
  const base = getAgentBaseUrl()
  return base ? `${base}${path}` : path
}

async function requestJson<T>(path: string, init: RequestInit = {}, fetcher: typeof fetch = fetch): Promise<T> {
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  if (init.body && typeof init.body === 'string' && !headers.has('Content-Type'))
    headers.set('Content-Type', 'application/json')

  const res = await fetcher(apiUrl(path), {
    ...init,
    headers,
    cache: 'no-store',
  })
  const data = await res.json().catch(() => ({})) as Record<string, unknown>
  if (!res.ok) {
    throw new MailClientError(
      String(data.message || 'The mail request failed. Please try again.'),
      res.status,
      String(data.error || data.code || 'request_failed'),
    )
  }
  return data as T
}

export async function fetchAccountsSnapshot(fetcher?: typeof fetch): Promise<MailAccountsSnapshot> {
  return requestJson<MailAccountsSnapshot>('/__desktop/accounts', { method: 'GET' }, fetcher)
}

export interface SignInResult extends MailAccountsSnapshot {
  ok: boolean
  account?: MailAccount
  passwordChanged?: boolean
  message?: string
}

export async function signInAccount(
  input: {
    serverUrl: string
    username: string
    password: string
    factor?: string
    newPassword?: string
    name?: string
  },
  fetcher?: typeof fetch,
): Promise<SignInResult> {
  return requestJson<SignInResult>('/__desktop/accounts/sign-in', {
    method: 'POST',
    body: JSON.stringify(input),
  }, fetcher)
}

export async function selectMailAccount(id: string, fetcher?: typeof fetch): Promise<MailAccountsSnapshot> {
  return requestJson<MailAccountsSnapshot>('/__desktop/accounts/select', {
    method: 'POST',
    body: JSON.stringify({ id }),
  }, fetcher)
}

export async function removeMailAccount(id: string, fetcher?: typeof fetch): Promise<MailAccountsSnapshot> {
  return requestJson<MailAccountsSnapshot>('/__desktop/accounts/remove', {
    method: 'POST',
    body: JSON.stringify({ id }),
  }, fetcher)
}

export async function updateMailProfile(
  patch: { id: string, name?: string, signature?: string, color?: string },
  fetcher?: typeof fetch,
): Promise<MailAccountsSnapshot> {
  return requestJson<MailAccountsSnapshot>('/__desktop/accounts/profile', {
    method: 'PUT',
    body: JSON.stringify(patch),
  }, fetcher)
}

export async function verifyMailAccount(
  id?: string,
  fetcher?: typeof fetch,
): Promise<{ ok: boolean, authenticated: boolean, latencyMs?: number, serverUrl?: string, message?: string }> {
  return requestJson('/__desktop/accounts/verify', {
    method: 'POST',
    body: JSON.stringify(id ? { id } : {}),
  }, fetcher)
}

export async function updateDesktopSettings(
  patch: Partial<MailDesktopSettings>,
  fetcher?: typeof fetch,
): Promise<MailAccountsSnapshot> {
  return requestJson<MailAccountsSnapshot>('/__desktop/settings', {
    method: 'PUT',
    body: JSON.stringify(patch),
  }, fetcher)
}

export async function fetchFolders(fetcher?: typeof fetch): Promise<MailFolder[]> {
  return requestJson<MailFolder[]>('/__desktop/mail/api/folders', { method: 'GET' }, fetcher)
}

export async function fetchMessages(
  options: {
    folder?: string
    page?: number
    perPage?: number
    q?: string
    unread?: boolean
    flagged?: boolean
    attachments?: boolean
    attention?: MailAttentionView | ''
    conversations?: boolean
  } = {},
  fetcher?: typeof fetch,
): Promise<MailMessagePage> {
  const params = new URLSearchParams()
  params.set('folder', options.folder || 'INBOX')
  params.set('page', String(options.page || 1))
  params.set('per_page', String(options.perPage || 50))
  if (options.q?.trim())
    params.set('q', options.q.trim())
  if (options.unread)
    params.set('unread', 'true')
  if (options.flagged)
    params.set('flagged', 'true')
  if (options.attachments)
    params.set('attachments', 'true')
  if (options.attention)
    params.set('attention', options.attention)
  if (options.conversations)
    params.set('conversations', 'true')
  return requestJson<MailMessagePage>(`/__desktop/mail/api/messages?${params.toString()}`, { method: 'GET' }, fetcher)
}

export async function fetchMessageDetail(ref: MailMessageRef, fetcher?: typeof fetch): Promise<MailMessageDetail> {
  const path = ref.reference
    ? `/__desktop/mail/api/messages/ref/${encodeURIComponent(ref.reference)}`
    : `/__desktop/mail/api/messages/${ref.uid}?folder=${encodeURIComponent(ref.folder)}`
  return requestJson<MailMessageDetail>(path, { method: 'GET' }, fetcher)
}

export async function performBulkAction(
  action: MailBulkAction,
  messages: MailMessageRef[],
  destination?: string,
  fetcher?: typeof fetch,
): Promise<MailBulkResult> {
  return requestJson<MailBulkResult>('/__desktop/mail/api/bulk', {
    method: 'POST',
    body: JSON.stringify({
      action,
      messages: messages.map(m => ({
        uid: m.uid,
        folder: m.folder,
        ...(m.reference ? { reference: m.reference } : {}),
        ...(m.revision ? { revision: m.revision } : {}),
      })),
      ...(destination ? { folder: destination } : {}),
    }),
  }, fetcher)
}

export async function undoBulkAction(undoId: string, fetcher?: typeof fetch): Promise<{ ok: boolean }> {
  return requestJson<{ ok: boolean }>(`/__desktop/mail/api/undo/${encodeURIComponent(undoId)}`, {
    method: 'POST',
    body: '{}',
  }, fetcher)
}

export type MailAttentionKind = 'follow_up' | 'saved' | 'muted' | 'snoozed' | 'reminders'

/** Turn one attention mark on or off. Snoozing needs a deadline in Unix seconds. */
export async function updateMessageAttention(
  ref: MailMessageRef,
  change: { kind: MailAttentionKind, enabled: boolean, deadline?: number },
  fetcher?: typeof fetch,
): Promise<MailAttentionStatus> {
  if (!ref.reference || !ref.revision)
    throw new MailClientError('Refresh the message list and try again.', 409, 'message_changed')
  return requestJson<MailAttentionStatus>('/__desktop/mail/api/attention', {
    method: 'PUT',
    headers: { 'If-Match': ref.revision },
    body: JSON.stringify({ reference: ref.reference, kind: change.kind, enabled: change.enabled, deadline: change.deadline ?? 0 }),
  }, fetcher)
}

function draftRequest(draft: MailComposeDraft, text = draft.body): Record<string, unknown> {
  // Keep what a saved draft holds beyond the fields shown here: attachments,
  // sender, shared reply. Its formatted copy only matches unedited text.
  return {
    ...draft.saved,
    to: parseRecipientList(draft.to),
    cc: parseRecipientList(draft.cc),
    bcc: parseRecipientList(draft.bcc),
    recipientLabels: undefined,
    text,
    html: draft.saved && draft.saved.text === text ? draft.saved.html : '',
    inReplyTo: draft.inReplyTo,
    references: draft.references,
    draftUid: draft.draftUid,
    draftId: draft.draftId,
    draftRevision: draft.draftRevision,
    attachments: draft.saved?.attachments ?? [],
    replyContext: draft.replyContext,
  }
}

/** Split a recipient field, leaving commas inside quoted names alone. */
function recipientEntries(input: string): string[] {
  const entries: string[] = []
  let start = 0
  for (let i = 0; i < input.length; i++) {
    if (input[i] === '"')
      i = Math.max(i, input.indexOf('"', i + 1))
    else if (',;\n'.includes(input[i]!)) {
      entries.push(input.slice(start, i).trim())
      start = i + 1
    }
  }
  entries.push(input.slice(start).trim())
  return entries
}

function unfinishedRecipients(input: string): string {
  return recipientEntries(input).filter(part => part && !part.includes('@')).join(', ')
}

/** Whether closing the composer would lose something typed since `before`. */
export function draftChanged(draft: MailComposeDraft, before: MailComposeDraft): boolean {
  return (['to', 'cc', 'bcc', 'subject', 'body'] as const).some(field => draft[field] !== before[field])
}

export async function openMailDraft(message: MailMessageDetail, fetcher?: typeof fetch): Promise<MailComposeDraft> {
  const empty = createEmptyDraft()
  let document: MailDraftDocument
  try {
    document = await requestJson<MailDraftDocument>(`/__desktop/mail/api/drafts?uid=${message.uid}`, { method: 'GET' }, fetcher)
  }
  catch (err) {
    if (!(err instanceof MailClientError) || err.status !== 404)
      throw err
    // Written by another mail app, so the server only has the message itself.
    if (message.attachments?.length)
      throw new MailClientError('This draft has attachments from another mail app. Open it in webmail to keep them.', 409, 'draft_attachments')
    return {
      ...empty,
      to: message.to || '',
      cc: message.cc || '',
      bcc: message.bcc || '',
      subject: message.subject || '',
      body: message.text || message.html ? extractReadableBody(message) : '',
      inReplyTo: message.in_reply_to || '',
      references: message.references || '',
      draftUid: message.uid,
    }
  }
  if (document.state !== 'saved')
    throw new MailClientError('This draft is already queued for sending. Cancel it in the Outbox before editing.', 409, 'draft_queued')
  const saved = document.message
  const field = (name: 'to' | 'cc' | 'bcc') => [...saved[name], saved.recipientInputs?.[name] ?? ''].filter(Boolean).join(', ')
  return {
    ...empty,
    to: field('to'),
    cc: field('cc'),
    bcc: field('bcc'),
    subject: saved.subject,
    body: saved.text,
    inReplyTo: saved.inReplyTo,
    references: saved.references,
    draftUid: document.uid,
    draftId: document.draftId,
    draftRevision: document.revision,
    replyContext: saved.replyContext,
    saved,
  }
}

/** One per message. Repeating a send with the same id cannot send it twice. */
export function newSendId(): string {
  return crypto.randomUUID()
}

/** Only a definite refusal ends a send; after anything else it may be queued. */
export function sendWasRefused(err: unknown): boolean {
  return err instanceof MailClientError && err.status < 500
}

export async function sendMailMessage(
  draft: MailComposeDraft,
  options: { sendId: string, delaySeconds?: number, signature?: string },
  fetcher?: typeof fetch,
): Promise<{ id?: string, state?: string, message_id?: string }> {
  const unfinished = [draft.to, draft.cc, draft.bcc].map(unfinishedRecipients).filter(Boolean).join(', ')
  if (unfinished)
    throw new MailClientError(`Check this email address: ${unfinished}`, 400, 'invalid_recipient')
  if (![draft.to, draft.cc, draft.bcc].some(field => parseRecipientList(field).length > 0))
    throw new MailClientError('Add at least one recipient before sending.', 400, 'missing_recipients')

  const sig = options.signature?.trim()
  const fullText = sig && !draft.body.includes(sig)
    ? `${draft.body.trimEnd()}\n\n--\n${sig}`
    : draft.body

  return requestJson('/__desktop/mail/api/compose', {
    method: 'POST',
    body: JSON.stringify({
      ...draftRequest(draft, fullText),
      subject: draft.subject.trim() || '(no subject)',
      saveToken: '',
      recipientInputs: { to: '', cc: '', bcc: '' },
      sendId: options.sendId,
      scheduleAt: undefined,
      delaySeconds: options.delaySeconds ?? 0,
    }),
  }, fetcher)
}

export async function saveMailDraft(
  draft: MailComposeDraft,
  fetcher?: typeof fetch,
): Promise<{ ok: boolean, uid: number, draftId: string, revision: number }> {
  return requestJson('/__desktop/mail/api/drafts', {
    method: 'POST',
    body: JSON.stringify({
      ...draftRequest(draft),
      subject: draft.subject,
      saveToken: `draft-${Date.now()}`,
      recipientInputs: { to: unfinishedRecipients(draft.to), cc: unfinishedRecipients(draft.cc), bcc: unfinishedRecipients(draft.bcc) },
    }),
  }, fetcher)
}

export async function fetchOutbox(view: 'upcoming' | 'review' | 'history' = 'upcoming', fetcher?: typeof fetch): Promise<MailOutboxPage> {
  return requestJson<MailOutboxPage>(`/__desktop/mail/api/outbox?view=${encodeURIComponent(view)}`, { method: 'GET' }, fetcher)
}

export async function cancelOutboxMessage(id: string, fetcher?: typeof fetch): Promise<{ ok?: boolean }> {
  return requestJson(`/__desktop/mail/api/outbox/${encodeURIComponent(id)}`, { method: 'DELETE' }, fetcher)
}

export async function fetchSenderReviewStatus(fetcher?: typeof fetch): Promise<MailSenderReviewStatus> {
  return requestJson<MailSenderReviewStatus>('/__desktop/mail/api/sender-review/status', { method: 'GET' }, fetcher)
}

export async function fetchSenderReview(view: 'pending' | 'declined' | 'decisions' = 'pending', fetcher?: typeof fetch): Promise<MailSenderReviewPage> {
  return requestJson<MailSenderReviewPage>(`/__desktop/mail/api/sender-review?view=${encodeURIComponent(view)}&page=1`, { method: 'GET' }, fetcher)
}

export async function decideSenderReview(
  item: Pick<MailSenderReviewItem, 'reference' | 'revision' | 'verified' | 'rule_revision'>,
  action: 'allow' | 'decline' | 'recover',
  fetcher?: typeof fetch,
): Promise<MailSenderReviewStatus> {
  return requestJson('/__desktop/mail/api/sender-review/decision', {
    method: 'POST',
    headers: { 'If-Match': item.revision },
    body: JSON.stringify({
      action,
      reference: item.reference,
      // An unverified address could be anyone, so that only covers the message.
      apply_to_sender: item.verified && action !== 'recover',
      rule_revision: item.rule_revision,
    }),
  }, fetcher)
}

export async function fetchInboxRules(fetcher?: typeof fetch): Promise<MailInboxRulesResponse> {
  return requestJson<MailInboxRulesResponse>('/__desktop/mail/api/rules', { method: 'GET' }, fetcher)
}

export async function saveInboxRules(
  revision: number,
  rules: MailInboxRule[],
  fetcher?: typeof fetch,
): Promise<MailInboxRulesResponse> {
  return requestJson<MailInboxRulesResponse>('/__desktop/mail/api/rules', {
    method: 'PUT',
    body: JSON.stringify({ revision, rules }),
  }, fetcher)
}

export async function fetchContacts(query = '', fetcher?: typeof fetch): Promise<MailContact[]> {
  const qs = query.trim() ? `?q=${encodeURIComponent(query.trim())}` : ''
  return requestJson<MailContact[]>(`/__desktop/mail/api/contacts${qs}`, { method: 'GET' }, fetcher)
}

export async function fetchAddressBook(fetcher?: typeof fetch): Promise<MailAddressBookResponse> {
  return requestJson<MailAddressBookResponse>('/__desktop/mail/api/address-book', { method: 'GET' }, fetcher)
}

export async function createAddressBookContact(
  input: { name: string, email: string, note?: string, book?: string },
  fetcher?: typeof fetch,
): Promise<unknown> {
  const book = input.book ? `?book=${encodeURIComponent(input.book)}` : ''
  return requestJson(`/__desktop/mail/api/address-book${book}`, {
    method: 'POST',
    body: JSON.stringify({
      kind: 'contact',
      name: input.name.trim(),
      emails: [input.email.trim()],
      note: input.note?.trim() || '',
    }),
  }, fetcher)
}

export async function fetchUpcomingCalendarEvents(fetcher?: typeof fetch): Promise<MailCalendarEvent[]> {
  try {
    const start = Math.floor(Date.now() / 1000)
    const end = start + 7 * 86_400
    const data = await requestJson<{ events?: MailCalendarEvent[] }>(
      `/__desktop/mail/api/calendar-events?start=${start}&end=${end}`,
      { method: 'GET' },
      fetcher,
    )
    return Array.isArray(data.events) ? data.events : []
  }
  catch {
    return []
  }
}

export async function openMailAttachment(
  input: { uid: number, folder: string, index: number, filename: string, reference?: string | null },
  fetcher?: typeof fetch,
): Promise<{ ok: boolean, path: string, filename: string, size: number }> {
  return requestJson('/__desktop/attachments/open', {
    method: 'POST',
    body: JSON.stringify(input),
  }, fetcher)
}

export function parseRecipientList(input: string): string[] {
  const raw = recipientEntries(String(input || '')).filter(Boolean)
  const seen = new Set<string>()
  const out: string[] = []
  for (const entry of raw) {
    const angleMatch = entry.match(/<([^<>]+@[^<>]+)>/)
    const addr = (angleMatch?.[1] || entry).trim()
    const key = addr.toLowerCase()
    if (addr.includes('@') && !seen.has(key)) {
      seen.add(key)
      out.push(addr)
    }
  }
  return out
}

export function parseSenderDisplay(rawFrom: string): ParsedSender {
  const value = String(rawFrom || '').trim()
  let name = ''
  let address = ''

  const angleMatch = value.match(/^(.*?)<([^<>]+)>$/)
  if (angleMatch) {
    name = angleMatch[1]!.replace(/^["'\s]+|["'\s]+$/g, '')
    address = angleMatch[2]!.trim()
  }
  else if (value.includes('@')) {
    address = value
    name = value.split('@')[0] || value
  }
  else {
    name = value || 'Unknown Sender'
    address = ''
  }

  if (!name)
    name = address || 'Unknown Sender'

  const words = name.replace(/[^a-zA-Z0-9\s]/g, ' ').trim().split(/\s+/).filter(Boolean)
  const initials = words.length >= 2
    ? `${words[0]![0]}${words[words.length - 1]![0]}`.toUpperCase()
    : (words[0]?.slice(0, 2) || '?').toUpperCase()

  const seed = (address || name).toLowerCase()
  let hash = 0
  for (let i = 0; i < seed.length; i++)
    hash = ((hash << 5) - hash + seed.charCodeAt(i)) | 0
  const color = AVATAR_PALETTE[Math.abs(hash) % AVATAR_PALETTE.length]!

  return { name, address, initials, color }
}

export function htmlToReadableText(html: string): string {
  if (!html)
    return ''
  let text = html
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<head[\s\S]*?<\/head>/gi, '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|h[1-6]|li|tr|blockquote|section|article)>/gi, '\n')
    .replace(/<li[^>]*>/gi, '• ')
    .replace(/<hr[^>]*>/gi, '\n────────────────────────\n')
    .replace(/<[^>]+>/g, '')

  text = text
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, '\'')
    .replace(/&#(\d+);/g, (_m, code) => {
      const n = Number(code)
      return Number.isFinite(n) && n > 0 && n < 0x10FFFF ? String.fromCodePoint(n) : ''
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex) => {
      const n = Number.parseInt(hex, 16)
      return Number.isFinite(n) && n > 0 && n < 0x10FFFF ? String.fromCodePoint(n) : ''
    })

  return text
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
}

export function extractReadableBody(detail: Pick<MailMessageDetail, 'text' | 'html' | 'snippet'>): string {
  const plain = String(detail.text || '').trim()
  if (plain)
    return plain
  const fromHtml = htmlToReadableText(detail.html || '')
  if (fromHtml)
    return fromHtml
  return String(detail.snippet || '').trim() || '(Empty message)'
}

export function createEmptyDraft(): MailComposeDraft {
  return {
    mode: 'new',
    to: '',
    cc: '',
    bcc: '',
    subject: '',
    body: '',
    inReplyTo: '',
    references: '',
    draftUid: null,
    draftId: null,
    draftRevision: 0,
    replyContext: null,
  }
}

export function buildReplyDraft(
  detail: MailMessageDetail,
  mode: 'reply' | 'replyAll' | 'forward',
  myEmail = '',
): MailComposeDraft {
  const replyTarget = detail.reply_to?.trim() || detail.from
  const myLower = myEmail.trim().toLowerCase()
  const baseSubject = (detail.subject || '').trim()
  const cleanBody = extractReadableBody(detail)
  const quoted = cleanBody
    .split('\n')
    .map(line => `> ${line}`)
    .join('\n')

  if (mode === 'forward') {
    const fwdSubject = /^fwd?:/i.test(baseSubject) ? baseSubject : `Fwd: ${baseSubject || '(no subject)'}`
    return {
      mode: 'forward',
      to: '',
      cc: '',
      bcc: '',
      subject: fwdSubject,
      body: `\n\n---------- Forwarded message ----------\nFrom: ${detail.from}\nDate: ${detail.date}\nSubject: ${detail.subject}\nTo: ${detail.to}\n\n${cleanBody}`,
      inReplyTo: '',
      references: '',
      draftUid: null,
      draftId: null,
      draftRevision: 0,
      replyContext: null,
    }
  }

  const reSubject = /^re:/i.test(baseSubject) ? baseSubject : `Re: ${baseSubject || '(no subject)'}`
  const toList = parseRecipientList(replyTarget)
  let ccList: string[] = []
  if (mode === 'replyAll') {
    const others = [...parseRecipientList(detail.to), ...parseRecipientList(detail.cc)]
    const toSet = new Set(toList.map(a => a.toLowerCase()))
    ccList = others.filter((addr) => {
      const lower = addr.toLowerCase()
      return lower !== myLower && !toSet.has(lower)
    })
  }

  const refs = [detail.references?.trim(), detail.message_id?.trim()].filter(Boolean).join(' ')
  return {
    mode,
    to: toList.join(', '),
    cc: ccList.join(', '),
    bcc: '',
    subject: reSubject,
    body: `\n\nOn ${detail.date}, ${detail.from} wrote:\n${quoted}`,
    inReplyTo: detail.message_id || '',
    references: refs,
    draftUid: null,
    draftId: null,
    draftRevision: 0,
    replyContext: {
      uid: detail.uid,
      folder: detail.folder,
      reference: detail.reference ?? null,
      revision: detail.revision ?? null,
    },
  }
}

export function formatRelativeDate(input: string | number | null | undefined, nowMs = Date.now()): string {
  if (!input)
    return ''
  const ts = typeof input === 'number'
    ? (input < 10_000_000_000 ? input * 1000 : input)
    : Date.parse(input)
  if (!Number.isFinite(ts))
    return String(input)

  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000))
  if (diffSec < 60)
    return 'Just now'
  if (diffSec < 3600)
    return `${Math.floor(diffSec / 60)}m`
  if (diffSec < 86400)
    return `${Math.floor(diffSec / 3600)}h`
  if (diffSec < 172800)
    return 'Yesterday'
  const date = new Date(ts)
  const sameYear = date.getFullYear() === new Date(nowMs).getFullYear()
  return date.toLocaleDateString('en-US', sameYear
    ? { month: 'short', day: 'numeric' }
    : { month: 'short', day: 'numeric', year: 'numeric' })
}

/** When a coming event starts, such as "Today 3:00 PM" or "Fri, Jan 1". */
export function formatEventStart(event: Pick<MailCalendarEvent, 'start' | 'all_day'>, nowMs = Date.now()): string {
  const start = new Date(event.start * 1000)
  // All-day events are stored as midnight UTC of their date.
  const zone = event.all_day ? { timeZone: 'UTC' } : {}
  const key = (date: Date, options = {}) => date.toLocaleDateString('en-US', options)
  const day = key(start, zone) === key(new Date(nowMs))
    ? 'Today'
    : key(start, zone) === key(new Date(nowMs + 86_400_000))
      ? 'Tomorrow'
      : start.toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric', ...zone })
  return event.all_day ? day : `${day} ${start.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' })}`
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0)
    return '0 B'
  if (bytes < 1024)
    return `${bytes} B`
  if (bytes < 1024 * 1024)
    return `${(bytes / 1024).toFixed(bytes < 10240 ? 1 : 0)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

export function formatCount(value: number): string {
  if (!Number.isFinite(value) || value <= 0)
    return '0'
  if (value >= 1000)
    return `${(value / 1000).toFixed(value >= 10000 ? 0 : 1)}k`
  return String(Math.round(value))
}

export function computeInboxHealthScore(input: {
  unread: number
  pendingScreener: number
  flagged: number
}): { score: number, label: string, ringColor: string } {
  const penalty = Math.min(60, input.unread * 3)
    + Math.min(25, input.pendingScreener * 5)
    + Math.min(15, input.flagged * 2)
  const score = Math.max(0, Math.min(100, 100 - penalty))
  if (input.unread === 0 && input.pendingScreener === 0)
    return { score: 100, label: 'INBOX ZERO', ringColor: '#34d399' }
  if (score >= 80)
    return { score, label: 'CALM INBOX', ringColor: '#60a5fa' }
  if (score >= 50)
    return { score, label: 'ACTIVE TRIAGE', ringColor: '#fbbf24' }
  return { score, label: 'NEEDS FOCUS', ringColor: '#f87171' }
}

export function filterAndSortMessages(
  list: MailMessageSummary[],
  options: {
    query?: string
    filter?: 'all' | 'unread' | 'flagged' | 'attachments'
    sort?: 'newest' | 'oldest' | 'unreadFirst'
  },
): MailMessageSummary[] {
  const q = (options.query || '').trim().toLowerCase()
  const filtered = list.filter((msg) => {
    if (options.filter === 'unread' && msg.flags?.seen)
      return false
    if (options.filter === 'flagged' && !msg.flags?.flagged)
      return false
    if (options.filter === 'attachments' && !msg.has_attachments)
      return false
    if (q) {
      const hay = `${msg.subject} ${msg.from} ${msg.to} ${msg.snippet}`.toLowerCase()
      if (!hay.includes(q))
        return false
    }
    return true
  })

  return [...filtered].sort((a, b) => {
    if (options.sort === 'oldest')
      return (a.timestamp || 0) - (b.timestamp || 0)
    if (options.sort === 'unreadFirst') {
      const aUnread = a.flags?.seen ? 0 : 1
      const bUnread = b.flags?.seen ? 0 : 1
      if (aUnread !== bUnread)
        return bUnread - aUnread
    }
    return (b.timestamp || 0) - (a.timestamp || 0)
  })
}

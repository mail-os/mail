export interface MailAccount {
  id: string
  name: string
  email: string
  username: string
  serverUrl: string
  signature: string
  color: string
  canManageMailboxes: boolean
  hasSession: boolean
  connectedAt: string
  updatedAt: string
}

export interface MailDesktopSettings {
  refreshIntervalSec: number
  markReadOnOpen: boolean
  undoSendSeconds: number
  defaultSignature: string
  compactDensity: boolean
}

export interface MailAccountsSnapshot {
  accounts: MailAccount[]
  activeAccountId: string
  settings: MailDesktopSettings
  agentAvailable: boolean
}

export interface MailFlags {
  seen: boolean
  answered: boolean
  flagged: boolean
  draft: boolean
  deleted: boolean
}

export interface MailMessageRef {
  uid: number
  folder: string
  reference?: string | null
  revision?: string | null
}

export interface MailMessageSummary extends MailMessageRef {
  from: string
  to: string
  subject: string
  date: string
  snippet: string
  flags: MailFlags
  has_attachments: boolean
  size: number
  message_id: string
  in_reply_to: string
  references: string
  timestamp: number
  matches_filters?: boolean
  attention_deadline?: number
  personal_subject?: string
}

export interface MailAttachment {
  filename: string
  content_type: string
  size: number
}

export interface MailAttentionStatus {
  follow_up: boolean
  saved: boolean
  muted: boolean
  snooze_until: number | null
  remind_at: number | null
}

export interface MailMessageDetail extends MailMessageSummary {
  cc: string
  bcc: string
  reply_to: string
  text: string
  html: string
  attachments: MailAttachment[]
  attention?: MailAttentionStatus
}

export interface MailConversation {
  id: string
  count: number
  unread: number
  matching: number
  latest: MailMessageSummary
  members: MailMessageSummary[]
}

export interface MailMessagePage {
  items: MailMessageSummary[]
  threads: MailConversation[]
  page: number
  total: number
  message_total: number
  conversations: boolean
}

export interface MailFolder {
  name: string
  unread: number
  total: number
}

export type MailAttentionView = 'follow_up' | 'saved' | 'snoozed' | 'muted' | 'reminders'
export type MailBulkAction = 'move' | 'trash' | 'read' | 'unread' | 'flag' | 'unflag' | 'purge' | 'junk' | 'not_junk'

export interface MailBulkResult {
  ok: boolean
  undoId: string | null
  expiresAt: number | null
}

export interface MailOutboxSummary {
  id: string
  state: string
  dueAt: number
  scheduled?: boolean
  message: {
    subject: string
    to: string[]
  }
  error: string | null
}

export interface MailOutboxPage {
  items: MailOutboxSummary[]
  counts: {
    upcoming: number
    review: number
    history: number
  }
  serverTime: number
}

export interface MailSenderReviewStatus {
  enabled: boolean
  onboarding_pending: boolean
  pending: number
}

export interface MailSenderReviewItem extends MailMessageRef {
  reference: string
  revision: string
  author: string
  verified: boolean
  envelope_from: string
  recipient: string
  from: string
  subject: string
  date: string
  rule_revision: number
}

export interface MailSenderReviewRule {
  author: string
  action: 'allow' | 'decline'
  forward: boolean
  revision: number
}

export interface MailSenderReviewPage {
  status: MailSenderReviewStatus
  items: MailSenderReviewItem[]
  rules: MailSenderReviewRule[]
  page: number
  has_more: boolean
}

export type MailRuleDestination = 'keep' | 'archive' | 'newsletters' | 'receipts'

export interface MailInboxRule {
  name: string
  enabled: boolean
  sender: string
  recipient: string
  subject: string
  destination: MailRuleDestination
  markRead: boolean
  flag: boolean
}

export interface MailInboxRulesResponse {
  revision: number
  rules: MailInboxRule[]
}

export interface MailContact {
  name: string
  address: string
}

export interface MailAddressBookCard {
  uid: string
  card_uid: string
  name: string
  note: string
  kind: 'contact' | 'group'
  emails: string[]
  members: string[]
  etag: string
}

export interface MailAddressBookResponse {
  books: string[]
  book: string
  cards: MailAddressBookCard[]
}

export interface MailCalendarEvent {
  uid: string
  summary: string
  /** Unix seconds. */
  start: number
  end: number | null
  location?: string | null
  all_day: boolean
}

export interface MailComposeDraft {
  mode: 'new' | 'reply' | 'replyAll' | 'forward'
  to: string
  cc: string
  bcc: string
  subject: string
  body: string
  inReplyTo: string
  references: string
  draftUid: number | null
  draftId: string | null
  draftRevision: number
  replyContext: MailMessageRef | null
  /** The saved draft this continues, including the parts this app cannot edit. */
  saved?: MailSavedDraft | null
}

export interface MailSavedDraft {
  to: string[]
  cc: string[]
  bcc: string[]
  subject: string
  text: string
  html: string
  inReplyTo: string
  references: string
  recipientInputs?: { to?: string, cc?: string, bcc?: string }
  attachments: Array<{ filename: string, contentType: string, uploadId?: string, size?: number }>
  replyContext: MailMessageRef | null
  [field: string]: unknown
}

export interface MailDraftDocument { draftId: string, revision: number, uid: number, state: string, message: MailSavedDraft }

export interface ParsedSender {
  name: string
  address: string
  initials: string
  color: string
}

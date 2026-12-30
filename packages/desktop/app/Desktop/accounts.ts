import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

export const DEFAULT_MAIL_SERVER_URL = 'https://mail.stacksjs.com'

export interface StoredMailAccount {
  id: string
  name: string
  email: string
  username: string
  serverUrl: string
  cookie: string
  signature: string
  color: string
  canManageMailboxes: boolean
  connectedAt: string
  updatedAt: string
}

export interface PublicMailAccount {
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

export interface AccountsFileState {
  activeAccountId: string | null
  accounts: StoredMailAccount[]
  settings: MailDesktopSettings
}

export interface AccountsSnapshot {
  accounts: PublicMailAccount[]
  activeAccountId: string
  settings: MailDesktopSettings
  agentAvailable: boolean
}

const ACCOUNT_COLORS = [
  '#3b82f6',
  '#8b5cf6',
  '#14b8a6',
  '#f59e0b',
  '#ec4899',
  '#10b981',
] as const

export const DEFAULT_SETTINGS: MailDesktopSettings = {
  refreshIntervalSec: 30,
  markReadOnOpen: true,
  undoSendSeconds: 5,
  defaultSignature: '',
  compactDensity: false,
}

export function defaultAccountsFilePath(): string {
  return join(homedir(), '.config', 'mail-os', 'desktop-accounts.json')
}

export function normalizeServerUrl(input: string): string {
  const trimmed = String(input || '').trim()
  const raw = trimmed || DEFAULT_MAIL_SERVER_URL
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`
  const parsed = new URL(withScheme)
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)
  if (parsed.protocol !== 'https:' && !(loopback && parsed.protocol === 'http:'))
    throw new Error('Mail server URL must use HTTPS (or HTTP for localhost).')
  if (parsed.username || parsed.password)
    throw new Error('Mail server URL must not include embedded credentials.')
  return parsed.origin
}

export function makeAccountId(serverUrl: string, username: string): string {
  const host = new URL(serverUrl).host.toLowerCase()
  const user = username.trim().toLowerCase()
  return `${user}@${host}`
}

export function pickAccountColor(seed: string): string {
  let hash = 0
  for (let i = 0; i < seed.length; i++)
    hash = ((hash << 5) - hash + seed.charCodeAt(i)) | 0
  return ACCOUNT_COLORS[Math.abs(hash) % ACCOUNT_COLORS.length]!
}

export function sanitizeAccountForClient(account: StoredMailAccount): PublicMailAccount {
  return {
    id: account.id,
    name: account.name,
    email: account.email,
    username: account.username,
    serverUrl: account.serverUrl,
    signature: account.signature,
    color: account.color,
    canManageMailboxes: account.canManageMailboxes,
    hasSession: Boolean(account.cookie && account.cookie.trim().length > 0),
    connectedAt: account.connectedAt,
    updatedAt: account.updatedAt,
  }
}

export function extractSessionCookies(headers: Headers): string {
  const rawCookies: string[] = []
  const getSetCookie = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie
  if (typeof getSetCookie === 'function') {
    for (const item of getSetCookie.call(headers))
      rawCookies.push(item)
  }
  else {
    const single = headers.get('set-cookie')
    if (single)
      rawCookies.push(single)
  }

  const pairs = new Map<string, string>()
  for (const header of rawCookies) {
    const first = header.split(';')[0]?.trim()
    if (!first)
      continue
    const eq = first.indexOf('=')
    if (eq <= 0)
      continue
    const name = first.slice(0, eq).trim()
    const val = first.slice(eq + 1).trim()
    if (name && val)
      pairs.set(name, val)
  }
  return Array.from(pairs.entries()).map(([k, v]) => `${k}=${v}`).join('; ')
}

export function mergeCookieHeader(existing: string, incoming: string): string {
  const pairs = new Map<string, string>()
  for (const source of [existing, incoming]) {
    for (const part of String(source || '').split(';')) {
      const trimmed = part.trim()
      const eq = trimmed.indexOf('=')
      if (eq <= 0)
        continue
      const k = trimmed.slice(0, eq).trim()
      const v = trimmed.slice(eq + 1).trim()
      if (k && v)
        pairs.set(k, v)
    }
  }
  return Array.from(pairs.entries()).map(([k, v]) => `${k}=${v}`).join('; ')
}

function emptyState(): AccountsFileState {
  return {
    activeAccountId: null,
    accounts: [],
    settings: { ...DEFAULT_SETTINGS },
  }
}

export class MailAccountStore {
  private readonly filePath: string

  constructor(filePath: string = defaultAccountsFilePath()) {
    this.filePath = filePath
  }

  load(): AccountsFileState {
    if (!existsSync(this.filePath))
      return emptyState()
    try {
      const raw = JSON.parse(readFileSync(this.filePath, 'utf8')) as Partial<AccountsFileState>
      const accounts = Array.isArray(raw.accounts)
        ? raw.accounts.filter((item): item is StoredMailAccount =>
            Boolean(item && typeof item.id === 'string' && typeof item.serverUrl === 'string' && typeof item.username === 'string'),
          )
        : []
      const activeAccountId = raw.activeAccountId && accounts.some(a => a.id === raw.activeAccountId)
        ? raw.activeAccountId
        : (accounts[0]?.id ?? null)
      const s: Partial<MailDesktopSettings> = raw.settings ?? {}
      const settings: MailDesktopSettings = {
        refreshIntervalSec: typeof s.refreshIntervalSec === 'number' && s.refreshIntervalSec >= 0
          ? Math.round(s.refreshIntervalSec)
          : DEFAULT_SETTINGS.refreshIntervalSec,
        markReadOnOpen: typeof s.markReadOnOpen === 'boolean' ? s.markReadOnOpen : DEFAULT_SETTINGS.markReadOnOpen,
        undoSendSeconds: typeof s.undoSendSeconds === 'number' && s.undoSendSeconds >= 0 && s.undoSendSeconds <= 60
          ? Math.round(s.undoSendSeconds)
          : DEFAULT_SETTINGS.undoSendSeconds,
        defaultSignature: typeof s.defaultSignature === 'string' ? s.defaultSignature : DEFAULT_SETTINGS.defaultSignature,
        compactDensity: typeof s.compactDensity === 'boolean' ? s.compactDensity : DEFAULT_SETTINGS.compactDensity,
      }
      return { activeAccountId, accounts, settings }
    }
    catch (err) {
      // Set a damaged file aside: the next save would replace it for good.
      if (err instanceof SyntaxError) {
        try {
          renameSync(this.filePath, `${this.filePath}.damaged`)
        }
        catch {}
      }
      return emptyState()
    }
  }

  save(state: AccountsFileState): void {
    const dir = dirname(this.filePath)
    if (!existsSync(dir))
      mkdirSync(dir, { recursive: true, mode: 0o700 })
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`
    try {
      writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 })
      try {
        chmodSync(tmpPath, 0o600)
      }
      catch {}
      renameSync(tmpPath, this.filePath)
    }
    catch (err) {
      try {
        if (existsSync(tmpPath))
          unlinkSync(tmpPath)
      }
      catch {}
      throw err
    }
  }

  snapshot(): AccountsSnapshot {
    const state = this.load()
    return {
      accounts: state.accounts.map(sanitizeAccountForClient),
      activeAccountId: state.activeAccountId ?? '',
      settings: state.settings,
      agentAvailable: true,
    }
  }

  getActiveAccount(accountId?: string | null): StoredMailAccount | null {
    const state = this.load()
    if (accountId)
      return state.accounts.find(a => a.id === accountId) ?? null
    if (!state.activeAccountId)
      return state.accounts[0] ?? null
    return state.accounts.find(a => a.id === state.activeAccountId) ?? state.accounts[0] ?? null
  }

  upsertAccount(input: {
    serverUrl: string
    username: string
    email: string
    name?: string
    cookie: string
    canManageMailboxes?: boolean
  }): StoredMailAccount {
    const state = this.load()
    const now = new Date().toISOString()
    const normalizedUrl = normalizeServerUrl(input.serverUrl)
    const id = makeAccountId(normalizedUrl, input.username)
    const existing = state.accounts.find(a => a.id === id)
    const defaultLabel = input.name?.trim() || input.email.split('@')[0] || input.username

    const next: StoredMailAccount = {
      id,
      name: input.name?.trim() || existing?.name || defaultLabel,
      email: input.email.trim(),
      username: input.username.trim(),
      serverUrl: normalizedUrl,
      cookie: input.cookie,
      signature: existing?.signature ?? '',
      color: existing?.color || pickAccountColor(id),
      canManageMailboxes: Boolean(input.canManageMailboxes),
      connectedAt: existing?.connectedAt ?? now,
      updatedAt: now,
    }

    const idx = state.accounts.findIndex(a => a.id === id)
    if (idx >= 0)
      state.accounts[idx] = next
    else
      state.accounts.push(next)
    state.activeAccountId = next.id
    this.save(state)
    return next
  }

  updateCookie(id: string, incomingCookie: string): void {
    if (!incomingCookie)
      return
    const state = this.load()
    const target = state.accounts.find(a => a.id === id)
    if (!target)
      return
    target.cookie = mergeCookieHeader(target.cookie, incomingCookie)
    target.updatedAt = new Date().toISOString()
    this.save(state)
  }

  selectAccount(id: string): AccountsSnapshot {
    const state = this.load()
    if (state.accounts.some(a => a.id === id)) {
      state.activeAccountId = id
      this.save(state)
    }
    return this.snapshot()
  }

  updateProfile(id: string, patch: { name?: string, signature?: string, color?: string }): AccountsSnapshot {
    const state = this.load()
    const target = state.accounts.find(a => a.id === id)
    if (target) {
      if (typeof patch.name === 'string' && patch.name.trim())
        target.name = patch.name.trim()
      if (typeof patch.signature === 'string')
        target.signature = patch.signature
      if (typeof patch.color === 'string' && /^#[0-9a-fA-F]{6}$/.test(patch.color))
        target.color = patch.color
      target.updatedAt = new Date().toISOString()
      this.save(state)
    }
    return this.snapshot()
  }

  removeAccount(id: string): StoredMailAccount | null {
    const state = this.load()
    const idx = state.accounts.findIndex(a => a.id === id)
    if (idx < 0)
      return null
    const [removed] = state.accounts.splice(idx, 1)
    if (state.activeAccountId === id)
      state.activeAccountId = state.accounts[0]?.id ?? null
    this.save(state)
    return removed ?? null
  }

  updateSettings(patch: Partial<MailDesktopSettings>): AccountsSnapshot {
    const state = this.load()
    if (typeof patch.refreshIntervalSec === 'number' && Number.isFinite(patch.refreshIntervalSec))
      state.settings.refreshIntervalSec = Math.max(0, Math.min(3600, Math.round(patch.refreshIntervalSec)))
    if (typeof patch.markReadOnOpen === 'boolean')
      state.settings.markReadOnOpen = patch.markReadOnOpen
    if (typeof patch.undoSendSeconds === 'number' && Number.isFinite(patch.undoSendSeconds))
      state.settings.undoSendSeconds = Math.max(0, Math.min(60, Math.round(patch.undoSendSeconds)))
    if (typeof patch.defaultSignature === 'string')
      state.settings.defaultSignature = patch.defaultSignature
    if (typeof patch.compactDensity === 'boolean')
      state.settings.compactDensity = patch.compactDensity
    this.save(state)
    return this.snapshot()
  }
}

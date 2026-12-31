/**
 * Interaction contract for Mail webmail, measured in a real browser.
 *
 * Loads every public and signed-in webmail route (from freshly built
 * packages/zig/src/api/webmail_dist with a disposable in-memory API fixture, or
 * from BASE_URL when set) in headless Chrome, in light and dark schemes, and
 * inspects every visible interactive control:
 *
 *   - non-empty    every audited route must render visible controls
 *   - transition   color and fill ease over 150ms ease-in-out
 *   - hover        :hover forced through DevTools changes something visible on
 *                  the control or its first descendants
 *   - ghost        a hover that only swaps border-color fails on its own
 *   - focus        :focus-visible forced draws an outline or shadow ring, and
 *                  an outline clears WCAG 2.2 3:1 against its backing surface
 *   - disabled     a disabled control does not lift, scale, or shift fill
 *
 * Usage:
 *   bun run interactions:validate
 *   BASE_URL=http://127.0.0.1:5173 COOKIE='session=...' bun scripts/validate-interactions.ts
 *   SCREENSHOT_DIR=/tmp/mail-shots bun scripts/validate-interactions.ts --verbose
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { buildWebmail, webmailAppAssets } from '../packages/webmail/build'

const DEMO_TOKEN = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'

const DEFAULT_ROUTES = [
  '/login',
  '/forgot',
  `/reset#token=${DEMO_TOKEN}`,
  '/status',
  `/snapshot#token=${DEMO_TOKEN}`,
  `/file-link#token=${DEMO_TOKEN}`,
  '/',
  '/calendar',
  '/shared',
  '/combined',
  '/mailboxes',
]
const ROUTES = process.env.ROUTES
  ? process.env.ROUTES.split(',').map(route => route.trim()).filter(Boolean)
  : DEFAULT_ROUTES
const THEMES = ['light', 'dark'] as const
const DIST = resolve(import.meta.dir, '../packages/zig/src/api/webmail_dist')
const VERBOSE = process.argv.includes('--verbose')
const SCREENSHOT_DIR = process.env.SCREENSHOT_DIR ? resolve(process.env.SCREENSHOT_DIR) : ''

interface Group {
  key: string
  count: number
  sample: string
  transition: string
  timings: Set<string>
  hoverChange: string[]
  focus: boolean
  /** Weakest focus-ring contrast in the group when an outline is drawn. */
  ringContrast: number | null
  disabled: boolean
  current: boolean
  label: boolean
}

interface Pending {
  resolve: (value: unknown) => void
  reject: (error: Error) => void
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null ? { ...value } : {}
}

class Cdp {
  private id = 0
  private pending = new Map<number, Pending>()

  constructor(private socket: WebSocket) {
    socket.addEventListener('message', (event) => {
      const message = asRecord(JSON.parse(String(event.data)))
      const pending = this.pending.get(Number(message.id))
      if (!pending) return
      this.pending.delete(Number(message.id))
      if (message.error) pending.reject(new Error(String(asRecord(message.error).message)))
      else pending.resolve(message.result)
    })
  }

  send(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    const id = ++this.id
    return new Promise((resolvePromise, reject) => {
      this.pending.set(id, { resolve: resolvePromise, reject })
      this.socket.send(JSON.stringify({ id, method, params }))
    })
  }

  async evaluate<T>(expression: string): Promise<T> {
    const result = asRecord(await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }))
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails))
    return asRecord(result.result).value as T
  }
}

function chromePath(): string {
  const found = [
    process.env.CHROME_PATH,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
  ].find(candidate => candidate && existsSync(candidate))
  if (!found) throw new Error('Chrome was not found. Set CHROME_PATH.')
  return found
}

function mockApiResponse(url: URL): Response {
  const now = Math.floor(Date.now() / 1000)
  const today = new Date().toISOString().slice(0, 10)
  const path = url.pathname

  if (path === '/webmail/auth/me') {
    return Response.json({
      user: {
        username: 'audit@mail.example.test',
        email: 'audit@mail.example.test',
        can_manage_mailboxes: true,
      },
    })
  }
  if (path === '/webmail/auth/reset/verify') {
    return Response.json({ ok: true, email: 'audit@mail.example.test' })
  }
  if (path === '/webmail/api/config') {
    return Response.json({
      maxFileBytes: 25 * 1024 * 1024,
      maxTotalBytes: 50 * 1024 * 1024,
      maxCount: 10,
      maxMessageBytes: 35 * 1024 * 1024,
      maxFileLinkBytes: 50 * 1024 * 1024,
      undoSendSeconds: 10,
      calendarAvailable: true,
      sharedInboxesAvailable: true,
      teamThreadsAvailable: true,
      junkFolder: 'Junk',
    })
  }
  if (path === '/webmail/api/health') {
    return Response.json({
      available: true,
      stale: false,
      report: {
        status: 'healthy',
        checked_at: now - 12,
        checks: [
          { name: 'SMTP delivery', ok: true, duration_ms: 42 },
          { name: 'IMAP sync', ok: true, duration_ms: 19 },
          { name: 'Outbound queue', ok: true, pending: 0 },
        ],
        events: [
          { at: now - 3600, status: 'healthy', summary: 'All mail services passed scheduled verification.' },
        ],
      },
    })
  }
  if (path === '/webmail/public/snapshot') {
    // Returning 503 exercises snapshot.stx's only interactive control ("Try again").
    return Response.json({ message: 'Snapshot service temporarily unavailable.' }, { status: 503 })
  }
  if (path === '/webmail/public/file-link') {
    return Response.json({
      filename: 'quarterly-report.pdf',
      size: 245760,
      content_type: 'application/pdf',
      expires_at: now + 86400,
    })
  }
  if (path === '/webmail/api/folders') {
    return Response.json([
      { name: 'INBOX', unread: 2, total: 12 },
      { name: 'Sent', unread: 0, total: 8 },
      { name: 'Drafts', unread: 0, total: 1 },
      { name: 'Archive', unread: 0, total: 4 },
      { name: 'Trash', unread: 0, total: 0 },
      { name: 'Junk', unread: 0, total: 0 },
    ])
  }
  if (path === '/webmail/api/messages') {
    const first = {
      uid: 101,
      folder: 'INBOX',
      reference: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      revision: 'rev-1',
      from: 'Alex Rivera <alex@mail.example.test>',
      to: 'audit@mail.example.test',
      subject: 'Tuesday design handoff',
      snippet: 'Updated interaction polish notes and contrast measurements.',
      date: new Date(Date.now() - 1800_000).toISOString(),
      timestamp: now - 1800,
      size: 2048,
      has_attachments: true,
      flags: { seen: false, answered: false, flagged: true, draft: false, deleted: false },
    }
    const second = {
      uid: 102,
      folder: 'INBOX',
      reference: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      revision: 'rev-2',
      from: 'Sam Chen <sam@mail.example.test>',
      to: 'audit@mail.example.test',
      subject: 'Calendar invite for weekly sync',
      snippet: 'Agenda attached for Thursday afternoon.',
      date: new Date(Date.now() - 7200_000).toISOString(),
      timestamp: now - 7200,
      size: 1536,
      has_attachments: false,
      flags: { seen: true, answered: true, flagged: false, draft: false, deleted: false },
    }
    return Response.json({
      items: [first, second],
      threads: [
        { id: 't-101', count: 1, unread: 1, matching: 1, latest: first, members: [first] },
        { id: 't-102', count: 1, unread: 0, matching: 1, latest: second, members: [second] },
      ],
      page: 1,
      total: 40,
      message_total: 40,
      conversations: true,
      index: { indexed: 40, total: 40, pending: false },
    })
  }
  if (path.startsWith('/webmail/api/messages/')) {
    return Response.json({
      uid: 101,
      folder: 'INBOX',
      reference: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      revision: 'rev-1',
      from: 'Alex Rivera <alex@mail.example.test>',
      to: 'audit@mail.example.test',
      cc: '',
      bcc: '',
      subject: 'Tuesday design handoff',
      snippet: 'Updated interaction polish notes and contrast measurements.',
      date: new Date(Date.now() - 1800_000).toISOString(),
      timestamp: now - 1800,
      size: 2048,
      has_attachments: true,
      flags: { seen: true, answered: false, flagged: true, draft: false, deleted: false },
      text: 'Updated interaction polish notes and contrast measurements.',
      html: '',
      attachments: [{ index: 0, filename: 'handoff.pdf', content_type: 'application/pdf', size: 12800 }],
      embedded_images: [],
    })
  }
  if (path === '/webmail/api/outbox') {
    return Response.json({
      items: [],
      counts: { pending: 0, scheduled: 0, sending: 0, review: 0, delivered: 0, cancelled: 0 },
      nextCursor: null,
      tracked: null,
      serverTime: now,
    })
  }
  if (path === '/webmail/api/sender-identities') {
    return Response.json([{ id: 'primary', address: 'audit@mail.example.test' }])
  }
  if (path === '/webmail/api/private/collections') {
    return Response.json({ items: [{ id: 'c-1', name: 'Design reviews', revision: 1, included: false, explicit: false, shared: false }] })
  }
  if (path === '/webmail/api/writing') {
    return Response.json({ signatures: [], templates: [], defaultSignatureId: null })
  }
  if (path === '/webmail/api/notifications') {
    return Response.json({ enabled: false, mode: 'important' })
  }
  if (path === '/webmail/api/calendars') {
    return Response.json({
      calendars: [
        { id: 1, name: 'Personal', color: '#0866d4', primary: true, read_only: false },
        { id: 2, name: 'Engineering', color: '#197267', primary: false, read_only: false },
      ],
    })
  }
  if (path === '/webmail/api/calendar-shares') {
    return Response.json({ shares: [] })
  }
  if (path === '/webmail/api/calendar-events') {
    return Response.json({
      events: [
        {
          id: 1,
          calendar_id: 1,
          summary: 'Weekly engineering sync',
          start: `${today}T10:00:00Z`,
          end: `${today}T10:45:00Z`,
          all_day: false,
          location: 'Room 4B',
          timezone: 'UTC',
        },
        {
          id: 2,
          calendar_id: 2,
          summary: 'Release window',
          start: today,
          end: today,
          all_day: true,
          location: '',
          timezone: 'UTC',
        },
      ],
    })
  }
  if (path === '/webmail/api/calendar-reminders') {
    return Response.json({ reminders: [] })
  }
  if (path === '/webmail/api/calendar-day-labels') {
    return Response.json({ labels: [] })
  }
  if (path === '/webmail/api/shared-inboxes') {
    return Response.json({
      inboxes: [
        { team: 'studio', name: 'Studio', id: 'inbox-1', address: 'studio@mail.example.test' },
      ],
    })
  }
  if (path === '/webmail/api/team-invitations') {
    return Response.json({
      teams: [{ id: 'studio', name: 'Studio' }],
      incoming: [],
      sent: [],
    })
  }
  if (path === '/webmail/api/teams') {
    return Response.json({
      teams: [{ id: 'studio', name: 'Studio', can_manage_mailbox_access: true }],
    })
  }
  if (path.includes('/shared-inboxes/') && path.endsWith('/messages')) {
    return Response.json({
      page: 1,
      total: 2,
      more: false,
      items: [
        {
          message: {
            reference: 'cccccccccccccccccccccccccccccccc',
            revision: 'srev-1',
            from: 'Client <client@example.test>',
            subject: 'Studio proof approval',
            snippet: 'Looks great, ready for final export.',
            date: new Date(Date.now() - 3600_000).toISOString(),
          },
          workflow: {
            assignee: { id: 'u1', address: 'audit@mail.example.test' },
            stage: { id: 'st1', name: 'Review' },
            resolved: false,
            revision: 1,
            changedBy: 'audit@mail.example.test',
            changedAt: now - 1200,
            action: 'assign',
          },
        },
      ],
    })
  }
  if (path.includes('/shared-inboxes/') && path.endsWith('/stages')) {
    return Response.json({
      canManage: true,
      items: [{ id: 'st1', name: 'Review', sender: null, revision: 1 }],
    })
  }
  if (path === '/webmail/api/combined/accounts') {
    return Response.json({
      owner: { id: '', username: 'audit@mail.example.test', address: 'audit@mail.example.test' },
      accounts: [{ id: 'acc-2', username: 'ops@mail.example.test', address: 'ops@mail.example.test' }],
    })
  }
  if (path === '/webmail/api/combined/messages') {
    return Response.json({
      page: 1,
      total: 25,
      more: true,
      index: { indexed: 25, total: 25, pending: false },
      items: [
        {
          source: { id: 'acc-2', username: 'ops@mail.example.test', address: 'ops@mail.example.test' },
          message: {
            uid: 50,
            folder: 'INBOX',
            reference: 'dddddddddddddddddddddddddddddddd',
            revision: 'crev-1',
            from: 'Alerts <alerts@mail.example.test>',
            to: 'ops@mail.example.test',
            subject: 'Nightly backup complete',
            snippet: 'Snapshot verified in 14 seconds.',
            date: new Date(Date.now() - 5400_000).toISOString(),
            timestamp: now - 5400,
            size: 1024,
            has_attachments: false,
            flags: { seen: false, answered: false, flagged: false, draft: false, deleted: false },
          },
        },
      ],
    })
  }
  if (path === '/webmail/api/operator/mailboxes') {
    return Response.json({
      items: [
        { id: 1, address: 'audit@mail.example.test', created_at: now - 86400, role: 'operator' },
        { id: 2, address: 'studio@mail.example.test', created_at: now - 43200, role: 'member' },
      ],
      next: 2,
    })
  }
  return Response.json({})
}

// Tags every visible control and returns its index, signature, and transition.
const COLLECT = `(() => {
  const selector = 'a[href], button, summary, [role="button"], [role="tab"], input[type="submit"], input[type="button"]'
  const out = []
  let n = 0
  const labels = [...document.querySelectorAll('label')].filter(l => getComputedStyle(l).cursor === 'pointer' && !l.closest(selector))
  for (const el of [...document.querySelectorAll(selector), ...labels]) {
    if (el.closest('[aria-hidden="true"], [hidden], template, .skip-link, .sr-only, .wm-a11y-text')) continue
    const rect = el.getBoundingClientRect()
    if (rect.width < 2 || rect.height < 2) continue
    const style = getComputedStyle(el)
    if (style.visibility === 'hidden' || style.display === 'none') continue
    if (n >= 600) break
    el.setAttribute('data-ix', String(n))
    const isCurrent = el.matches('[aria-current]:not([aria-current="false"]), [aria-pressed="true"], [aria-selected="true"], .exact-active, .nav-current, .is-on, .is-current, .active')
      || (el.tagName === 'LABEL' && !!el.control && !!el.control.checked)
    const props = style.transitionProperty.split(',').map(s => s.trim())
    const durations = style.transitionDuration.split(',').map(s => parseFloat(s) * (s.trim().endsWith('ms') ? 1 : 1000))
    const longest = Math.max(...durations)
    const timings = style.transitionTimingFunction.split(/,(?![^(]*\\))/).map(s => s.trim())
    const paint = props.findIndex(p => ['all', 'color', 'background-color', 'background', 'opacity', 'box-shadow', 'border-color', 'text-decoration-color'].includes(p))
    const timing = paint === -1 ? '' : [Math.round(durations[paint % durations.length]), 'ms ', timings[paint % timings.length]].join('')
    const classes = [...el.classList].filter(c => !/^(?:nav-current|is-on|is-current|active|exact-active|router-link-active)$/.test(c)).sort().join('.')
    const isDisabled = el.matches(':disabled, [aria-disabled="true"]')
    const parentPart = el.parentElement
      ? [' < ', el.parentElement.tagName.toLowerCase(), el.parentElement.classList[0] ? ['.', el.parentElement.classList[0]].join('') : ''].join('')
      : ''
    out.push({
      i: n++,
      key: [isDisabled ? 'disabled ' : '', isCurrent ? 'current ' : '', el.tagName.toLowerCase(), classes ? ['.', classes].join('') : '', parentPart].join(''),
      sample: (el.textContent || el.getAttribute('aria-label') || '').trim().replace(/\\s+/g, ' ').slice(0, 40),
      transition: longest > 0 && !props.includes('none') ? [props.slice(0, 4).join(','), ' ', Math.round(longest), 'ms'].join('') : '',
      timing,
      disabled: isDisabled,
      current: isCurrent,
      label: el.tagName === 'LABEL',
    })
  }
  return out
})()`

// What a user can see change: the element and its first few descendants.
const SNAPSHOT = (i: number): string => `(() => {
  const el = document.querySelector('[data-ix="${i}"]')
  if (!el) return null
  const props = ['color', 'backgroundColor', 'backgroundImage', 'borderTopColor', 'opacity', 'boxShadow', 'transform', 'translate', 'scale', 'textDecorationLine', 'textDecorationColor', 'filter', 'outlineStyle', 'outlineWidth', 'outlineColor']
  const read = node => { const s = getComputedStyle(node); return Object.fromEntries(props.map(p => [p, s[p]])) }
  const nodes = [el, ...el.querySelectorAll('*')].slice(0, 6)
  return nodes.map(read)
})()`

/**
 * Measure the focus-visible ring's contrast against the actual surface it is
 * painted onto (ancestor surface for outside outlines, control surface for
 * inset outlines). WCAG 2.2 requires 3:1.
 */
const RING = (i: number): string => `(() => {
  const el = document.querySelector('[data-ix="${i}"]')
  const style = el && getComputedStyle(el)
  if (!style || style.outlineStyle === 'none' || !(parseFloat(style.outlineWidth) > 0)) return null
  const canvas = document.createElement('canvas')
  canvas.width = canvas.height = 1
  const ctx = canvas.getContext('2d', { willReadFrequently: true })
  const layers = []
  for (let node = parseFloat(style.outlineOffset) < 0 ? el : el.parentElement; node; node = node.parentElement)
    layers.unshift(getComputedStyle(node).backgroundColor)
  const paint = colors => {
    ctx.fillStyle = '#fff'
    ctx.fillRect(0, 0, 1, 1)
    for (const color of colors) { ctx.fillStyle = color; ctx.fillRect(0, 0, 1, 1) }
    const [r, g, b] = ctx.getImageData(0, 0, 1, 1).data
    const lin = c => { c /= 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4 }
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
  }
  const surface = paint(layers)
  const ring = paint([...layers, style.outlineColor])
  return Math.round(((Math.max(surface, ring) + 0.05) / (Math.min(surface, ring) + 0.05)) * 100) / 100
})()`

// Elements whose focus ring is deliberately drawn on a wrapping shell (:focus-within).
const SHELL_FOCUS_SELECTORS = '.calendar-picker-trigger'

function diff(before: Array<Record<string, string>>, after: Array<Record<string, string>>, focus = false): string[] {
  const changed = new Set<string>()
  before.forEach((node, index) => {
    for (const [prop, value] of Object.entries(node)) {
      if (!focus && prop.startsWith('outline')) continue
      if (after[index]?.[prop] !== value) changed.add(index ? `child.${prop}` : prop)
    }
  })
  return [...changed]
}

async function main(): Promise<void> {
  const base = process.env.BASE_URL
  let server: ReturnType<typeof Bun.serve> | undefined
  if (!base) {
    await buildWebmail()
    const pageAssets: Record<string, string> = {
      '/': 'index.html',
      '/login': 'login.html',
      '/forgot': 'recover.html',
      '/reset': 'recover.html',
      '/status': 'status.html',
      '/calendar': 'calendar.html',
      '/shared': 'shared.html',
      '/combined': 'combined.html',
      '/snapshot': 'snapshot.html',
      '/file-link': 'file-link.html',
      '/mailboxes': 'mailboxes.html',
      '/styles.css': 'styles.css',
      '/mail-notifications.js': 'mail-notifications.js',
    }
    server = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      fetch(request) {
        const url = new URL(request.url)
        if (url.pathname.startsWith('/webmail/'))
          return mockApiResponse(url)
        const appAsset = url.pathname.slice(1)
        if (Object.hasOwn(webmailAppAssets, appAsset))
          return new Response(Bun.file(join(DIST, appAsset)), { headers: { 'Content-Type': webmailAppAssets[appAsset] } })
        const file = pageAssets[url.pathname]
        if (file) return new Response(Bun.file(join(DIST, file)))
        return new Response('Not found', { status: 404 })
      },
    })
  }
  const origin = base || `http://127.0.0.1:${server!.port}`
  if (SCREENSHOT_DIR) mkdirSync(SCREENSHOT_DIR, { recursive: true })

  const profile = mkdtempSync(join(tmpdir(), 'mail-interactions-'))
  const chrome = Bun.spawn([
    chromePath(),
    '--headless=new',
    '--remote-debugging-port=0',
    `--user-data-dir=${profile}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--hide-scrollbars',
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    'about:blank',
  ], { stdout: 'ignore', stderr: 'ignore' })

  const failures: string[] = []
  try {
    const portFile = join(profile, 'DevToolsActivePort')
    for (let waited = 0; !existsSync(portFile); waited += 100) {
      if (waited > 30_000) throw new Error('Chrome did not open a debugging port.')
      await Bun.sleep(100)
    }
    const port = Number(readFileSync(portFile, 'utf8').split('\n')[0])
    let targets: Array<{ type: string, webSocketDebuggerUrl: string }> = []
    for (let tries = 0; !targets.some(t => t.type === 'page') && tries < 100; tries++) {
      targets = await fetch(`http://127.0.0.1:${port}/json/list`).then(r => r.json()).catch(() => [])
      await Bun.sleep(100)
    }
    const socket = new WebSocket(targets.find(t => t.type === 'page')!.webSocketDebuggerUrl)
    await new Promise(resolveOpen => socket.addEventListener('open', resolveOpen, { once: true }))
    const cdp = new Cdp(socket)
    await cdp.send('Page.enable')
    await cdp.send('DOM.enable')
    await cdp.send('CSS.enable')
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false })
    for (const pair of (process.env.COOKIE ?? '').split(';').map(part => part.trim()).filter(Boolean)) {
      const at = pair.indexOf('=')
      await cdp.send('Network.setCookie', { name: pair.slice(0, at), value: pair.slice(at + 1), url: origin })
    }

    for (const route of ROUTES) {
      for (const theme of THEMES) {
        await cdp.send('Emulation.setEmulatedMedia', {
          features: [
            { name: 'prefers-color-scheme', value: theme },
            { name: 'prefers-reduced-motion', value: 'no-preference' },
          ],
        })
        // Navigate via about:blank when hash changes on the same pathname or between routes
        // so STX mounts fresh on every route + theme pass.
        await cdp.send('Page.navigate', { url: 'about:blank' })
        await Bun.sleep(50)
        await cdp.send('Page.navigate', { url: `${origin}${route}` })
        for (let i = 0; i < 100; i++) {
          if (await cdp.evaluate<boolean>('document.readyState === "complete"').catch(() => false)) break
          await Bun.sleep(100)
        }
        // Wait for STX mount and async API fixtures to settle into visible controls.
        for (let i = 0; i < 20; i++) {
          const ready = await cdp.evaluate<boolean>(`(() => {
            if (document.querySelector('.wm-boot')) return false
            return document.querySelectorAll('a[href], button, summary').length > 0
          })()`).catch(() => false)
          if (ready) break
          await Bun.sleep(100)
        }
        await Bun.sleep(250)

        if (SCREENSHOT_DIR) {
          const shot = asRecord(await cdp.send('Page.captureScreenshot', { format: 'png' }))
          const slug = route.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '') || 'inbox'
          await Bun.write(join(SCREENSHOT_DIR, `${slug}-${theme}.png`), Buffer.from(String(shot.data), 'base64'))
        }

        const items = await cdp.evaluate<Array<{ i: number, key: string, sample: string, transition: string, timing: string, disabled: boolean, current: boolean, label: boolean }>>(COLLECT)
        if (!items.length) {
          failures.push(`${route} [${theme}]: rendered 0 visible interactive controls`)
          continue
        }

        await cdp.evaluate(`(() => {
          const s = document.createElement('style')
          s.textContent = '*, *::before, *::after { transition: none !important; animation-play-state: paused !important; }'
          document.head.appendChild(s)
        })()`)

        const doc = asRecord(await cdp.send('DOM.getDocument', { depth: 0 }))
        const rootId = Number(asRecord(doc.root).nodeId)
        const groups = new Map<string, Group>()

        for (const item of items) {
          const found = asRecord(await cdp.send('DOM.querySelector', { nodeId: rootId, selector: `[data-ix="${item.i}"]` }))
          const nodeId = Number(found.nodeId)
          if (!nodeId) continue
          const before = await cdp.evaluate<Array<Record<string, string>>>(SNAPSHOT(item.i))
          await cdp.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: ['hover'] })
          const hovered = await cdp.evaluate<Array<Record<string, string>>>(SNAPSHOT(item.i))
          await cdp.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: ['focus', 'focus-visible'] })
          const focused = await cdp.evaluate<Array<Record<string, string>>>(SNAPSHOT(item.i))
          const ringContrast = await cdp.evaluate<number | null>(RING(item.i))
          const hasShellFocus = await cdp.evaluate<boolean>(`(() => {
            const el = document.querySelector('[data-ix="${item.i}"]')
            return !!el && el.matches('${SHELL_FOCUS_SELECTORS}')
          })()`)
          await cdp.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: [] })
          const focusChange = diff(before, focused, true)
          const first = focused[0] ?? {}
          const ring = first.outlineStyle !== 'none' && Number.parseFloat(first.outlineWidth ?? '0') > 0
          const focus = item.label || hasShellFocus || ring || focusChange.includes('boxShadow') || focusChange.some(p => p.startsWith('outline'))
          const group = groups.get(item.key) || {
            key: item.key,
            count: 0,
            sample: item.sample,
            transition: item.transition,
            timings: new Set<string>(),
            hoverChange: [],
            focus,
            ringContrast: null,
            disabled: item.disabled,
            current: item.current,
            label: item.label,
          }
          group.hoverChange = [...new Set([...group.hoverChange, ...diff(before, hovered)])]
          group.focus = group.focus && focus
          if (ringContrast !== null && !item.label && !hasShellFocus)
            group.ringContrast = Math.min(group.ringContrast ?? Infinity, ringContrast)
          group.transition = group.transition || item.transition
          if (item.timing) group.timings.add(item.timing)
          group.count++
          groups.set(item.key, group)
        }

        for (const group of groups.values()) {
          const problems: string[] = []
          const top = group.hoverChange.filter(p => !p.startsWith('child.'))
          if (group.disabled) {
            if (top.some(p => ['transform', 'translate', 'scale', 'boxShadow', 'backgroundColor'].includes(p)))
              problems.push(`disabled but hover changes ${top.join(',')}`)
          }
          else {
            if (!group.transition) problems.push('no transition')
            const off = [...group.timings].filter(t => !/^150ms (?:ease-in-out|cubic-bezier\(0\.42, 0, 0\.58, 1\)|cubic-bezier\(0\.4, 0, 0\.2, 1\))$/.test(t))
            if (off.length) problems.push(`eases over ${off.join(' / ')}, not 150ms ease-in-out`)
            if (!group.hoverChange.length && !group.current) problems.push('hover changes nothing')
            else if (!group.current && group.hoverChange.every(p => p === 'borderTopColor')) problems.push('hover only swaps border-color')
            if (!group.focus) problems.push('no focus-visible ring')
            else if (group.ringContrast !== null && group.ringContrast < 3) problems.push(`focus ring ${group.ringContrast}:1 against its surface, under 3:1`)
          }
          const line = `${route} [${theme}] ${group.key} x${group.count} "${group.sample}"`
          if (problems.length) failures.push(`${line}: ${problems.join('; ')}`)
          else if (VERBOSE) process.stdout.write(`ok  ${line}: ${group.transition} | ${group.hoverChange.join(',')}\n`)
        }
      }
    }
    socket.close()
  }
  finally {
    chrome.kill()
    server?.stop(true)
    rmSync(profile, { recursive: true, force: true })
  }

  if (failures.length) {
    process.stdout.write(`${failures.join('\n')}\n\n${failures.length} interaction group(s) failed.\n`)
    process.exit(1)
  }
  process.stdout.write(`Interactions OK on ${ROUTES.length} route(s), light and dark.\n`)
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.stack ?? error.message : String(error)}\n`)
  process.exitCode = 1
})

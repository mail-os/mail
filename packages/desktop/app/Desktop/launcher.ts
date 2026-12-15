import { randomBytes, timingSafeEqual } from 'node:crypto'
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import process from 'node:process'

export interface DesktopAgentManifest {
  appName: string
  bundleId: string
  version: string
  host: string
  nativeBundle: string
  hostArguments: string[]
  port?: number
}

const COOKIE_NAME = 'mailos_desktop_session'
const STARTUP_HANDSHAKE_WINDOW_MS = 15_000

function constantTimeEquals(a: string, b: string): boolean {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  if (left.length !== right.length)
    return false
  return timingSafeEqual(left, right)
}

function hasSessionCookie(req: Request, expected: string): boolean {
  const raw = req.headers.get('cookie')
  if (!raw)
    return false
  for (const part of raw.split(';')) {
    const trimmed = part.trim()
    const eq = trimmed.indexOf('=')
    if (eq <= 0)
      continue
    const name = trimmed.slice(0, eq).trim()
    const value = trimmed.slice(eq + 1).trim()
    if (name === COOKIE_NAME && constantTimeEquals(value, expected))
      return true
  }
  return false
}

function isLoopbackHost(host: string | null, port: number): boolean {
  return host === `127.0.0.1:${port}` || host === `localhost:${port}`
}

function logLine(appName: string, line: string): void {
  try {
    const dir = join(homedir(), 'Library', 'Logs')
    mkdirSync(dir, { recursive: true })
    appendFileSync(join(dir, `${appName}.log`), `${new Date().toISOString()} ${line}\n`, { mode: 0o600 })
  }
  catch {}
}

export function findDesktopAgentManifest(): string | null {
  const envFile = process.env.STACKS_DESKTOP_AGENT_MANIFEST?.trim()
  if (envFile && existsSync(envFile))
    return resolve(envFile)
  const sibling = join(dirname(process.execPath), '..', 'Resources', 'desktop-agent.json')
  return existsSync(sibling) ? sibling : null
}

export function readDesktopAgentManifest(file: string): DesktopAgentManifest {
  const raw = JSON.parse(readFileSync(file, 'utf8')) as DesktopAgentManifest
  const base = dirname(file)
  const resolveRel = (p: string): string => isAbsolute(p) ? p : resolve(base, p)
  return {
    ...raw,
    host: resolveRel(raw.host),
    nativeBundle: resolveRel(raw.nativeBundle),
    hostArguments: Array.isArray(raw.hostArguments) ? raw.hostArguments : [],
  }
}

export async function runMailDesktopApp(options: {
  manifest: DesktopAgentManifest
  handler: (req: Request) => Promise<Response>
}): Promise<number> {
  const { manifest, handler } = options
  const tag = `[${manifest.appName}]`
  const sessionToken = randomBytes(24).toString('hex')
  const launchToken = randomBytes(24).toString('hex')
  let launchTokenConsumed = false
  let initialSessionIssued = false
  const startedAt = Date.now()
  let port = manifest.port || 47910

  const forbidden = (): Response => new Response(JSON.stringify({
    error: 'Forbidden',
    message: 'This request is not authorized for the desktop agent.',
  }), {
    status: 403,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'private, no-store' },
  })

  const server = Bun.serve({
    hostname: '127.0.0.1',
    port,
    idleTimeout: 0,
    async fetch(req: Request): Promise<Response> {
      const url = new URL(req.url)
      const host = req.headers.get('host')
      if (!isLoopbackHost(host, port))
        return forbidden()

      // Craft AppKit native session bootstrap handshake
      if (url.pathname === '/native/session') {
        if (req.method !== 'GET')
          return new Response(JSON.stringify({ error: 'Method Not Allowed' }), { status: 405 })
        const offered = req.headers.get('x-stacks-launch-token') ?? url.searchParams.get('launch')
        const hasCookie = hasSessionCookie(req, sessionToken)
        const tokenValid = Boolean(offered && !launchTokenConsumed && constantTimeEquals(offered, launchToken))
        const startupWindowValid = !initialSessionIssued && (Date.now() - startedAt) <= STARTUP_HANDSHAKE_WINDOW_MS

        if (!hasCookie && !tokenValid && !startupWindowValid)
          return forbidden()

        if (tokenValid)
          launchTokenConsumed = true
        initialSessionIssued = true

        return new Response(JSON.stringify({
          name: manifest.appName,
          version: manifest.version,
          renderer: 'appkit',
        }), {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'private, no-store',
            'Set-Cookie': `${COOKIE_NAME}=${sessionToken}; Path=/; HttpOnly; SameSite=Strict`,
          },
        })
      }

      // All proxy & account endpoints require the HttpOnly desktop session cookie
      if (!hasSessionCookie(req, sessionToken))
        return forbidden()

      return handler(req)
    },
  })

  port = server.port ?? port
  const agentUrl = `http://127.0.0.1:${port}`
  logLine(manifest.appName, `${tag} ${manifest.version} serving on ${agentUrl}`)

  const command = [
    manifest.host,
    '--api-url',
    agentUrl,
    '--native-bundle',
    manifest.nativeBundle,
    ...manifest.hostArguments,
  ]

  const child = Bun.spawn(command, {
    stdio: ['ignore', 'inherit', 'pipe'],
    env: {
      ...process.env,
      STACKS_DESKTOP_LAUNCH_TOKEN: launchToken,
    },
  })

  void new Response(child.stderr).text().then((stderr) => {
    const cleaned = stderr.trim()
    if (cleaned)
      logLine(manifest.appName, `[craft] ${cleaned}`)
  })

  let stopped = false
  const stop = (): void => {
    if (stopped)
      return
    stopped = true
    try {
      child.kill()
    }
    catch {}
    server.stop(true)
  }

  const onSignal = (): void => {
    stop()
    process.exit(0)
  }
  for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP'] as const)
    process.on(sig, onSignal)

  const exitCode = await child.exited
  logLine(manifest.appName, `${tag} window closed (${exitCode})`)
  stop()
  return exitCode
}

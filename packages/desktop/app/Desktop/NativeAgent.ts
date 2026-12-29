import { randomBytes, timingSafeEqual } from 'node:crypto'
import process from 'node:process'
import { createMailDesktopAgentHandler } from './mail-proxy'

const handler = createMailDesktopAgentHandler()

export default handler

function tokensEqual(a: string, b: string): boolean {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && timingSafeEqual(left, right)
}

// Allow standalone local execution during development: `bun run dev:agent`
if (import.meta.main) {
  const port = Number(process.env.MAIL_DESKTOP_AGENT_PORT || '47910')
  const requiredToken = process.env.MAIL_DESKTOP_AGENT_TOKEN?.trim() || randomBytes(24).toString('hex')
  const server = Bun.serve({
    hostname: '127.0.0.1',
    port,
    async fetch(req) {
      const host = req.headers.get('host')
      const actualPort = server.port ?? port
      if (host !== `127.0.0.1:${actualPort}` && host !== `localhost:${actualPort}`) {
        return new Response(JSON.stringify({ error: 'forbidden' }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      const authHeader = req.headers.get('authorization')
      const bearer = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : ''
      const offered = req.headers.get('x-mail-agent-token')?.trim() || bearer
      if (!offered || !tokensEqual(offered, requiredToken)) {
        return new Response(JSON.stringify({ error: 'unauthorized' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      const response = await handler(req)
      if (response)
        return response
      return new Response(JSON.stringify({ error: 'not_found' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      })
    },
  })
  // eslint-disable-next-line no-console
  console.log(`[mail-desktop-agent] listening on http://127.0.0.1:${server.port} (token required via X-Mail-Agent-Token or Bearer)`)
}

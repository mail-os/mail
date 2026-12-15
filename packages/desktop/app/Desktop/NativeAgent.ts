import process from 'node:process'
import { createMailDesktopAgentHandler } from './mail-proxy'

const handler = createMailDesktopAgentHandler()

export default handler

// Allow standalone local execution during development: `bun run dev:agent`
if (import.meta.main) {
  const port = Number(process.env.MAIL_DESKTOP_AGENT_PORT || '47910')
  const server = Bun.serve({
    hostname: '127.0.0.1',
    port,
    async fetch(req) {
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
  console.log(`[mail-desktop-agent] listening on http://127.0.0.1:${server.port}`)
}

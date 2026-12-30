import { randomUUID } from 'node:crypto'
import { StringDecoder } from 'node:string_decoder'

const MAX_MESSAGE_BYTES = 52_428_800 // 50 MiB (matches advertised SIZE)

export interface ParsedEmail {
  id: string
  from_addr: string
  from_name: string
  to_addrs: string[]
  cc_addrs: string[]
  bcc_addrs: string[]
  subject: string
  text_body: string
  html_body: string
  raw: string
  size: number
  attachments: { name: string; type: string; size: number; content: string }[]
  headers: Record<string, string>
}

export interface ChaosConfig {
  enabled: boolean
  reject_chance: number    // 0-100, chance of rejecting with 550
  slow_chance: number      // 0-100, chance of slow response (2-5s delay)
  disconnect_chance: number // 0-100, chance of dropping connection
  error_code: number       // custom error code to return
  error_message: string    // custom error message
}

const defaultChaos: ChaosConfig = {
  enabled: false,
  reject_chance: 0,
  slow_chance: 0,
  disconnect_chance: 0,
  error_code: 550,
  error_message: 'Mailbox unavailable (chaos mode)',
}

export function createSmtpServer(opts: {
  port?: number
  hostname?: string
  onMessage: (msg: ParsedEmail) => void | Promise<void>
  getChaos?: () => ChaosConfig
}) {
  const port = opts.port || 1025
  const hostname = opts.hostname || '127.0.0.1'
  const getChaos = opts.getChaos || (() => defaultChaos)

  interface SmtpSession {
    state: string
    from: string
    to: string[]
    data: string
    dataBytes: number
    lineBuf: string
    collecting: boolean
    closed: boolean
    decoder: StringDecoder
    writeQueue: Promise<void>
  }

  const server = Bun.listen({
    hostname,
    port,
    socket: {
      open(socket) {
        socket.data = {
          state: 'greeting',
          from: '',
          to: [],
          data: '',
          dataBytes: 0,
          lineBuf: '',
          collecting: false,
          closed: false,
          decoder: new StringDecoder('utf8'),
          writeQueue: Promise.resolve(),
        } as SmtpSession
        socket.write('220 mail-dev ESMTP Dev Mail Server\r\n')
      },
      data(socket, buffer) {
        const session = socket.data as SmtpSession
        if (session.closed) return
        const input = session.decoder.write(Buffer.from(buffer))
        const chaos = getChaos()

        // Chaos: random disconnect
        if (chaos.enabled && Math.random() * 100 < chaos.disconnect_chance) {
          session.closed = true
          socket.end()
          return
        }

        const enqueueWrite = (response: string, closeAfter = false) => {
          const delay = chaos.enabled && Math.random() * 100 < chaos.slow_chance
            ? 2000 + Math.random() * 3000
            : 0
          session.writeQueue = session.writeQueue.then(async () => {
            if (session.closed) return
            if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay))
            if (session.closed) return
            try { socket.write(response) } catch {}
            if (closeAfter) {
              session.closed = true
              try { socket.end() } catch {}
            }
          })
        }

        const findDataEnd = (text: string): { contentEnd: number, nextPos: number } | null => {
          if (text.startsWith('.\r\n')) return { contentEnd: 0, nextPos: 3 }
          if (text.startsWith('.\n')) return { contentEnd: 0, nextPos: 2 }
          const crlf = text.indexOf('\r\n.\r\n')
          const lf = text.indexOf('\n.\n')
          if (crlf >= 0 && (lf < 0 || crlf <= lf)) return { contentEnd: crlf, nextPos: crlf + 5 }
          if (lf >= 0) return { contentEnd: lf, nextPos: lf + 3 }
          return null
        }

        const processBuffer = (chunk: string) => {
          let pending = chunk
          while (pending.length > 0 && !session.closed) {
            if (session.collecting) {
              session.data += pending
              session.dataBytes += Buffer.byteLength(pending, 'utf8')
              pending = ''

              if (session.dataBytes > MAX_MESSAGE_BYTES) {
                session.collecting = false
                session.data = ''
                session.dataBytes = 0
                session.from = ''
                session.to = []
                enqueueWrite('552 5.3.4 Message size exceeds fixed maximum message size\r\n')
                return
              }

              const term = findDataEnd(session.data)
              if (!term) return

              // Strip terminator, retain any pipelined commands after terminator,
              // and dot-unstuff per RFC 5321 §4.5.2.
              const raw = session.data.slice(0, term.contentEnd).replace(/^\.\./gm, '.')
              const trailing = session.data.slice(term.nextPos)
              const from = session.from
              const to = [...session.to]
              session.collecting = false
              session.data = ''
              session.dataBytes = 0
              session.from = ''
              session.to = []

              if (chaos.enabled && Math.random() * 100 < chaos.reject_chance) {
                enqueueWrite(`${chaos.error_code} ${chaos.error_message}\r\n`)
              }
              else {
                const parsed = parseEmail(raw, from, to)
                session.writeQueue = session.writeQueue.then(async () => {
                  if (session.closed) return
                  try {
                    await opts.onMessage(parsed)
                    if (!session.closed) socket.write('250 2.0.0 Ok: message queued\r\n')
                  }
                  catch {
                    if (!session.closed) socket.write('451 4.3.0 Requested action aborted: local error\r\n')
                  }
                })
              }

              pending = trailing
              continue
            }

            session.lineBuf += pending
            pending = ''

            while (!session.collecting && !session.closed) {
              const nlIdx = session.lineBuf.indexOf('\n')
              if (nlIdx < 0) {
                if (session.lineBuf.length > 8192) {
                  session.lineBuf = ''
                  enqueueWrite('500 5.5.2 Line too long\r\n')
                }
                break
              }
              const rawLine = session.lineBuf.slice(0, nlIdx)
              session.lineBuf = session.lineBuf.slice(nlIdx + 1)
              const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
              if (!line) continue
              const cmd = line.toUpperCase()

              if (cmd.startsWith('EHLO') || cmd.startsWith('HELO')) {
                enqueueWrite(
                  '250-mail-dev Hello\r\n'
                  + '250-SIZE 52428800\r\n'
                  + '250-8BITMIME\r\n'
                  + '250-PIPELINING\r\n'
                  + '250-SMTPUTF8\r\n'
                  + '250 HELP\r\n',
                )
              }
              else if (cmd.startsWith('MAIL FROM:')) {
                if (chaos.enabled && Math.random() * 100 < chaos.reject_chance) {
                  enqueueWrite(`${chaos.error_code} ${chaos.error_message}\r\n`)
                  continue
                }
                session.from = extractAddress(line.slice(10))
                enqueueWrite('250 2.1.0 Ok\r\n')
              }
              else if (cmd.startsWith('RCPT TO:')) {
                session.to.push(extractAddress(line.slice(8)))
                enqueueWrite('250 2.1.5 Ok\r\n')
              }
              else if (cmd === 'DATA') {
                session.collecting = true
                session.data = ''
                session.dataBytes = 0
                enqueueWrite('354 End data with <CR><LF>.<CR><LF>\r\n')
                pending = session.lineBuf
                session.lineBuf = ''
                break
              }
              else if (cmd === 'RSET') {
                session.from = ''
                session.to = []
                session.data = ''
                session.dataBytes = 0
                session.collecting = false
                enqueueWrite('250 2.0.0 Ok\r\n')
              }
              else if (cmd === 'QUIT') {
                enqueueWrite('221 2.0.0 Bye\r\n', true)
                return
              }
              else if (cmd === 'NOOP') {
                enqueueWrite('250 2.0.0 Ok\r\n')
              }
              else if (cmd === 'VRFY') {
                enqueueWrite('252 2.1.5 Cannot VRFY user\r\n')
              }
              else {
                enqueueWrite('500 5.5.1 Unrecognized command\r\n')
              }
            }
          }
        }

        processBuffer(input)
      },
      close(socket) {
        const session = socket.data as SmtpSession | undefined
        if (session) session.closed = true
      },
      error(socket, error) {
        const session = socket.data as SmtpSession | undefined
        if (session) session.closed = true
        console.error('[SMTP] Socket error:', error.message)
      },
    },
  })

  return server
}

function extractAddress(raw: string): string {
  const match = raw.match(/<([^>]*)>/)
  return match ? match[1] : raw.trim()
}

function parseEmail(raw: string, envelopeFrom: string, envelopeTo: string[]): ParsedEmail {
  const id = randomUUID()
  // Normalize line endings
  const normalized = raw.replace(/\r\n/g, '\n')
  const headerEnd = normalized.indexOf('\n\n')
  const headerSection = headerEnd >= 0 ? normalized.slice(0, headerEnd) : normalized
  const bodySection = headerEnd >= 0 ? normalized.slice(headerEnd + 2) : ''

  // Parse headers (handle folded lines)
  const headers: Record<string, string> = {}
  const headerLines = headerSection.replace(/\n([ \t])/g, ' ').split('\n')
  for (const line of headerLines) {
    const colonIdx = line.indexOf(':')
    if (colonIdx > 0) {
      const key = line.slice(0, colonIdx).trim()
      const value = line.slice(colonIdx + 1).trim()
      headers[key.toLowerCase()] = value
    }
  }

  // Parse From
  const fromHeader = headers['from'] || envelopeFrom
  const fromMatch = fromHeader.match(/^"?([^"<]*)"?\s*<?([^>]*)>?$/)
  const from_name = fromMatch?.[1]?.trim() || ''
  const from_addr = fromMatch?.[2]?.trim() || fromHeader.trim()

  // Parse To
  const toHeader = headers['to'] || envelopeTo.join(', ')
  const to_addrs = parseAddressList(toHeader)

  // Parse CC
  const cc_addrs = headers['cc'] ? parseAddressList(headers['cc']) : []

  // Parse subject
  const subject = decodeHeader(headers['subject'] || '(No Subject)')

  // Parse body - handle MIME
  const attachments: ParsedEmail['attachments'] = []
  const bodies = { text: '', html: '' }
  readPart(headers, bodySection, bodies, attachments)

  return {
    id,
    from_addr,
    from_name,
    to_addrs,
    cc_addrs,
    bcc_addrs: envelopeTo.filter(a => !to_addrs.includes(a) && !cc_addrs.includes(a)),
    subject,
    text_body: bodies.text,
    html_body: bodies.html,
    raw,
    size: Buffer.byteLength(raw, 'utf8'),
    attachments,
    headers,
  }
}

/** A Content-Type or Content-Disposition parameter, in its original case. */
function headerParameter(value: string, name: string): string | undefined {
  const match = value.match(new RegExp(`(?:^|;)\\s*${name}\\s*=\\s*(?:"([^"]*)"|([^";\\s]+))`, 'i'))
  return match?.[1] ?? match?.[2]
}

function readPart(
  headers: Record<string, string>,
  body: string,
  bodies: { text: string, html: string },
  attachments: ParsedEmail['attachments'],
  depth = 0,
): void {
  const contentType = headers['content-type'] || 'text/plain'
  const mimeType = contentType.split(';')[0].trim().toLowerCase()
  if (mimeType.startsWith('multipart/')) {
    const boundary = headerParameter(contentType, 'boundary')
    if (!boundary || depth >= 16) return
    for (const part of parseMimeParts(body, boundary)) readPart(part.headers, part.body, bodies, attachments, depth + 1)
    return
  }
  const disposition = headers['content-disposition'] || ''
  const isText = mimeType === 'text/plain' || mimeType === 'text/html'
  if (depth && (/^attachment\b/i.test(disposition) || !isText)) {
    attachments.push({
      name: decodeHeader(headerParameter(disposition, 'filename') ?? headerParameter(contentType, 'name') ?? 'attachment'),
      type: mimeType,
      size: Buffer.byteLength(body, 'utf8'),
      content: body,
    })
    return
  }
  const text = decodeBody(body, headers['content-transfer-encoding'])
  if (mimeType === 'text/html') bodies.html ||= text
  else bodies.text ||= text
}

function parseAddressList(raw: string): string[] {
  return raw.split(',').map(a => {
    const match = a.match(/<([^>]*)>/)
    return match ? match[1].trim() : a.trim()
  }).filter(Boolean)
}

function parseMimeParts(body: string, boundary: string): { headers: Record<string, string>, body: string }[] {
  const parts: { headers: Record<string, string>, body: string }[] = []
  const sep = `--${boundary}`
  const sections = body.split(sep)

  for (let i = 1; i < sections.length; i++) {
    const section = sections[i]
    if (section.startsWith('--')) break // closing boundary

    // Handle both \r\n and \n line endings
    const normalizedSection = section.replace(/\r\n/g, '\n')
    const headerEnd = normalizedSection.indexOf('\n\n')
    if (headerEnd < 0) continue

    const headerSection = normalizedSection.slice(0, headerEnd).replace(/^\n/, '')
    const bodyContent = normalizedSection.slice(headerEnd + 2).replace(/\n$/, '')

    const headers: Record<string, string> = {}
    const headerLines = headerSection.replace(/\n([ \t])/g, ' ').split('\n')
    for (const line of headerLines) {
      const colonIdx = line.indexOf(':')
      if (colonIdx > 0) {
        headers[line.slice(0, colonIdx).trim().toLowerCase()] = line.slice(colonIdx + 1).trim()
      }
    }

    parts.push({ headers, body: bodyContent })
  }

  return parts
}

function decodeQuotedPrintableBytes(input: string): string {
  const bytes: number[] = []
  for (let i = 0; i < input.length; i++) {
    if (input[i] === '=' && i + 2 < input.length && /^[0-9A-Fa-f]{2}$/.test(input.slice(i + 1, i + 3))) {
      bytes.push(Number.parseInt(input.slice(i + 1, i + 3), 16))
      i += 2
    }
    else {
      const encoded = Buffer.from(input[i], 'utf8')
      for (const b of encoded) bytes.push(b)
    }
  }
  return Buffer.from(bytes).toString('utf8')
}

function decodeBody(body: string, encoding?: string): string {
  if (!encoding) return body
  const enc = encoding.toLowerCase().trim()

  if (enc === 'base64') {
    try {
      return Buffer.from(body.replace(/\s/g, ''), 'base64').toString('utf-8')
    } catch {
      return body
    }
  }

  if (enc === 'quoted-printable') {
    return decodeQuotedPrintableBytes(body.replace(/=\r?\n/g, ''))
  }

  return body
}

function decodeHeader(value: string): string {
  // Decode RFC 2047 encoded words: =?charset?encoding?text?=
  return value.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, charset, encoding, text) => {
    void charset
    if (encoding.toUpperCase() === 'B') {
      try { return Buffer.from(text, 'base64').toString('utf-8') } catch { return text }
    }
    if (encoding.toUpperCase() === 'Q') {
      return decodeQuotedPrintableBytes(text.replace(/_/g, ' '))
    }
    return text
  })
}

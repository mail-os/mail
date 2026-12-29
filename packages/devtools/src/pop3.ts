import { StringDecoder } from 'node:string_decoder'
import type { MessageStore, Message } from './store'

export function createPop3Server(opts: {
  port?: number
  hostname?: string
  store: MessageStore
}) {
  const port = opts.port || 1110
  const hostname = opts.hostname || '127.0.0.1'
  const store = opts.store

  interface Session {
    user: string
    authed: boolean
    deleted: Set<string>
    messages: Message[] | null // cached after auth, per RFC 1939
    lineBuf: string
    decoder: StringDecoder
  }

  // Per RFC 1939, message numbers are fixed for the session and never change.
  // Deleted messages remain in the array but are checked via the deleted set.
  function getSnapshot(session: Session): Message[] {
    if (!session.messages) {
      session.messages = store.getMessages({ limit: 10000 }).messages
    }
    return session.messages
  }

  function isDeleted(session: Session, idx: number): boolean {
    const msgs = getSnapshot(session)
    return idx >= 0 && idx < msgs.length && session.deleted.has(msgs[idx].id)
  }

  // RFC 1939: byte-stuff lines starting with '.' by prepending an extra '.'
  function dotStuff(text: string): string {
    return text.replace(/^\.(.)/gm, '..$1').replace(/^\.$/gm, '..')
  }

  const server = Bun.listen({
    hostname,
    port,
    socket: {
      open(socket) {
        socket.data = {
          user: '',
          authed: false,
          deleted: new Set<string>(),
          messages: null,
          lineBuf: '',
          decoder: new StringDecoder('utf8'),
        } as Session
        socket.write('+OK mail-dev POP3 server ready\r\n')
      },
      data(socket, buffer) {
        const session = socket.data as Session
        session.lineBuf += session.decoder.write(Buffer.from(buffer))

        while (true) {
          const nlIdx = session.lineBuf.indexOf('\n')
          if (nlIdx < 0) {
            if (session.lineBuf.length > 4096) {
              session.lineBuf = ''
              socket.write('-ERR Line too long\r\n')
            }
            break
          }
          const rawLine = session.lineBuf.slice(0, nlIdx)
          session.lineBuf = session.lineBuf.slice(nlIdx + 1)
          const commandLine = (rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine).trim()
          if (!commandLine) continue

          const parts = commandLine.split(/\s+/)
          const cmd = parts[0].toUpperCase()

          if (cmd === 'CAPA') {
            socket.write(
              '+OK Capability list follows\r\n'
              + 'USER\r\n'
              + 'TOP\r\n'
              + 'UIDL\r\n'
              + '.\r\n',
            )
          }
          else if (cmd === 'USER') {
            if (!parts[1]) {
              socket.write('-ERR Missing username\r\n')
              continue
            }
            session.user = parts[1]
            socket.write('+OK\r\n')
          }
          else if (cmd === 'PASS') {
            if (!session.user) {
              socket.write('-ERR Send USER first\r\n')
              continue
            }
            session.authed = true
            // Snapshot messages at login time per RFC 1939
            session.messages = store.getMessages({ limit: 10000 }).messages
            socket.write('+OK Logged in\r\n')
          } else if (!session.authed && cmd !== 'QUIT') {
          socket.write('-ERR Not authenticated\r\n')
        } else if (cmd === 'STAT') {
          const msgs = getSnapshot(session)
          let count = 0, totalSize = 0
          for (let i = 0; i < msgs.length; i++) {
            if (!session.deleted.has(msgs[i].id)) {
              count++
              totalSize += msgs[i].size
            }
          }
          socket.write(`+OK ${count} ${totalSize}\r\n`)
        } else if (cmd === 'LIST') {
          const msgs = getSnapshot(session)
          if (parts[1]) {
            const idx = parseInt(parts[1]) - 1
            if (idx >= 0 && idx < msgs.length && !isDeleted(session, idx)) {
              socket.write(`+OK ${idx + 1} ${msgs[idx].size}\r\n`)
            } else {
              socket.write('-ERR No such message\r\n')
            }
          } else {
            let count = 0
            for (const m of msgs) { if (!session.deleted.has(m.id)) count++ }
            let response = `+OK ${count} messages\r\n`
            msgs.forEach((m, i) => {
              if (!session.deleted.has(m.id)) response += `${i + 1} ${m.size}\r\n`
            })
            response += '.\r\n'
            socket.write(response)
          }
        } else if (cmd === 'UIDL') {
          const msgs = getSnapshot(session)
          if (parts[1]) {
            const idx = parseInt(parts[1]) - 1
            if (idx >= 0 && idx < msgs.length && !isDeleted(session, idx)) {
              socket.write(`+OK ${idx + 1} ${msgs[idx].id}\r\n`)
            } else {
              socket.write('-ERR No such message\r\n')
            }
          } else {
            let response = `+OK\r\n`
            msgs.forEach((m, i) => {
              if (!session.deleted.has(m.id)) response += `${i + 1} ${m.id}\r\n`
            })
            response += '.\r\n'
            socket.write(response)
          }
        } else if (cmd === 'RETR') {
          const msgs = getSnapshot(session)
          const idx = parseInt(parts[1]) - 1
          if (idx >= 0 && idx < msgs.length && !isDeleted(session, idx)) {
            const msg = msgs[idx]
            const raw = msg.raw || `From: ${msg.from_addr}\r\nTo: ${JSON.parse(msg.to_addrs).join(', ')}\r\nSubject: ${msg.subject}\r\n\r\n${msg.text_body || msg.html_body}`
            const normalized = raw.replace(/\r?\n/g, '\r\n')
            socket.write(`+OK ${Buffer.byteLength(normalized, 'utf8')} octets\r\n${dotStuff(normalized)}\r\n.\r\n`)
            store.updateMessage(msg.id, { read: 1 })
          } else {
            socket.write('-ERR No such message\r\n')
          }
        } else if (cmd === 'TOP') {
          const msgs = getSnapshot(session)
          const idx = parseInt(parts[1]) - 1
          if (!parts[2] || !/^\d+$/.test(parts[2])) {
            socket.write('-ERR Invalid line count\r\n')
            continue
          }
          const lines = Number.parseInt(parts[2], 10)
          if (idx >= 0 && idx < msgs.length && !isDeleted(session, idx)) {
            const msg = msgs[idx]
            const raw = msg.raw || `From: ${msg.from_addr}\r\nSubject: ${msg.subject}\r\n\r\n${msg.text_body}`
            const normalized = raw.replace(/\r?\n/g, '\r\n')
            const headerEnd = normalized.indexOf('\r\n\r\n')
            if (headerEnd >= 0) {
              const headers = normalized.slice(0, headerEnd + 4)
              const bodyPart = normalized.slice(headerEnd + 4)
              const body = lines > 0 ? bodyPart.split('\r\n').slice(0, lines).join('\r\n') : ''
              socket.write(`+OK\r\n${dotStuff(headers + body)}\r\n.\r\n`)
            } else {
              socket.write(`+OK\r\n${dotStuff(normalized)}\r\n\r\n.\r\n`)
            }
          } else {
            socket.write('-ERR No such message\r\n')
          }
        } else if (cmd === 'DELE') {
          const msgs = getSnapshot(session)
          const idx = parseInt(parts[1]) - 1
          if (idx >= 0 && idx < msgs.length && !isDeleted(session, idx)) {
            session.deleted.add(msgs[idx].id)
            socket.write('+OK Deleted\r\n')
          } else {
            socket.write('-ERR No such message\r\n')
          }
        } else if (cmd === 'RSET') {
          session.deleted.clear()
          socket.write('+OK\r\n')
        } else if (cmd === 'NOOP') {
          socket.write('+OK\r\n')
        } else if (cmd === 'QUIT') {
          // Actually delete marked messages on QUIT
          for (const id of session.deleted) {
            store.deleteMessage(id)
          }
          socket.write('+OK Bye\r\n')
          socket.end()
          return // Stop processing further commands
        } else {
          socket.write('-ERR Unknown command\r\n')
        }
        } // end while complete lines
      },
      close() {},
      error(socket, error) {
        console.error('[POP3] Socket error:', error.message)
      },
    },
  })

  return server
}

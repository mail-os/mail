import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createPop3Server } from './src/pop3'
import { createSmtpServer, type ParsedEmail } from './src/smtp'
import { MessageStore } from './src/store'
import { isSafeOutboundUrl } from './src/utils'

async function sendTcpExchange(port: number, chunks: string[]): Promise<string> {
  return await new Promise((resolve, reject) => {
    let out = ''
    let step = 0
    Bun.connect({
      hostname: '127.0.0.1',
      port,
      socket: {
        data(socket, data) {
          out += Buffer.from(data).toString('utf8')
          if (step < chunks.length) {
            socket.write(chunks[step++])
          }
        },
        close() {
          resolve(out)
        },
        error(_socket, err) {
          reject(err)
        },
      },
    }).catch(reject)
  })
}

test('other websites cannot read captured mail or change settings through the local server', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'devtools-origin-'))
  const free = () => {
    const probe = Bun.listen({ hostname: '127.0.0.1', port: 0, socket: { data() {} } })
    const { port } = probe
    probe.stop(true)
    return String(port)
  }
  const port = free()
  const server = Bun.spawn(['bun', 'server.ts'], {
    cwd: import.meta.dir,
    env: { ...process.env, HOST: '127.0.0.1', PORT: port, SMTP_PORT: free(), POP3_PORT: free(), DB_PATH: join(dir, 'mail.db'), CORS_ORIGIN: '' },
    stdout: 'ignore',
    stderr: 'ignore',
  })
  const base = `http://127.0.0.1:${port}`
  const upgrade = async (origin?: string) => (await fetch(`${base}/ws`, {
    headers: { 'Connection': 'Upgrade', 'Upgrade': 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==', ...(origin ? { Origin: origin } : {}) },
  })).status
  const hook = async (origin?: string) => (await fetch(`${base}/api/v1/webhooks`, {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain', ...(origin ? { Origin: origin } : {}) },
    body: JSON.stringify({ url: 'https://example.com/hook', events: ['*'] }),
  })).status
  try {
    for (let i = 0; i < 100; i++) {
      if (await fetch(`${base}/api/v1/messages`).then(r => r.ok, () => false)) break
      await Bun.sleep(50)
    }
    for (const origin of ['https://evil.example', 'null', 'http://localhost.evil.example']) {
      expect(await upgrade(origin)).toBe(403)
      expect(await hook(origin)).toBe(403)
    }
    expect(await upgrade(`http://localhost:${port}`)).toBe(101)
    expect(await hook(`http://localhost:${port}`)).toBeLessThan(300)
    expect(await hook()).toBeLessThan(300)
  }
  finally {
    server.kill()
    await server.exited
    rmSync(dir, { recursive: true, force: true })
  }
})

test('attachments and nested bodies are read whatever the case of the boundary', async () => {
  const received: ParsedEmail[] = []
  const smtp = createSmtpServer({ hostname: '127.0.0.1', port: 0, onMessage: async (msg) => { received.push(msg) } })
  try {
    const transcript = await sendTcpExchange(smtp.port, ['EHLO client.test\r\n', 'MAIL FROM:<a@example.com>\r\n', 'RCPT TO:<b@example.com>\r\n', 'DATA\r\n', [
      'Subject: Report', 'Content-Type: Multipart/Mixed; Boundary="MixedABC"', '',
      '--MixedABC', 'Content-Type: multipart/related; boundary=RelatedDEF', '',
      '--RelatedDEF', 'Content-Type: multipart/alternative; boundary="AltGHI"', '',
      '--AltGHI', 'Content-Type: text/plain', '', 'Plain body',
      '--AltGHI', 'Content-Type: text/html', '', '<p>HTML body</p>', '--AltGHI--',
      '--RelatedDEF--',
      '--MixedABC', 'Content-Type: application/pdf; name="ignored.pdf"', 'Content-Disposition: attachment; filename="Q4 Report.PDF"', '', 'JVBERi0=',
      '--MixedABC--', '.', 'QUIT', '',
    ].join('\r\n')])
    expect(transcript).toContain('250 2.0.0 Ok: message queued')
    expect(received[0].text_body).toBe('Plain body')
    expect(received[0].html_body).toBe('<p>HTML body</p>')
    expect(received[0].attachments.map(a => [a.name, a.type])).toEqual([['Q4 Report.PDF', 'application/pdf']])
  }
  finally { smtp.stop(true) }
})

describe('devtools security and protocol regressions', () => {
  let tmpDir: string
  let store: MessageStore

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'devtools-test-'))
    store = new MessageStore(join(tmpDir, 'devmail.db'))
  })

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true })
  })

  test('isSafeOutboundUrl blocks loopback, metadata, and private IPs', async () => {
    expect(await isSafeOutboundUrl('http://127.0.0.1:8080/secret')).toBe(false)
    expect(await isSafeOutboundUrl('http://localhost/admin')).toBe(false)
    expect(await isSafeOutboundUrl('http://169.254.169.254/latest/meta-data/')).toBe(false)
    expect(await isSafeOutboundUrl('http://10.0.0.1/internal')).toBe(false)
    expect(await isSafeOutboundUrl('http://[::1]:8025/')).toBe(false)
    expect(await isSafeOutboundUrl('file:///etc/passwd')).toBe(false)
    expect(await isSafeOutboundUrl('https://user:pass@example.com/')).toBe(false)
  })

  test('store.getMessages clamps negative limit instead of passing SQLite LIMIT -1', () => {
    for (let i = 0; i < 3; i++) {
      store.addMessage({
        id: `m-${i}`,
        from_addr: 'a@example.com',
        from_name: 'A',
        to_addrs: '["b@example.com"]',
        cc_addrs: '[]',
        bcc_addrs: '[]',
        subject: `Msg ${i}`,
        text_body: 'hi',
        html_body: '',
        raw: 'Subject: hi\r\n\r\nhi',
        size: 17,
        tags: '[]',
        attachments: '[]',
        headers: '{}',
      })
    }
    const res = store.getMessages({ limit: -1, offset: -5 })
    expect(res.messages).toHaveLength(1)
  })

  test('SMTP preserves multipart charset bodies, decodes UTF-8 QP, and handles pipelined QUIT', async () => {
    const received: ParsedEmail[] = []
    const smtp = createSmtpServer({
      hostname: '127.0.0.1',
      port: 0,
      onMessage: async (msg) => {
        received.push(msg)
      },
    })
    try {
      const boundary = 'b123'
      const body = [
        'From: Alice <alice@example.com>',
        'To: bob@example.com',
        'Subject: =?UTF-8?Q?Caf=C3=A9?=',
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        '',
        `--${boundary}`,
        'Content-Type: text/plain; charset=utf-8',
        'Content-Transfer-Encoding: quoted-printable',
        '',
        'Hello Caf=C3=A9!',
        `--${boundary}`,
        'Content-Type: text/html; charset=utf-8',
        '',
        '<p>Hello HTML</p>',
        `--${boundary}--`,
        '.',
        'QUIT',
        '',
      ].join('\r\n')

      const transcript = await sendTcpExchange(smtp.port, [
        'EHLO client.test\r\n',
        'MAIL FROM:<alice@example.com>\r\n',
        'RCPT TO:<bob@example.com>\r\n',
        'DATA\r\n',
        body,
      ])
      expect(transcript).toContain('250 2.0.0 Ok: message queued')
      expect(transcript).toContain('221 2.0.0 Bye')
      expect(received).toHaveLength(1)
      expect(received[0].subject).toBe('Café')
      expect(received[0].text_body).toBe('Hello Café!')
      expect(received[0].html_body).toBe('<p>Hello HTML</p>')
      expect(received[0].attachments).toHaveLength(0)
    }
    finally {
      smtp.stop(true)
    }
  })

  test('SMTP returns 451 when async onMessage fails', async () => {
    const smtp = createSmtpServer({
      hostname: '127.0.0.1',
      port: 0,
      onMessage: async () => {
        throw new Error('disk full')
      },
    })
    try {
      const transcript = await sendTcpExchange(smtp.port, [
        'HELO client.test\r\n',
        'MAIL FROM:<a@b.com>\r\n',
        'RCPT TO:<c@d.com>\r\n',
        'DATA\r\n',
        'Subject: fail\r\n\r\nbody\r\n.\r\nQUIT\r\n',
      ])
      expect(transcript).toContain('451 4.3.0 Requested action aborted')
      expect(transcript).not.toContain('250 2.0.0 Ok: message queued')
    }
    finally {
      smtp.stop(true)
    }
  })

  test('POP3 requires USER before PASS, rejects negative TOP, and counts UTF-8 octets', async () => {
    const raw = 'From: a@example.com\r\nSubject: Hi\r\n\r\nCafé\r\nLine 2'
    store.addMessage({
      id: 'pop-1',
      from_addr: 'a@example.com',
      from_name: '',
      to_addrs: '["b@example.com"]',
      cc_addrs: '[]',
      bcc_addrs: '[]',
      subject: 'Hi',
      text_body: 'Café\nLine 2',
      html_body: '',
      raw,
      size: Buffer.byteLength(raw, 'utf8'),
      tags: '[]',
      attachments: '[]',
      headers: '{}',
    })
    const pop3 = createPop3Server({ hostname: '127.0.0.1', port: 0, store })
    try {
      const transcript = await sendTcpExchange(pop3.port, [
        'PASS secret\r\n',
        'USER dev\r\n',
        'PASS secret\r\n',
        'TOP 1 -1\r\n',
        'RETR 1\r\n',
        'QUIT\r\n',
      ])
      expect(transcript).toContain('-ERR Send USER first')
      expect(transcript).toContain('-ERR Invalid line count')
      expect(transcript).toContain(`+OK ${Buffer.byteLength(raw, 'utf8')} octets`)
    }
    finally {
      pop3.stop(true)
    }
  })
})

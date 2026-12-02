import { describe, expect, test } from 'bun:test'
import { createMailTransactionalClient } from './transactional'

describe('MailTransactionalClient', () => {
  test('sends transactional payloads to /api/v1/send with bearer token and idempotency key', async () => {
    let seenUrl = ''
    let seenHeaders: Record<string, string> = {}
    let seenBody: Record<string, unknown> = {}

    const fetcher = (async (url: string | URL | Request, init?: RequestInit) => {
      seenUrl = String(url)
      seenHeaders = Object.fromEntries(new Headers(init?.headers).entries())
      seenBody = JSON.parse(String(init?.body ?? '{}'))
      return new Response(JSON.stringify({ id: '42', accepted: true, queuedAt: 1700000000, recipients: 1 }), {
        status: 202,
        headers: { 'content-type': 'application/json' },
      })
    }) as unknown as typeof fetch

    const client = createMailTransactionalClient({
      baseUrl: 'https://mail.stacksjs.com/',
      apiKey: 'secret-token',
      tenant: 'tipami',
      fetch: fetcher,
    })

    const res = await client.send({
      from: { name: 'Tipami', address: 'orders@tipami.org' },
      to: ['customer@example.com'],
      subject: 'Order confirmed',
      text: 'Your order is confirmed.',
      idempotencyKey: 'order-99',
    })

    expect(res.id).toBe('42')
    expect(res.accepted).toBe(true)
    expect(seenUrl).toBe('https://mail.stacksjs.com/api/v1/send')
    expect(seenHeaders.authorization).toBe('Bearer secret-token')
    expect(seenHeaders['idempotency-key']).toBe('order-99')
    expect(seenBody.tenant).toBe('tipami')
  })

  test('queries message delivery status via /api/v1/messages/:id', async () => {
    const fetcher = (async () => new Response(JSON.stringify({
      id: '42',
      from: 'orders@tipami.org',
      to: 'customer@example.com',
      status: 'delivered',
      attempts: 1,
      maxAttempts: 5,
      createdAt: 1700000000,
      updatedAt: 1700000005,
      error: null,
    }), { status: 200 })) as unknown as typeof fetch

    const client = createMailTransactionalClient({
      baseUrl: 'https://mail.stacksjs.com',
      apiKey: 'secret-token',
      fetch: fetcher,
    })

    const status = await client.messageStatus('42')
    expect(status?.status).toBe('delivered')
    expect(status?.attempts).toBe(1)
  })

  test('omits Content-Type on GET and rejects invalid JSON payloads on 2xx responses', async () => {
    let getHeaders: Headers | null = null
    const getClient = createMailTransactionalClient({
      baseUrl: 'https://mail.stacksjs.com',
      apiKey: 'secret-token',
      fetch: (async (_url: string | URL | Request, init?: RequestInit) => {
        getHeaders = new Headers(init?.headers)
        return new Response('null', { status: 200, headers: { 'content-type': 'application/json' } })
      }) as unknown as typeof fetch,
    })

    await expect(getClient.messageStatus('42')).rejects.toThrow('invalid message status response')
    expect(getHeaders!.has('content-type')).toBeFalse()

    const sendClient = createMailTransactionalClient({
      baseUrl: 'https://mail.stacksjs.com',
      fetch: (async () => new Response('<html>proxy</html>', { status: 200 })) as unknown as typeof fetch,
    })

    await expect(sendClient.send({
      from: 'orders@tipami.org',
      to: ['customer@example.com'],
      subject: 'Hello',
      text: 'World',
    })).rejects.toThrow('invalid transactional send response')
  })
})

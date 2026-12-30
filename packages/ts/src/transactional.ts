/**
 * Typed transactional HTTP client for the self-hosted Stacks Mail Server
 * (`POST /api/v1/send` and `GET /api/v1/messages/:id`).
 */

export interface TransactionalAddress {
  name?: string
  address: string
}

export interface TransactionalSendRequest {
  from: TransactionalAddress | string
  to: string[]
  cc?: string[]
  bcc?: string[]
  replyTo?: string[]
  subject: string
  html?: string
  text?: string
  headers?: Record<string, string>
  idempotencyKey?: string
  tenant?: string
}

export interface TransactionalSendResponse {
  id: string
  accepted: boolean
  queuedAt: number
  recipients: number
}

export interface TransactionalMessageStatus {
  id: string
  from: string
  to: string
  status: 'pending' | 'processing' | 'delivered' | 'failed' | 'retry'
  attempts: number
  maxAttempts: number
  createdAt: number
  updatedAt: number
  error?: string | null
}

export interface MailTransactionalClientOptions {
  baseUrl: string
  apiKey?: string
  tenant?: string
  timeoutMs?: number
  fetch?: typeof fetch
}

/**
 * @deprecated The mail server does not serve these endpoints, so every call
 * fails with 404. See https://github.com/mail-os/mail/issues/274.
 */
export class MailTransactionalClient {
  private readonly baseUrl: string
  private readonly apiKey: string
  private readonly tenant: string
  private readonly timeoutMs: number
  private readonly fetcher: typeof fetch

  constructor(options: MailTransactionalClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '')
    this.apiKey = options.apiKey ?? ''
    this.tenant = options.tenant ?? ''
    this.timeoutMs = options.timeoutMs ?? 10_000
    this.fetcher = options.fetch ?? fetch
  }

  private headers(includeContentType: boolean, idempotencyKey?: string): Record<string, string> {
    const out: Record<string, string> = {
      Accept: 'application/json',
    }
    if (includeContentType)
      out['Content-Type'] = 'application/json'
    if (this.apiKey)
      out.Authorization = `Bearer ${this.apiKey}`
    if (idempotencyKey)
      out['Idempotency-Key'] = idempotencyKey
    return out
  }

  private async parseJsonObject(response: Response): Promise<Record<string, unknown> | null> {
    try {
      const parsed: unknown = await response.json()
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed))
        return parsed as Record<string, unknown>
      return null
    }
    catch {
      return null
    }
  }

  async send(request: TransactionalSendRequest): Promise<TransactionalSendResponse> {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      const payload = {
        ...request,
        from: typeof request.from === 'string' ? { address: request.from } : request.from,
        ...(request.tenant || this.tenant ? { tenant: request.tenant || this.tenant } : {}),
      }
      const response = await this.fetcher(`${this.baseUrl}/api/v1/send`, {
        method: 'POST',
        headers: this.headers(true, request.idempotencyKey),
        body: JSON.stringify(payload),
        signal: controller.signal,
        redirect: 'error',
        cache: 'no-store',
      })
      const body = await this.parseJsonObject(response)
      if (!response.ok)
        throw new Error(String(body?.error ?? body?.message ?? `Mail server rejected message (${response.status})`))
      if (!body || typeof body.id !== 'string' || body.id.length === 0)
        throw new Error(`Mail server returned an invalid transactional send response (${response.status})`)
      return {
        id: body.id,
        accepted: Boolean(body.accepted ?? true),
        queuedAt: typeof body.queuedAt === 'number' && Number.isFinite(body.queuedAt)
          ? body.queuedAt
          : Math.floor(Date.now() / 1000),
        recipients: typeof body.recipients === 'number' && Number.isFinite(body.recipients)
          ? body.recipients
          : request.to.length + (request.cc?.length ?? 0) + (request.bcc?.length ?? 0),
      }
    }
    finally {
      clearTimeout(timer)
    }
  }

  async messageStatus(id: string): Promise<TransactionalMessageStatus | null> {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      const response = await this.fetcher(`${this.baseUrl}/api/v1/messages/${encodeURIComponent(id)}`, {
        method: 'GET',
        headers: this.headers(false),
        signal: controller.signal,
        redirect: 'error',
        cache: 'no-store',
      })
      if (response.status === 404)
        return null
      const body = await this.parseJsonObject(response)
      if (!response.ok)
        throw new Error(String(body?.error ?? body?.message ?? `Failed to query message status (${response.status})`))
      if (!body)
        throw new Error(`Mail server returned an invalid message status response (${response.status})`)
      return {
        id: String(body.id ?? id),
        from: String(body.from ?? ''),
        to: String(body.to ?? ''),
        status: String(body.status ?? 'pending') as TransactionalMessageStatus['status'],
        attempts: Number(body.attempts ?? 0),
        maxAttempts: Number(body.maxAttempts ?? 0),
        createdAt: Number(body.createdAt ?? 0),
        updatedAt: Number(body.updatedAt ?? 0),
        error: body.error == null ? null : String(body.error),
      }
    }
    finally {
      clearTimeout(timer)
    }
  }
}

export function createMailTransactionalClient(options: MailTransactionalClientOptions): MailTransactionalClient {
  return new MailTransactionalClient(options)
}

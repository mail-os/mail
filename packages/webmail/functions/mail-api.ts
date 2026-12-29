import type { Upload } from './mail-types'

export class MailApiError extends Error {
  constructor(message: string, readonly status: number, readonly code: string) { super(message) }
}

let pageReads = new AbortController()

export function cancelMailReads(event: Event): void {
  // WebKit cancels outstanding fetches before pagehide. If the page asked
  // the browser to confirm leaving, wait until it actually leaves.
  if (event.defaultPrevented) return
  pageReads.abort()
  // Rotate immediately so cancelled navigations, attachment downloads, or
  // external protocol links (which fire beforeunload without pagehide) never
  // leave subsequent GET/HEAD requests permanently attached to an aborted signal.
  pageReads = new AbortController()
}

export function restoreMailReads(event: PageTransitionEvent): void {
  if (event.persisted) pageReads = new AbortController()
}

export function scopedMailPath(path: string, linked?: string | null): string {
  if (linked == null || !path.startsWith('/webmail/')) return path
  return path + (path.includes('?') ? '&' : '?') + 'linked=' + encodeURIComponent(linked)
}

export function createMailApi(account: () => string | undefined, onAuthError: (error: MailApiError) => void, isCurrent = () => true, linked?: string | null) {
  let pinnedAccount: string | undefined
  let accountChanged = false
  const changed = () => new MailApiError('The signed-in account changed. Reload this tab before continuing.', 409, 'account_changed')

  return async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
    if (accountChanged || !isCurrent()) throw changed()
    const headers = new Headers(options.headers)
    const username = account()
    if (username && pinnedAccount && username !== pinnedAccount) {
      accountChanged = true
      const error = changed()
      onAuthError(error)
      throw error
    }
    pinnedAccount ||= username
    if (pinnedAccount) headers.set('X-Webmail-Account', encodeURIComponent(pinnedAccount))
    if (options.body && typeof options.body === 'string') headers.set('Content-Type', 'application/json')
    const method = options.method?.toUpperCase() ?? 'GET'
    let signal = options.signal
    if (method === 'GET' || method === 'HEAD')
      signal = signal ? AbortSignal.any([pageReads.signal, signal]) : pageReads.signal
    const response = await fetch(scopedMailPath(path, linked), { ...options, headers, signal, credentials: 'same-origin', cache: 'no-store' })
    const result = await response.json().catch(() => ({}))
    signal?.throwIfAborted()
    if (accountChanged || !isCurrent()) throw changed()
    if (!response.ok) {
      const error = new MailApiError(result.message || 'The request failed. Please try again.', response.status, result.code || result.error || 'request_failed')
      if (error.code === 'account_changed' || (linked != null && error.code === 'linked_account_unavailable')) accountChanged = true
      if (error.status === 401 || accountChanged) onAuthError(error)
      throw error
    }
    return result as T
  }
}

/** Upload progress is distinct from the server acknowledgement at completion. */
export function uploadAttachment(file: File, account: string, progress: (value: number) => void, signal: AbortSignal, uploadId: string, linked?: string | null): Promise<Upload> {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest()
    const params = new URLSearchParams({ filename: file.name, contentType: file.type.split(';')[0].trim() || 'application/octet-stream', uploadId })
    request.open('POST', scopedMailPath(`/webmail/api/uploads?${params}`, linked))
    request.withCredentials = true
    request.setRequestHeader('Content-Type', 'application/octet-stream')
    request.setRequestHeader('X-Webmail-Account', encodeURIComponent(account))
    request.upload.onprogress = event => { if (event.lengthComputable) progress(Math.min(100, Math.round(event.loaded / event.total * 100))) }
    const abort = () => request.abort()
    const cleanup = () => signal.removeEventListener('abort', abort)
    request.onload = () => {
      cleanup()
      let result: { message?: string, code?: string, error?: string } & Partial<Upload>
      try { result = JSON.parse(request.responseText) }
      catch { reject(new Error('The upload response could not be read. Retry this attachment.')); return }
      if (request.status < 200 || request.status >= 300) { reject(new MailApiError(result.message || 'Attachment upload failed.', request.status, result.code || result.error || 'upload_failed')); return }
      if (!result.uploadId || typeof result.size !== 'number') { reject(new Error('The server did not confirm this attachment.')); return }
      resolve(result as Upload)
    }
    request.onerror = () => { cleanup(); reject(new Error('Upload interrupted. Check your connection and retry.')) }
    request.onabort = () => { cleanup(); reject(new DOMException('Upload cancelled', 'AbortError')) }
    request.ontimeout = () => { cleanup(); reject(new Error('Upload timed out. Retry this attachment.')) }
    request.timeout = 180000
    signal.addEventListener('abort', abort, { once: true })
    if (signal.aborted) { cleanup(); reject(new DOMException('Upload cancelled', 'AbortError')); return }
    request.send(file)
  })
}

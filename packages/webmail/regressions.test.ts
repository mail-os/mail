import { describe, expect, test } from 'bun:test'
import { cancelMailReads, createMailApi } from './functions/mail-api'
import { linkedFilesInText } from './functions/mail-public-links'
import { useRecipientEditor } from './functions/use-recipient-editor'
import { alarmsInWindow, expandSeries } from './functions/calendar-recurrence'
import type { CalendarEvent } from './functions/calendar-types'

const token = 'a'.repeat(64)

describe('webmail regressions', () => {
  test('cancelMailReads rotates controller so future GET requests are not permanently aborted', async () => {
    const originalFetch = globalThis.fetch
    let seenAborted: boolean | undefined
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      seenAborted = init?.signal?.aborted
      return Response.json({ ok: true })
    }) as typeof fetch
    try {
      cancelMailReads(new Event('beforeunload'))
      const api = createMailApi(() => 'alice@example.com', () => {})
      const res = await api<{ ok: boolean }>('/webmail/api/ping')
      expect(res.ok).toBe(true)
      expect(seenAborted).toBe(false)
    }
    finally {
      globalThis.fetch = originalFetch
    }
  })

  test('linkedFilesInText rejects external origins and keeps same-origin links', () => {
    const text = [
      `https://mail.example.com/file-link#token=${token}`,
      `https://evil.example/file-link#token=${'b'.repeat(64)}`,
    ].join('\n')
    expect(linkedFilesInText(text, 'https://mail.example.com')).toEqual([
      `https://mail.example.com/file-link#token=${token}`,
    ])
    expect(linkedFilesInText(text, undefined)).toEqual([])
  })

  test('useRecipientEditor quotes display names with commas so editing round-trips cleanly', () => {
    const editor = useRecipientEditor(async () => [])
    editor.chooseContact('to', { name: 'Doe, Jane', address: 'jane@example.com' })
    expect(editor.toRecipients()[0].raw).toBe('"Doe, Jane" <jane@example.com>')
    editor.editRecipient('to', 0)
    editor.commit('to')
    expect(editor.toRecipients()).toHaveLength(1)
    expect(editor.toRecipients()[0].valid).toBe(true)
    expect(editor.toRecipients()[0].address).toBe('jane@example.com')
    editor.destroy()
  })

  test('floating RRULE with UNTIL in DST spring-forward gap terminates instead of recursing indefinitely', () => {
    const ics = [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'BEGIN:VEVENT',
      'UID:gap-until',
      'DTSTART:20260306T023000',
      'DTEND:20260306T030000',
      'RRULE:FREQ=DAILY;UNTIL=20260308T023000',
      'SUMMARY:Gap Until',
      'END:VEVENT',
      'END:VCALENDAR',
    ].join('\r\n')
    const event: CalendarEvent = {
      id: 1,
      calendar_id: 1,
      summary: 'Gap Until',
      location: null,
      start: 0,
      end: 0,
      all_day: false,
      recurrence_rule: 'FREQ=DAILY;UNTIL=20260308T023000',
      recurring: true,
      status: 'confirmed',
      etag: '',
    }
    const start = Date.parse('2026-03-05T00:00:00Z') / 1000
    const end = Date.parse('2026-03-20T00:00:00Z') / 1000
    const occurrences = expandSeries(event, ics, 'America/New_York', start, end, { remaining: 500 })
    expect(occurrences).toHaveLength(2)
  })

  test('day-before reminder landing in DST spring-forward gap still fires', () => {
    const ics = [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'BEGIN:VEVENT',
      'UID:gap-alarm',
      'DTSTART;TZID=America/New_York:20260309T023000',
      'DTEND;TZID=America/New_York:20260309T030000',
      'SUMMARY:Morning check',
      'BEGIN:VALARM',
      'ACTION:DISPLAY',
      'DESCRIPTION:Reminder',
      'TRIGGER:-P1D',
      'END:VALARM',
      'END:VEVENT',
      'END:VCALENDAR',
    ].join('\r\n')
    const event: CalendarEvent = {
      id: 1,
      calendar_id: 1,
      summary: 'Morning check',
      location: null,
      start: 0,
      end: 0,
      all_day: false,
      recurrence_rule: null,
      recurring: false,
      status: 'confirmed',
      etag: '',
    }
    const start = Date.parse('2026-03-08T00:00:00Z') / 1000
    const end = Date.parse('2026-03-09T12:00:00Z') / 1000
    const alarms = alarmsInWindow(event, ics, 'America/New_York', start, end, { remaining: 500 })
    expect(alarms).toHaveLength(1)
  })
})

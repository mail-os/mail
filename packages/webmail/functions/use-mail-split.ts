import { state } from '@stacksjs/stx'

const storageKey = 'mail.message-list-width'
const minimum = 30
const maximum = 55
const defaultWidth = 34

export function useMailSplit() {
  const width = state(defaultWidth)
  let drag: { id: number, start: number, width: number, columns: number, direction: number } | null = null

  function setWidth(value: number): void {
    width.set(Math.min(maximum, Math.max(minimum, Math.round(value))))
  }
  function restore(): void {
    try {
      const saved = globalThis.localStorage.getItem(storageKey)
      if (saved !== null && Number.isFinite(Number(saved))) setWidth(Number(saved))
    }
    catch { /* Storage can be disabled by the host. */ }
  }
  function persist(): void {
    try { globalThis.localStorage.setItem(storageKey, String(width())) }
    catch { /* Resizing still works when storage is disabled. */ }
  }
  function reset(): void {
    width.set(defaultWidth)
    persist()
  }
  function start(event: PointerEvent): void {
    const handle = event.currentTarget as HTMLElement
    const columns = handle.closest('.wm-columns')?.clientWidth
    if (event.button !== 0 || drag || !columns) return
    handle.setPointerCapture(event.pointerId)
    drag = { id: event.pointerId, start: event.clientX, width: width(), columns, direction: getComputedStyle(handle).direction === 'rtl' ? -1 : 1 }
  }
  function move(event: PointerEvent): void {
    if (drag?.id !== event.pointerId) return
    setWidth(drag.width + (event.clientX - drag.start) * drag.direction * 100 / drag.columns)
  }
  function stop(event: PointerEvent): void {
    if (drag?.id !== event.pointerId) return
    drag = null
    persist()
  }
  function keydown(event: KeyboardEvent): void {
    const direction = getComputedStyle(event.currentTarget as HTMLElement).direction === 'rtl' ? -1 : 1
    const values: Record<string, number> = { ArrowLeft: width() - direction * 2, ArrowRight: width() + direction * 2, Home: minimum, End: maximum }
    if (!Object.hasOwn(values, event.key)) return
    event.preventDefault()
    setWidth(values[event.key])
    persist()
  }

  return { width, minimum, maximum, restore, reset, start, move, stop, keydown }
}

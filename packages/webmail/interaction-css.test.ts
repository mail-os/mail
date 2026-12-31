import { beforeAll, describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { buildWebmail, composeStylesheet } from './build'
import { INTERACTION_CSS, INTERACTION_SHORTCUTS, INTERACTIVE } from './interaction-css'

/**
 * The interaction contract for Mail webmail: how links, buttons, tabs,
 * disclosures, and focus rings move between rest, hover, press, and focus.
 * scripts/validate-interactions.ts measures the built pages in Chrome; this
 * pins the stylesheet rules that make those measurements pass.
 */
const flat = (css: string) => css.replace(/\s+/g, ' ')
const rawSheet = readFileSync(join(import.meta.dir, 'public/styles.css'), 'utf8')
const sheet = flat(rawSheet)
const composed = flat(new TextDecoder().decode(composeStylesheet(rawSheet)))
const distStylesPath = join(import.meta.dir, '../zig/src/api/webmail_dist/styles.css')
const ND = ':not(:disabled, [aria-disabled="true"])'

beforeAll(buildWebmail)

describe('the interaction baseline', () => {
  it('composes right after the appearance tokens and ahead of component rules', () => {
    const baseline = flat(INTERACTION_CSS.trim())
    const paletteEnd = composed.indexOf('--scrim:')
    const baselineAt = composed.indexOf(baseline)
    const resetAt = composed.indexOf('* { box-sizing: border-box; }')
    expect(paletteEnd).toBeGreaterThan(-1)
    expect(baselineAt).toBeGreaterThan(paletteEnd)
    expect(resetAt).toBeGreaterThan(baselineAt)

    const built = flat(readFileSync(distStylesPath, 'utf8'))
    expect(built).toContain(baseline)
  })

  it('declares one 150ms ease-in-out token on html and eases paint, never layout', () => {
    const css = flat(INTERACTION_CSS)
    expect(css).toContain('html { --t-interactive: 150ms ease-in-out; }')
    expect(css).not.toMatch(/:root\s*\{[^}]*--t-interactive/)
    expect(css).toContain(`:where(${INTERACTIVE}) { transition-property: color, background-color, border-color, opacity, box-shadow, text-decoration-color, transform, translate, scale, filter; transition-duration: 150ms; transition-timing-function: ease-in-out; }`)
    expect(css).not.toMatch(/transition-property:[^;]*\b(width|height)\b/)
  })

  it('keeps paint fades under reduced motion and gates movement behind no-preference', () => {
    const css = flat(INTERACTION_CSS)
    expect(css).toContain('@media (prefers-reduced-motion: no-preference)')
    expect(css).toContain('translate: 2px 0;')
    expect(css).toContain('@media (prefers-reduced-motion: reduce) { :where(')
    expect(css).toContain('transition-property: color, background-color, border-color, opacity, box-shadow, text-decoration-color;')
  })

  it('disables pointer cursor and movement on disabled controls', () => {
    const css = flat(INTERACTION_CSS)
    expect(css).toContain('cursor: not-allowed;')
    expect(css).toContain('translate: none !important; scale: none !important; filter: none !important;')
  })

  it('exports the shared HQ link shortcuts', () => {
    expect(Object.keys(INTERACTION_SHORTCUTS)).toEqual(['link-underline', 'link-quiet', 'link-fade'])
    expect(INTERACTION_SHORTCUTS['link-underline']).toContain('text-decoration-color')
    expect(INTERACTION_SHORTCUTS['link-quiet']).toContain('hover:[opacity:0.85]')
    expect(INTERACTION_SHORTCUTS['link-fade']).toBe('hover:[opacity:0.85]')
  })
})

describe('webmail button, link, disclosure, and focus refinements', () => {
  it('primary buttons shift gradient and glow on hover, press on active, and stay static while disabled', () => {
    expect(sheet).toContain('.wm-rules-primary.wm-action):enabled:not([aria-disabled="true"])')
    expect(sheet).toContain('0 6px 16px -8px color-mix(in srgb, var(--primary) 75%, transparent)')
    expect(sheet).toContain('inset 0 1px 2px rgb(0 0 0 / .22)')
    expect(sheet).toContain('button:disabled { opacity: .5; cursor: not-allowed; }')
  })

  it('secondary and ghost buttons fill and cast a soft shadow, never only swapping border-color', () => {
    expect(sheet).toContain(`.login .login-secondary:hover${ND} { background: var(--accent-soft); border-color: var(--accent-button-border);`)
    expect(sheet).toContain(`.wm-action:hover:where(${ND}) { background-color: var(--control-hover); box-shadow:`)
    expect(sheet).toContain(`.wm-action--danger:hover${ND} { background: var(--danger-soft);`)
    expect(sheet).toContain(`.wm-action--accent:hover${ND} { background: var(--selected);`)
  })

  it('lifts and presses controls only when motion is allowed, using translate and scale', () => {
    const motion = sheet.slice(sheet.indexOf('@media (prefers-reduced-motion: no-preference)'))
    expect(motion).toContain('translate: 0 -1px;')
    expect(motion).toContain('translate: 0 0; scale: 0.985;')
    expect(motion).toContain('scale: 0.97;')
    expect(motion).toContain('translate: -2px 0;')
  })

  it('links use smooth underline color easing and disclosures ease their chevrons', () => {
    expect(sheet).toContain('.login-link { color: var(--accent); font-weight: 600; text-decoration: underline; text-decoration-thickness: 1px; text-underline-offset: 4px; text-decoration-color: transparent; }')
    expect(sheet).toContain('.health-nav a, .calendar-nav a { text-decoration: underline;')
    expect(sheet).toContain('.wm-disclosure-indicator, .wm-install-chevron, .wm-mailboxes-indicator, .calendar-actions-toggle .mail-icon { transition: transform var(--t-interactive), color var(--t-interactive); }')
    expect(sheet).toContain('.wm-team-panel summary:hover { background: var(--hover); color: var(--accent); }')
  })

  it('keeps compose button focus ring outside the blue fill so contrast clears 3:1', () => {
    expect(sheet).toContain('--focus-ring: var(--accent);')
    expect(sheet).toContain('.wm-compose-btn:focus-visible { outline-offset: 2px; }')
    expect(sheet).not.toContain('.wm-compose-btn:focus-visible, .wm-folder:focus-visible')
  })

  it('never transitions layout width or height', () => {
    expect(composed).not.toMatch(/transition(?:-property)?:[^;]*\b(width|height)\b/)
  })
})

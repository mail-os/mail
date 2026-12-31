/**
 * How every link and control in Mail webmail eases between states: hover, press, focus.
 *
 * One shared baseline, composed into the fingerprinted styles.css right after
 * the appearance tokens and ahead of every component rule. Two principles shape it:
 *
 * 1. The baseline uses `:where()`, so it has zero specificity. Any component rule
 *    that names its own transition, focus ring, or cursor keeps it; this only
 *    fills the gaps so no link, button, or disclosure snaps abruptly.
 *
 * 2. Movement (a lift, a press, an arrow nudge) lives under
 *    `prefers-reduced-motion: no-preference`. With reduced motion requested,
 *    colors and fills still ease over 150ms ease-in-out, because a fade is not
 *    motion, while translate, scale, and transform motion drop out. Individual
 *    `translate` and `scale` properties are used instead of `transform`, so a
 *    nudge never clobbers a transform an element carries for layout or rotation.
 *
 * The timing token sits on `html`, not `:root`, so it stays scoped cleanly from
 * appearance palette tokens.
 *
 * packages/webmail/interaction-css.test.ts holds the stylesheet contract and
 * scripts/validate-interactions.ts measures it in headless Chrome.
 */

/** Everything a pointer or keyboard can act on. */
export const INTERACTIVE = 'a[href], button, summary, [role="button"], [role="tab"], input[type="submit"], input[type="button"], label[for]'

export const INTERACTION_CSS = `
html { --t-interactive: 150ms ease-in-out; }

:where(${INTERACTIVE}) {
  transition-property: color, background-color, border-color, opacity, box-shadow, text-decoration-color, transform, translate, scale, filter;
  transition-duration: 150ms;
  transition-timing-function: ease-in-out;
}

/* Trailing arrows lead the eye toward where a link or button goes. */
:where([class*="i-hugeicons-arrow-right"], [class*="i-hugeicons-arrow-up-right"], [class*="i-hugeicons-link-forward"], .mail-icon[data-icon="arrow-right"], .mail-icon[data-icon="right"]:not(.wm-disclosure-indicator)) {
  display: inline-block;
  transition: translate 150ms ease-in-out;
}

:where(${INTERACTIVE}, input, select, textarea):focus-visible {
  outline: 2px solid var(--focus-ring, var(--accent, currentColor));
  outline-offset: 2px;
}

:where(button, [role="button"], input[type="submit"], input[type="button"]):is(:disabled, [aria-disabled="true"]) {
  cursor: not-allowed;
}

:where(button, a, [role="button"], input):is(:disabled, [aria-disabled="true"]):is(:hover, :active) {
  translate: none !important;
  scale: none !important;
  filter: none !important;
}

@media (prefers-reduced-motion: no-preference) {
  :where(a, button, [role="button"]):not(:disabled, [aria-disabled="true"]):hover > :where([class*="i-hugeicons-arrow-right"], [class*="i-hugeicons-arrow-up-right"], [class*="i-hugeicons-link-forward"], .mail-icon[data-icon="arrow-right"], .mail-icon[data-icon="right"]:not(.wm-disclosure-indicator)):last-child {
    translate: 2px 0;
  }
}

@media (prefers-reduced-motion: reduce) {
  :where(${INTERACTIVE}) {
    transition-property: color, background-color, border-color, opacity, box-shadow, text-decoration-color;
  }
}
`

/**
 * Shared link styles matching the HQ interaction system.
 *
 *   link-underline  an underline at 40% that fills to the text color on hover
 *   link-quiet      no underline at rest; one eases in and the text dims slightly
 *   link-fade       a logo or wordmark: a quiet dim, never a color swap
 */
export const INTERACTION_SHORTCUTS: Record<string, string> = {
  'link-underline': '[text-decoration-line:underline] [text-decoration-thickness:1px] [text-underline-offset:4px] '
    + '[text-decoration-color:color-mix(in_srgb,currentColor_40%,transparent)] hover:[text-decoration-color:currentColor]',
  'link-quiet': '[text-decoration-line:underline] [text-decoration-thickness:1px] [text-underline-offset:4px] '
    + '[text-decoration-color:transparent] hover:[text-decoration-color:currentColor] hover:[opacity:0.85]',
  'link-fade': 'hover:[opacity:0.85]',
}

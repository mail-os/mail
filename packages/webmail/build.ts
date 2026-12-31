/** Compile stx pages and embed their runtime and ts-css in the mail binary. */
import { renderTemplate } from '@stacksjs/stx'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { Script } from 'node:vm'
import { calendarTimeZoneCatalog } from './build-calendar-timezones'
import { INTERACTION_CSS } from './interaction-css'

const resetMarker = '\n* { box-sizing: border-box; }'

export function composeStylesheet(baseCss: string): Uint8Array {
  const index = baseCss.indexOf(resetMarker)
  const combined = index === -1
    ? `${INTERACTION_CSS.trim()}\n\n${baseCss}`
    : `${baseCss.slice(0, index)}\n${INTERACTION_CSS.trim()}\n${baseCss.slice(index)}`
  return new TextEncoder().encode(combined)
}

export function stylesheetUrl(styles: Uint8Array): string {
  const hash = new Bun.CryptoHasher('sha256').update(styles).digest('hex').slice(0, 16)
  return `/styles.css?v=${hash}`
}

export const webmailPages = ['index', 'login', 'recover', 'status', 'calendar', 'shared', 'combined', 'snapshot', 'file-link', 'mailboxes'] as const
export const webmailAppPages = new Set(['index', 'login', 'calendar', 'shared', 'combined'])
export const webmailAppAssets: Record<string, string> = {
  'mail.webmanifest': 'application/manifest+json; charset=utf-8',
  'mail-icon-192.png': 'image/png',
  'mail-icon-512.png': 'image/png',
  'mail-icon-maskable.png': 'image/png',
}

const webmailIcon = '<link rel="icon" href="/mail-icon-192.png" sizes="192x192" type="image/png">'
const webmailAppHead = [
  '<link rel="manifest" href="/mail.webmanifest">',
  '<link rel="apple-touch-icon" href="/mail-icon-maskable.png">',
  '<meta name="theme-color" content="#f6f7f9" media="(prefers-color-scheme: light)">',
  '<meta name="theme-color" content="#191a1e" media="(prefers-color-scheme: dark)">',
].join('\n  ')

const root = import.meta.dir

function renderWebmailPage(page: typeof webmailPages[number]): Promise<string> {
  return renderTemplate(join(root, `pages/${page}.stx`), {
    injectCSS: true,
    options: { componentsDir: join(root, 'components') },
  })
}

export async function buildWebmail(): Promise<void> {
  const dist = join(root, '../zig/src/api/webmail_dist')
  const styles = composeStylesheet(await readFile(join(root, 'public/styles.css'), 'utf8'))
  const snapshotIconData = await readFile(join(root, 'public/mail-icon-192.png'), 'base64')
  const snapshotIcon = webmailIcon.replace('/mail-icon-192.png', `data:image/png;base64,${snapshotIconData}`)
  await mkdir(dist, { recursive: true })
  for (const page of webmailPages) {
    const html = await renderWebmailPage(page)
    if (!html.includes('data-stx') || html.includes('<script client>'))
      throw new Error(`STX did not compile ${page}`)
    if (html.includes('__stxModules[')) {
      const registry = html.match(/<script\b[^>]*data-stx-modules[^>]*>([\s\S]*?)<\/script>/)
      if (!registry)
        throw new Error(`STX did not bundle the client module registry for ${page}`)
      new Script(registry[1], { filename: `${page}.html (stx module registry)` })
    }
    const styled = html.replace('href="/styles.css"', `href="${stylesheetUrl(styles)}"`)
    const compiled = styled.replace(/<head>[^]*?<\/head>/i, (head) => {
      // The public snapshot only permits data images, including its tab icon.
      const defaultIcon = page === 'snapshot' ? snapshotIcon : webmailIcon
      const icon = /<link\b[^>]*\brel="icon"/.test(head) ? '' : `  ${defaultIcon}\n`
      const appHead = webmailAppPages.has(page) ? `  ${webmailAppHead}\n` : ''
      return head.replace('</head>', `${icon}${appHead}</head>`)
    })
    await writeFile(join(dist, `${page}.html`), compiled)
  }
  await writeFile(join(dist, 'styles.css'), styles)
  for (const name of ['mail-notifications.js', ...Object.keys(webmailAppAssets)])
    await copyFile(join(root, 'public', name), join(dist, name))
  await writeFile(join(dist, 'calendar_timezones.ics'), calendarTimeZoneCatalog())
}

if (import.meta.main) {
  buildWebmail().catch((error) => {
    // eslint-disable-next-line no-console
    console.error(error)
    process.exitCode = 1
  })
}

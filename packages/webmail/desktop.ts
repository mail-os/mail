import { resolveCraftExecutablePath } from '@stacksjs/desktop'
import { macOSInfoPlist } from 'craft-native/package'
import { copyFile, mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { version } from './package.json'

export function webmailOrigin(value: string): string {
  const url = new URL(value)
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if ((url.protocol !== 'https:' && !(loopback && url.protocol === 'http:'))
    || url.username || url.password || url.pathname !== '/' || url.search || url.hash)
    throw new Error('MAIL_WEBMAIL_URL must be a webmail origin using HTTPS or loopback HTTP.')
  return url.origin
}

async function run(command: string[]): Promise<void> {
  const process = Bun.spawn(command, { stdout: 'inherit', stderr: 'inherit' })
  const code = await process.exited
  if (code !== 0) throw new Error(`${command[0]} exited with status ${code}`)
}

async function buildAndOpenMail(): Promise<void> {
  if (process.platform !== 'darwin') throw new Error('The Mail desktop app currently targets macOS.')
  const origin = webmailOrigin(process.env.MAIL_WEBMAIL_URL ?? 'https://mail.stacksjs.com')
  const runtime = resolveCraftExecutablePath(process.env.CRAFT_BIN, 'webview')
  const profile = Bun.spawnSync([runtime, '--runtime-profile']).stdout.toString().trim()
  const release = Bun.spawnSync([runtime, '--version']).stdout.toString().match(/craft version (\d+)\.(\d+)\.(\d+)/)
  if (profile !== 'webview' || !release || (Number(release[1]) === 0 && Number(release[2]) === 0 && Number(release[3]) < 589))
    throw new Error('Install Craft 0.0.589 or later and select its craft-webview runtime.')

  const name = 'Mail OS'
  const bundleId = 'org.mail-os.desktop'
  const app = join(import.meta.dir, 'dist', `${name}.app`)
  const contents = join(app, 'Contents')
  const resources = join(contents, 'Resources')
  const executable = join(contents, 'MacOS', name)
  await mkdir(join(contents, 'MacOS'), { recursive: true })
  await mkdir(resources, { recursive: true })
  await copyFile(runtime, executable)
  await Bun.write(join(contents, 'Info.plist'), macOSInfoPlist({ name, bundleId, version, iconName: 'Mail', category: 'public.app-category.productivity' }))
  await Bun.write(join(resources, 'craft.json'), JSON.stringify({
    url: `${origin}/`, title: 'Mail', appName: name, frameAutosave: bundleId,
    width: 1260, height: 840, devTools: false, capabilities: [],
    persistentStorage: true, webSidebarMaterial: true, webSidebarWidth: 218, webChromeControls: false,
  }))

  const temp = await mkdtemp(join(tmpdir(), 'mail-icon-'))
  try {
    const iconset = join(temp, 'Mail.iconset')
    const icon = join(import.meta.dir, 'public', 'mail-icon-512.png')
    await mkdir(iconset)
    for (const size of [16, 32, 128, 256, 512]) {
      const standard = join(iconset, `icon_${size}x${size}.png`)
      const hiDpi = join(iconset, `icon_${size}x${size}@2x.png`)
      await run(['sips', '-z', String(size), String(size), icon, '--out', standard])
      await run(['sips', '-z', String(size * 2), String(size * 2), icon, '--out', hiDpi])
    }
    await run(['iconutil', '-c', 'icns', '-o', join(resources, 'Mail.icns'), iconset])
  }
  finally { await rm(temp, { recursive: true, force: true }) }
  await run(['codesign', '--force', '--sign', '-', app])
  if (!process.argv.includes('--build-only'))
    await run(['open', app, '--args', '--persistent-storage', '--web-sidebar-material', '--web-sidebar-width', '218', '--no-web-chrome-controls'])
}

if (import.meta.main) {
  buildAndOpenMail().catch((error) => {
    // eslint-disable-next-line no-console
    console.error(error.message)
    process.exitCode = 1
  })
}

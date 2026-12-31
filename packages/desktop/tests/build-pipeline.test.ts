import { loadMacosDesktop, loadWebviewDesktop, validateMacosDesktop } from '@stacksjs/desktop-build'
import { describe, expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  compressHomeAppBundleZstd,
  ensurePackagedApiUrl,
  HOME_APP_ASSETS,
  THIN_MACOS_LAUNCHER_C,
} from '../scripts/home-app-bundle'

describe('desktop build pipeline helpers', () => {
  test('defines checksum-verified home-app targets and compresses bundles', () => {
    expect(HOME_APP_ASSETS['darwin-arm64'].sha256).toHaveLength(64)
    const compressed = compressHomeAppBundleZstd('console.log("mail-os");\n'.repeat(20))
    expect(compressed.byteLength).toBeGreaterThan(0)
    expect(compressed.byteLength).toBeLessThan(120)
  })

  test('thin macOS launcher exports STACKS_DESKTOP_AGENT_MANIFEST and execs agent.js', () => {
    expect(THIN_MACOS_LAUNCHER_C).toContain('STACKS_DESKTOP_AGENT_MANIFEST')
    expect(THIN_MACOS_LAUNCHER_C).toContain('/Resources/agent.js')
    expect(THIN_MACOS_LAUNCHER_C).toContain('/Resources/desktop-agent.json')
  })

  test('injects local agent apiUrl into packaged craft-app.json when missing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'mail-craft-app-'))
    try {
      const file = join(dir, 'craft-app.json')
      writeFileSync(file, JSON.stringify({ title: 'Mail OS', route: 'Main' }))
      expect(ensurePackagedApiUrl(file, 47910)).toBe(true)
      const parsed = JSON.parse(readFileSync(file, 'utf8')) as { apiUrl?: string }
      expect(parsed.apiUrl).toBe('http://127.0.0.1:47910')
      expect(ensurePackagedApiUrl(file, 47911)).toBe(false)
    }
    finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('infers desktop version and standard macOS defaults from package.json', async () => {
    const pkgRoot = resolve(import.meta.dir, '..')
    const pkg = JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8')) as { version: string }
    const macos = await loadMacosDesktop(pkgRoot, pkg.version)
    const webview = await loadWebviewDesktop(pkgRoot, pkg.version)

    expect(macos).not.toBeNull()
    expect(macos!.version).toBe(pkg.version)
    expect(macos!.buildNumber).toBe(pkg.version)
    expect(macos!.minimumSystemVersion).toBe('13.0')
    expect(macos!.category).toBe('public.app-category.productivity')
    expect(macos!.initialScreen).toBe('Main')
    expect(macos!.sandbox).toBe(true)
    expect(validateMacosDesktop(macos!)).toEqual([])

    expect(webview).not.toBeNull()
    expect(webview!.version).toBe(pkg.version)
    expect(webview!.window.title).toBe('Mail OS')
    expect(webview!.window.width).toBe(1280)
    expect(webview!.agent.views).toBe('resources/desktop')
  })
})

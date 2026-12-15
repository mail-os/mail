import { describe, expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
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
})

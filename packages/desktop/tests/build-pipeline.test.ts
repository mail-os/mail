import { describe, expect, test } from 'bun:test'
import { compressHomeAppBundleZstd, HOME_APP_ASSETS, THIN_MACOS_LAUNCHER_C } from '../scripts/home-app-bundle'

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
})

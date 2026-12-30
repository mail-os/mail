import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, test } from 'bun:test'
import { bumpxArgs, ciProblem, findVersionDrift, isVersionBump, readManifestVersion, readManifestVersions, VERSIONED_MANIFESTS } from './release'

const root = resolve(import.meta.dir, '..')

describe('mail release', () => {
  test('reads versions out of both manifest flavours', () => {
    expect(readManifestVersion('packages/zig/build.zig.zon', '.{ .version = "0.4.2", }')).toBe('0.4.2')
    expect(readManifestVersion('package.json', '{ "version": "0.4.2" }')).toBe('0.4.2')
  })

  test('reports every manifest that drifted away from the root version', () => {
    expect(findVersionDrift({ 'package.json': '1.0.0', 'packages/ts/package.json': '1.0.0' })).toEqual([])
    expect(findVersionDrift({ 'package.json': '1.0.0', 'packages/ts/package.json': '0.9.0' }))
      .toEqual(['packages/ts/package.json is 0.9.0, expected 1.0.0'])
  })

  // The guard that matters: bumpx skips a drifted manifest silently, so this
  // failing in CI is the only thing standing between drift and a stale release.
  test('every manifest is in lockstep today', () => {
    expect(findVersionDrift(readManifestVersions(root))).toEqual([])
  })

  test('confines bumpx to the listed manifests', () => {
    const args = bumpxArgs('patch', [])
    expect(args).toContain('--no-recursive')
    expect(args[args.indexOf('--files') + 1]).toBe(VERSIONED_MANIFESTS.join(','))
    expect(args).toContain('--yes')
  })

  test('releases only what CI passed, by its newest run', () => {
    const passed = { status: 'completed', conclusion: 'success', createdAt: '2026-12-30T01:00:00Z' }
    const failed = { status: 'completed', conclusion: 'failure', createdAt: '2026-12-30T02:00:00Z' }
    const running = { status: 'in_progress', conclusion: null, createdAt: '2026-12-30T03:00:00Z' }
    expect(ciProblem([])).toBe('CI has not run')
    expect(ciProblem([passed])).toBeUndefined()
    expect(ciProblem([passed, failed])).toBe('CI ended with failure')
    expect(ciProblem([passed, failed, running])).toBe('CI is still running')
    expect(ciProblem([{ ...passed, createdAt: '2026-12-30T04:00:00Z' }, failed])).toBeUndefined()
  })

  test('only a version bump may rest on the commit before it', () => {
    expect(isVersionBump(['package.json', 'packages/zig/build.zig.zon', 'CHANGELOG.md'])).toBe(true)
    expect(isVersionBump(['package.json', 'packages/zig/src/main.zig'])).toBe(false)
    expect(isVersionBump([])).toBe(false)
  })

  test('leaves the interactive level interactive', () => {
    expect(bumpxArgs('prompt', [])).not.toContain('--yes')
  })

  test('pins release workflow to Pantry v0.11.239 with checksums, changelog, and OIDC npm publish', () => {
    const workflow = readFileSync(resolve(root, '.github/workflows/release.yml'), 'utf8')
    expect(workflow).toContain('pantry-pm/pantry/packages/action@ef9d492ee366febb53b100ae6b69af84a805c7a0')
    expect(workflow).toContain("version: '0.11.239'")
    expect(workflow).toContain("release-checksums: 'true'")
    expect(workflow).toContain('release-changelog: auto')
    expect(workflow).toContain('release-attach-changelog: section')
    expect(workflow).toContain('pantry publish --npm --access public')
    expect(workflow).toContain('id-token: write')
    expect(workflow).not.toContain('NPM_TOKEN:')
  })
})

import { describe, expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const pkgRoot = resolve(import.meta.dir, '..')

describe('native STX desktop screens', () => {
  test('compiles Main and Settings native screens with zero errors', async () => {
    const { compileNativeBundle } = await import('@stacksjs/stx/native')
    const work = mkdtempSync(join(tmpdir(), 'mail-desktop-stx-'))
    try {
      const outFile = join(work, 'native-screen.js')
      const compiled = await compileNativeBundle({
        screens: {
          Main: join(pkgRoot, 'resources/native/desktop/Main.stx'),
          Settings: join(pkgRoot, 'resources/native/desktop/Settings.stx'),
        },
        initialScreen: 'Main',
        minify: true,
        outFile,
        root: pkgRoot,
      })
      const errors = (compiled.diagnostics ?? []).filter(
        (item: { level?: string, message?: string }) => item.level === 'error',
      )
      expect(errors).toEqual([])
      const output = readFileSync(compiled.outFile ?? outFile, 'utf8')
      expect(output.length).toBeGreaterThan(1000)
      expect(output).toContain('mailos-main')
      expect(output).toContain('inbox-split')
      expect(output).toContain('mail-composer')
      expect(output).toContain('Mail OS Settings')
    }
    finally {
      rmSync(work, { recursive: true, force: true })
    }
  })
})

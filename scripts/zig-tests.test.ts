import { expect, test } from 'bun:test'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

const zig = new URL('../packages/zig/', import.meta.url)
const read = (path: string) => readFileSync(new URL(path, zig), 'utf8').replace(/^\s*\/\/.*$/gm, '')

test('every file in packages/zig/tests is compiled by a build step', () => {
  const files = readdirSync(new URL('tests/', zig)).filter(name => name.endsWith('.zig'))
  const build = read('build.zig')
  const built = files.filter(name => build.includes(`"tests/${name}"`))
  for (const name of built) {
    for (const [, imported] of read(`tests/${name}`).matchAll(/@import\("([^"/]+\.zig)"\)/g))
      if (files.includes(imported) && !built.includes(imported)) built.push(imported)
  }
  expect(built.length).toBeGreaterThan(0)
  expect(files.filter(name => !built.includes(name))).toEqual([])
})

test('every *_test.zig below packages/zig/src is compiled by a build step', () => {
  const files = (readdirSync(new URL('src/', zig), { recursive: true }) as string[]).filter(name => name.endsWith('.zig'))
  const build = read('build.zig')
  const imported = new Set(files.flatMap(name =>
    [...read(`src/${name}`).matchAll(/@import\("([^"]+_test\.zig)"\)/g)].map(([, path]) => join(dirname(name), path!))))
  const tests = files.filter(name => name.endsWith('_test.zig'))
  expect(tests.length).toBeGreaterThan(0)
  expect(tests.filter(name => !build.includes(`"src/${name}"`) && !imported.has(name))).toEqual([])
})

import { expect, test } from 'bun:test'
import { readdirSync, readFileSync } from 'node:fs'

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

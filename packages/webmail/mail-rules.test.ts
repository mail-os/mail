import { expect, test } from 'bun:test'
import { type createMailApi, MailApiError } from './functions/mail-api'
import { useMailRules } from './functions/use-mail-rules'

test('rules preserve unsaved edits after a conflicting save and require an explicit reload', async () => {
  const revisions: number[] = []
  let storedRevision = 4
  const api = (async (_path: string, options?: RequestInit) => {
    if (!options) return { revision: storedRevision, rules: [] }
    const proposed = JSON.parse(String(options.body))
    revisions.push(proposed.revision)
    if (proposed.revision !== storedRevision) throw new MailApiError('Rules changed in another window.', 412, 'rules_changed')
    return { rules: proposed.rules, revision: ++storedRevision }
  }) as ReturnType<typeof createMailApi>
  const rules = useMailRules(api)
  await rules.load('sender@example.test')
  expect(rules.sender()).toBe('sender@example.test')
  rules.name.set('Invoices')
  rules.markRead.set(true)
  storedRevision += 1
  expect(await rules.save()).toBe(false)
  expect(rules.conflict()).toBe(true)
  expect(rules.name()).toBe('Invoices')
  expect(await rules.save()).toBe(false)
  expect(revisions).toEqual([4])

  await rules.load()
  rules.edit(-1)
  rules.name.set('Invoices')
  rules.subject.set('Invoice')
  rules.destination.set('archive')
  expect(await rules.save()).toBe(true)
  expect(revisions).toEqual([4, 5])
  expect(rules.saved()?.rules[0].destination).toBe('archive')
})

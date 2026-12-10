import { batch, state } from '@stacksjs/stx'
import { MailApiError } from './mail-api'
import type { createMailApi } from './mail-api'

export type RuleDestination = 'keep' | 'archive' | 'newsletters' | 'receipts'
export interface InboxRule {
  name: string
  enabled: boolean
  sender: string
  recipient: string
  subject: string
  destination: RuleDestination
  markRead: boolean
  flag: boolean
}
interface InboxRules { revision: number, rules: InboxRule[] }
const endpoint = '/webmail/api/rules'
const countLimit = 32

export function ruleConditions(rule: InboxRule): string {
  return [
    rule.sender && `Verified sender is ${rule.sender}`,
    rule.recipient && `Delivered to ${rule.recipient}`,
    rule.subject && `Subject contains “${rule.subject}”`,
  ].filter(Boolean).join(' · ')
}

export function ruleActions(rule: InboxRule): string {
  const filing = { keep: '', archive: 'Archive', newsletters: 'Move to Newsletters', receipts: 'Move to Receipts' }
  return [filing[rule.destination], rule.markRead && 'Mark as read', rule.flag && 'Flag'].filter(Boolean).join(' · ')
}

export function useMailRules(api: ReturnType<typeof createMailApi>) {
  const saved = state<InboxRules | null>(null)
  const loading = state(false)
  const saving = state(false)
  const error = state('')
  const notice = state('')
  const conflict = state(false)
  const editing = state<number | null>(null)
  const removing = state<number | null>(null)
  const name = state('')
  const sender = state('')
  const recipient = state('')
  const subject = state('')
  const destination = state<RuleDestination>('keep')
  const markRead = state(false)
  const flag = state(false)
  let generation = 0

  function edit(index: number, presetSender = ''): void {
    const current = saved()
    if (!current || saving() || conflict() || (index === -1 && current.rules.length >= countLimit)) return
    const rule = current.rules[index]
    batch(() => {
      editing.set(index)
      removing.set(null)
      error.set('')
      notice.set('')
      name.set(rule?.name ?? (presetSender ? `Mail from ${presetSender.slice(0, 70)}` : ''))
      sender.set(rule?.sender ?? presetSender)
      recipient.set(rule?.recipient ?? '')
      subject.set(rule?.subject ?? '')
      destination.set(rule?.destination ?? 'keep')
      markRead.set(rule?.markRead ?? false)
      flag.set(rule?.flag ?? false)
    })
  }
  function cancelEdit(): void {
    editing.set(null)
    if (!conflict()) error.set('')
  }
  function reset(): void {
    generation += 1
    batch(() => {
      saved.set(null)
      loading.set(false)
      saving.set(false)
      error.set('')
      notice.set('')
      conflict.set(false)
      editing.set(null)
      removing.set(null)
    })
  }
  async function load(presetSender?: string): Promise<void> {
    reset()
    const request = generation
    loading.set(true)
    try {
      const value = await api<InboxRules>(endpoint)
      if (request !== generation) return
      saved.set(value)
      if (presetSender) edit(-1, presetSender)
    }
    catch (cause) { if (request === generation) error.set(cause instanceof Error ? cause.message : 'Could not load your rules.') }
    finally { if (request === generation) loading.set(false) }
  }
  async function persist(rules: InboxRule[], message: string): Promise<boolean> {
    const current = saved()
    if (!current || saving() || conflict()) return false
    const request = generation
    saving.set(true)
    error.set('')
    notice.set('')
    try {
      const result = await api<InboxRules>(endpoint, { method: 'PUT', body: JSON.stringify({ revision: current.revision, rules }) })
      if (request !== generation) return false
      batch(() => {
        saved.set(result)
        editing.set(null)
        removing.set(null)
        notice.set(message)
      })
      return true
    }
    catch (cause) {
      if (request === generation) {
        conflict.set(cause instanceof MailApiError && cause.status === 412)
        error.set(cause instanceof Error ? cause.message : 'Could not save your rules.')
      }
      return false
    }
    finally { if (request === generation) saving.set(false) }
  }
  async function save(): Promise<boolean> {
    const index = editing()
    const current = saved()
    if (index === null || !current) return false
    const rule: InboxRule = {
      name: name().trim(),
      enabled: current.rules[index]?.enabled ?? true,
      sender: sender().trim(),
      recipient: recipient().trim(),
      subject: subject().trim(),
      destination: destination(),
      markRead: markRead(),
      flag: flag(),
    }
    if (!rule.name || (!rule.sender && !rule.recipient && !rule.subject) || !ruleActions(rule)) {
      error.set('Give the rule a name, at least one condition, and at least one action.')
      return false
    }
    const rules = current.rules.slice()
    if (index === -1) rules.push(rule)
    else rules[index] = rule
    return persist(rules, 'Rule saved.')
  }
  function setEnabled(index: number): Promise<boolean> {
    const rules = saved()?.rules.slice() ?? []
    const rule = rules[index]
    if (!rule) return Promise.resolve(false)
    rules[index] = { ...rule, enabled: !rule.enabled }
    return persist(rules, rule.enabled ? 'Rule paused.' : 'Rule enabled.')
  }
  function move(index: number, offset: -1 | 1): Promise<boolean> {
    const rules = saved()?.rules.slice() ?? []
    const rule = rules[index]
    const other = index + offset
    if (!rule || !rules[other]) return Promise.resolve(false)
    rules[index] = rules[other]
    rules[other] = rule
    return persist(rules, 'Rule order saved.')
  }
  function remove(): Promise<boolean> {
    const index = removing()
    if (index === null) return Promise.resolve(false)
    return persist(saved()?.rules.filter((_rule, i) => i !== index) ?? [], 'Rule deleted.')
  }

  return { saved, loading, saving, error, notice, conflict, editing, removing, name, sender, recipient, subject, destination, markRead, flag, countLimit, edit, cancelEdit, load, reset, save, setEnabled, move, remove }
}

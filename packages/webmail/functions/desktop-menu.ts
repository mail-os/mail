import { menu, standardMenus } from '@stacksjs/desktop/browser'

export function isCraftMail(): boolean {
  return !!(globalThis as { craft?: { menu?: unknown } }).craft?.menu
}

export function installMailMenu(actions: {
  compose: () => void
  refresh: () => void
  search: () => void
  rules: () => void
  settings: () => void
}): Promise<boolean> {
  return menu.set({ menus: [
    ...standardMenus.leading('Mail OS', { settings: actions.settings }),
    { label: 'File', items: [
      { label: 'New Message', shortcut: 'cmd+n', onClick: actions.compose },
    ] },
    { label: 'Mailbox', items: [
      { label: 'Get New Mail', shortcut: 'cmd+shift+n', onClick: actions.refresh },
      { label: 'Search Mail', shortcut: 'cmd+f', onClick: actions.search },
      { label: 'Rules…', onClick: actions.rules },
    ] },
    standardMenus.window(),
  ] })
}

export function mailDialogOpen(): boolean {
  return document.querySelector('dialog[open]') !== null
}

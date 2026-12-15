export interface NativeMenuItem {
  id?: string
  label?: string
  shortcut?: string
  icon?: string
  separator?: boolean
}

export interface NativeMenuSection {
  title: string
  items: NativeMenuItem[]
}

export interface DesktopUpdateStatus {
  state: 'idle' | 'checking' | 'available' | 'downloading' | 'installed' | 'error' | 'unavailable'
  currentVersion: string
  latestVersion?: string
  notes?: string
  message?: string
  selfUpdating: boolean
}

const REFRESH_KEY = 'mailos.native.refreshIntervalSec.v1'

function craftHandle(): Record<string, any> | null {
  return (globalThis as Record<string, any>).craft ?? null
}

function nativeBridge(): Record<string, any> | null {
  return (globalThis as Record<string, any>).__stxNativeBridge ?? null
}

export function readCraftStorage(key: string): string | null {
  try {
    const craft = craftHandle()
    if (typeof craft?.storage?.getSync === 'function') {
      const val = craft.storage.getSync(key)
      if (typeof val === 'string' && val.length > 0)
        return val
      if (val && typeof val === 'object')
        return JSON.stringify(val)
    }
    if (typeof craft?.storage?.get === 'function') {
      const val = craft.storage.get(key)
      if (typeof val === 'string' && val.length > 0)
        return val
    }
    if (typeof localStorage !== 'undefined')
      return localStorage.getItem(key)
  }
  catch {}
  return null
}

export function writeCraftStorage(key: string, value: string): void {
  try {
    const craft = craftHandle()
    if (typeof craft?.storage?.setSync === 'function')
      craft.storage.setSync(key, value)
    else if (typeof craft?.storage?.set === 'function')
      craft.storage.set(key, value)
    if (typeof localStorage !== 'undefined')
      localStorage.setItem(key, value)
  }
  catch {}
}

export function getAgentBaseUrl(): string {
  const appUrl = String(nativeBridge()?.appURL ?? '').trim()
  if (/^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\b/i.test(appUrl))
    return appUrl.replace(/\/+$/, '')
  return ''
}

export function isLocalDesktopAgentAvailable(): boolean {
  return getAgentBaseUrl().length > 0
}

export function getAppVersionLabel(): string {
  const bridge = nativeBridge()
  const ver = String(bridge?.appVersion ?? '').trim()
  const build = String(bridge?.appBuild ?? '').trim()
  if (ver && build)
    return `${ver} (${build})`
  return ver || '0.3.26'
}

export function getInitialWindowParam(key: string): string {
  try {
    const params = (globalThis as Record<string, any>).__stxNativeParams
    if (params && typeof params === 'object' && params[key] != null)
      return String(params[key])
  }
  catch {}
  return ''
}

export function getRefreshIntervalSec(): number {
  const raw = readCraftStorage(REFRESH_KEY)
  if (raw == null)
    return 30
  const parsed = Number(raw)
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 30
}

export function setRefreshIntervalSec(sec: number): void {
  writeCraftStorage(REFRESH_KEY, String(Math.max(0, Math.round(sec))))
}

export function notifyOtherWindows(payload: Record<string, unknown>): void {
  try {
    const post = craftHandle()?.desktop?.post
    if (typeof post === 'function')
      void post(payload)
  }
  catch {}
}

export function openNativeSettingsWindow(pane?: string): boolean {
  try {
    const desktop = craftHandle()?.desktop
    if (typeof desktop?.openWindow === 'function') {
      void desktop.openWindow({
        name: 'settings',
        route: 'Settings',
        title: 'Mail OS Settings',
        titlebarStyle: 'transparent',
        width: 780,
        height: 540,
        minWidth: 660,
        minHeight: 460,
        ...(pane ? { params: { pane } } : {}),
      })
      if (pane)
        notifyOtherWindows({ type: 'mailos:settings-pane', pane })
      return true
    }
  }
  catch {}
  return false
}

export function setNativeAppMenus(menus: NativeMenuSection[]): void {
  try {
    const setMenus = craftHandle()?.desktop?.setAppMenus
    if (typeof setMenus === 'function')
      void setMenus(menus)
  }
  catch {}
}

export function onDesktopCommand(handler: (id: string) => void): () => void {
  try {
    const register = craftHandle()?.desktop?.onCommand
    if (typeof register === 'function') {
      const stop = register(handler)
      if (typeof stop === 'function')
        return stop
    }
  }
  catch {}
  return () => {}
}

export function onDesktopMessage(handler: (message: Record<string, any>, from: string) => void): () => void {
  try {
    const register = craftHandle()?.desktop?.onMessage
    if (typeof register === 'function') {
      const stop = register((msg: unknown, from: string) => {
        if (msg && typeof msg === 'object')
          handler(msg as Record<string, any>, from || '')
      })
      if (typeof stop === 'function')
        return stop
    }
  }
  catch {}
  return () => {}
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    const craft = craftHandle()
    if (typeof craft?.clipboard?.writeText === 'function') {
      await craft.clipboard.writeText(text)
      return true
    }
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  }
  catch {}
  return false
}

export function openExternalUrl(url: string): void {
  if (!url)
    return
  try {
    const craft = craftHandle()
    if (typeof craft?.shell?.openExternal === 'function') {
      void craft.shell.openExternal(url)
      return
    }
    if (typeof craft?.desktop?.openExternal === 'function') {
      void craft.desktop.openExternal(url)
      return
    }
    if (typeof window !== 'undefined' && typeof window.open === 'function')
      window.open(url, '_blank', 'noopener,noreferrer')
  }
  catch {}
}

export async function getLaunchAtLogin(): Promise<boolean> {
  try {
    const desktop = craftHandle()?.desktop
    if (typeof desktop?.getLaunchAtLogin === 'function') {
      const res = await desktop.getLaunchAtLogin()
      return Boolean(res === true || res?.enabled === true)
    }
  }
  catch {}
  return false
}

export async function setLaunchAtLogin(enabled: boolean): Promise<boolean> {
  try {
    const desktop = craftHandle()?.desktop
    if (typeof desktop?.setLaunchAtLogin === 'function') {
      const res = await desktop.setLaunchAtLogin(enabled)
      return Boolean(res === true || res?.enabled === true)
    }
  }
  catch {}
  return false
}

export async function getDesktopUpdateStatus(): Promise<DesktopUpdateStatus> {
  const fallback: DesktopUpdateStatus = {
    state: 'unavailable',
    currentVersion: getAppVersionLabel(),
    selfUpdating: false,
  }
  try {
    const updater = craftHandle()?.updater
    if (typeof updater?.status === 'function') {
      const status = await updater.status()
      if (status && typeof status === 'object') {
        return {
          state: status.state || 'idle',
          currentVersion: String(status.currentVersion || fallback.currentVersion),
          latestVersion: status.latestVersion ? String(status.latestVersion) : undefined,
          notes: status.notes ? String(status.notes) : undefined,
          message: status.message ? String(status.message) : undefined,
          selfUpdating: Boolean(status.selfUpdating),
        }
      }
    }
  }
  catch {}
  return fallback
}

export function onDesktopUpdateChange(handler: (status: DesktopUpdateStatus) => void): () => void {
  try {
    const register = craftHandle()?.updater?.onChange
    if (typeof register === 'function') {
      const stop = register((status: DesktopUpdateStatus) => {
        if (status && typeof status === 'object')
          handler(status)
      })
      if (typeof stop === 'function')
        return stop
    }
  }
  catch {}
  return () => {}
}

export async function checkDesktopUpdate(): Promise<DesktopUpdateStatus> {
  try {
    const updater = craftHandle()?.updater
    if (typeof updater?.check === 'function')
      return await updater.check()
  }
  catch {}
  return getDesktopUpdateStatus()
}

export async function installDesktopUpdate(): Promise<DesktopUpdateStatus> {
  try {
    const updater = craftHandle()?.updater
    if (typeof updater?.install === 'function')
      return await updater.install()
  }
  catch {}
  return getDesktopUpdateStatus()
}

export function relaunchDesktopForUpdate(): void {
  try {
    const updater = craftHandle()?.updater
    if (typeof updater?.relaunch === 'function')
      void updater.relaunch()
  }
  catch {}
}

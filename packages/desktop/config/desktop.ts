import type { DesktopConfig } from '@stacksjs/types'
import process from 'node:process'

const envVars = typeof Bun !== 'undefined' ? Bun.env : process.env

/**
 * Mail OS native macOS desktop application (Stacks + Craft + STX).
 *
 * - `macos`: Pure native Craft AppKit host (`resources/native/desktop/Main.stx`
 *   and `Settings.stx`) with local authenticated proxy agent on `127.0.0.1:47910`.
 * - `webview`: Cross-platform Craft webview target pointing to a Mail OS origin.
 */
const config: DesktopConfig = {
  macos: {
    appName: 'Mail OS',
    bundleId: 'org.mail-os.app',
    teamId: envVars.APPLE_TEAM_ID || '3JJRNQW6B7',
    version: envVars.MACOS_APP_VERSION || '0.3.26',
    buildNumber: envVars.APPLE_BUILD_NUMBER || '1',
    minimumSystemVersion: '13.0',
    category: 'public.app-category.productivity',
    url: envVars.MAIL_WEBMAIL_URL || 'https://mail.stacksjs.com',
    nativeScreens: ['Main', 'Settings'],
    nativeScreensDir: 'resources/native/desktop',
    initialScreen: 'Main',
    ...(envVars.DESKTOP_DISTRIBUTION === 'app-store' || envVars.MACOS_NATIVE_AGENT === '0'
      ? {}
      : {
          agent: {
            entry: 'app/Desktop/NativeAgent.ts',
            appRoutes: false,
            port: 47910,
          },
        }),
    urlSchemes: ['mail-os', 'mailto'],
    window: {
      width: 1280,
      height: 820,
      minWidth: 960,
      minHeight: 600,
      titlebarStyle: 'transparent',
      trafficLights: [16, 16],
    },
    icon: 'resources/desktop/icon.png',
    sandbox: true,
    privacy: {
      tracking: false,
      collectedDataTypes: [],
      accessedApiTypes: [
        {
          type: 'NSPrivacyAccessedAPICategoryUserDefaults',
          reasons: ['CA92.1'],
        },
      ],
    },
  },
  webview: {
    appName: 'Mail OS',
    appId: 'org.mail-os.desktop',
    version: '0.3.26',
    description: 'Native macOS mail client for Mail OS built with Stacks and Craft.',
    homepage: 'https://mail.stacksjs.com',
    icon: 'resources/desktop/icon.png',
    window: {
      title: 'Mail OS',
      width: 1280,
      height: 820,
      titlebarHidden: true,
      arguments: [
        '--frame-autosave',
        'mail-os-main',
        '--persistent-storage',
        '--no-web-chrome-controls',
        '--web-sidebar-material',
        '--web-sidebar-width',
        '224',
      ],
    },
    agent: {
      entry: 'app/Desktop/NativeAgent.ts',
      views: 'resources/desktop',
    },
    urlSchemes: ['mail-os', 'mailto'],
    macos: {
      bundleId: 'org.mail-os.desktop',
      minimumSystemVersion: '15.0',
      category: 'public.app-category.productivity',
    },
    linux: {
      categories: ['Network', 'Email'],
    },
  },
}

export default config

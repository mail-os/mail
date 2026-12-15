#!/usr/bin/env bun
/**
 * Build Mail OS.app for macOS using:
 *   1. Craft pure native AppKit host (`craft-runtime`, ZERO WebView / WebKit)
 *   2. Home standalone runtime (`home-app` v0.3.6, ZERO Bun)
 *   3. Zstd-compressed sibling agent bundle (`Contents/Resources/launcher.bundle.js.zst`)
 *   4. Optimized Retina `AppIcon.icns`
 *
 * Usage:
 *   bun scripts/build-desktop-home.ts --distribution development --launch
 *   DESKTOP_DISTRIBUTION=developer-id bun scripts/build-desktop-home.ts
 */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { pathToFileURL } from 'node:url'
import {
  agentHostArguments,
  assembleMacosApp,
  developerIdProblem,
  findDeveloperIdIdentity,
  findDevelopmentIdentity,
  loadMacosDesktop,
  looksLikeBunExecutable,
  macosBuildRecordFile,
  macosOutputDirectory,
  macosScreens,
  macosSelfUpdates,
  validateMacosDesktop,
} from '@stacksjs/desktop-build'
import {
  buildOptimizedIcns,
  bundleForBunThinLauncher,
  bundleForHomeApp,
  compileThinMacosLauncher,
  compressHomeAppBundleZstd,
  ensurePackagedApiUrl,
  HOME_APP_VERSION,
  resolveHomeAppRuntime,
} from './home-app-bundle'

const root = resolve(import.meta.dir, '..')

function argValue(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag)
  return idx >= 0 ? process.argv[idx + 1] : undefined
}

function formatMB(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function formatKB(bytes: number): string {
  return `${(bytes / 1024).toFixed(1)} KB`
}

function resolveCraftMacosEntry(): string {
  if (process.env.CRAFT_MACOS_SRC)
    return pathToFileURL(resolve(root, process.env.CRAFT_MACOS_SRC)).href
  try {
    const desktop = Bun.resolveSync('@stacksjs/desktop-build/package.json', root)
    return pathToFileURL(Bun.resolveSync('craft-native/macos', dirname(desktop))).href
  }
  catch {
    return 'craft-native/macos'
  }
}

function resolveSlimZigJs(minimumSystemVersion: string): { source: string, library: string } | undefined {
  const arch = process.arch === 'arm64' ? 'aarch64' : 'x86_64'
  const defaultLib = join(
    homedir(),
    '.cache/craft/toolchain',
    `zig-js-slim-${arch}-macos.${minimumSystemVersion}`,
    'lib/libzig-js.a',
  )
  const envSrc = process.env.CRAFT_ZIG_JS_SOURCE?.trim()
  const envLib = process.env.CRAFT_ZIG_JS_LIB?.trim()
  const source = envSrc ? resolve(envSrc) : join(homedir(), 'Documents/Projects/zig-js')
  const library = envLib ? resolve(envLib) : defaultLib

  if (existsSync(library) && existsSync(join(source, 'include/module.modulemap')))
    return { source, library }
  return undefined
}

function hostCacheKey(entry: string, minimumSystemVersion: string, updater: boolean, testDriver: boolean, slimLib?: string): string {
  const hash = createHash('sha256')
  hash.update(`minimumSystemVersion:${minimumSystemVersion}`)
  if (updater)
    hash.update('updater')
  if (testDriver)
    hash.update('testDriver')
  if (slimLib && existsSync(slimLib)) {
    hash.update('zig-js-slim')
    hash.update(String(statSync(slimLib).size))
    hash.update(String(Math.floor(statSync(slimLib).mtimeMs)))
  }
  const entryPath = entry.startsWith('file:') ? new URL(entry).pathname : entry
  hash.update(entryPath)
  const templates = join(dirname(entryPath), '../templates')
  if (existsSync(templates)) {
    for (const file of readdirSync(templates).sort())
      hash.update(readFileSync(join(templates, file)))
  }
  return hash.digest('hex').slice(0, 16)
}

function assertNoWebKitOrBun(appPath: string, executableName: string): void {
  const agentBin = join(appPath, 'Contents/MacOS', executableName)
  const hostBin = join(appPath, 'Contents/MacOS/craft-runtime')
  if (looksLikeBunExecutable(agentBin))
    throw new Error(`${agentBin} embeds the Bun runtime; expected slim home-app binary.`)
  if (existsSync(hostBin) && looksLikeBunExecutable(hostBin))
    throw new Error(`${hostBin} embeds the Bun runtime; expected pure Craft AppKit host.`)

  for (const bin of [agentBin, hostBin].filter(p => existsSync(p))) {
    const linked = execFileSync('xcrun', ['otool', '-L', bin], { encoding: 'utf8' })
    if (/WebKit\.framework|JavaScriptCore\.framework/i.test(linked))
      throw new Error(`${basename(bin)} unexpectedly links WebKit or system JavaScriptCore:\n${linked}`)
  }
}

async function main(): Promise<void> {
  if (process.platform !== 'darwin')
    throw new Error('The native macOS Mail OS desktop build must run on macOS.')

  const pkg = existsSync(join(root, 'package.json'))
    ? JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version?: string }
    : {}
  const config = await loadMacosDesktop(root, pkg.version)
  if (!config)
    throw new Error('config/desktop.ts has no macos section.')

  const errors = validateMacosDesktop(config)
  if (errors.length)
    throw new Error(`config/desktop.ts macos is not buildable:\n${errors.map(e => `  - ${e}`).join('\n')}`)

  const requested = argValue('--distribution') || process.env.DESKTOP_DISTRIBUTION || 'development'
  if (requested !== 'development' && requested !== 'developer-id')
    throw new Error(`DESKTOP_DISTRIBUTION must be "development" or "developer-id", got "${requested}".`)
  const distribution = requested as 'development' | 'developer-id'
  const testDriver = process.argv.includes('--test-driver') || process.env.CRAFT_TEST_DRIVER === '1'
  const launching = process.argv.includes('--launch') || process.env.STACKS_DESKTOP_LAUNCH === '1'
  const rehearsal = distribution === 'developer-id'
    && (process.env.DESKTOP_RELEASE_DRY_RUN === '1' || process.env.DESKTOP_RELEASE_PACKAGE_ONLY === '1')

  const customOut = argValue('--output-dir') || process.env.MAIL_DESKTOP_OUTPUT_DIR
  const output = customOut ? resolve(root, customOut) : macosOutputDirectory(root, config)
  const work = join(output, '.home-build')
  mkdirSync(work, { recursive: true })

  // 1. Compile STX native screens (Main + Settings)
  const screens = Object.fromEntries(
    Object.entries(macosScreens(config)).map(([name, file]) => [name, join(root, file)]),
  )
  for (const [name, file] of Object.entries(screens)) {
    if (!existsSync(file))
      throw new Error(`macos.nativeScreens: screen "${name}" is ${file}, which does not exist`)
  }

  const { compileNativeBundle } = await (
    process.env.STX_NATIVE_SRC
      ? import(pathToFileURL(process.env.STX_NATIVE_SRC).href)
      : import('@stacksjs/stx/native')
  )
  const nativeBundlePath = join(work, 'native-screen.js')
  // eslint-disable-next-line no-console
  console.log('[mail-desktop] Compiling STX native screens (Main, Settings)...')
  const compiled = await compileNativeBundle({
    screens,
    initialScreen: config.initialScreen,
    minify: true,
    outFile: nativeBundlePath,
    root,
    ...(config.nativeApp ? { app: join(root, config.nativeApp) } : {}),
  })
  const problems = (compiled.diagnostics ?? []).filter((item: { message?: string }) => item.message !== 'dropped-subtree: script')
  for (const item of problems) {
    // eslint-disable-next-line no-console
    console.warn(`[stx] ${item.file ? `${item.file}: ` : ''}${item.message}`)
  }
  if (problems.some((item: { level?: string }) => item.level === 'error'))
    throw new Error('The native screens did not compile.')
  const nativeBundle = compiled.outFile ?? nativeBundlePath

  // 2. Build or reuse pure Craft AppKit host
  const updater = macosSelfUpdates(config, distribution)
  const craftEntry = resolveCraftMacosEntry()
  const slimZigJs = resolveSlimZigJs(config.minimumSystemVersion)
  const key = hostCacheKey(craftEntry, config.minimumSystemVersion, updater, testDriver, slimZigJs?.library)
  const hostDirectory = join(root, 'storage/framework/desktop/host', key)
  const hostBinary = join(hostDirectory, 'craft-native-macos')

  if (!existsSync(hostBinary)) {
    // eslint-disable-next-line no-console
    console.log('[mail-desktop] Building pure Craft AppKit host...')
    const builder = await import(craftEntry)
    mkdirSync(hostDirectory, { recursive: true })
    const resolvedZig = slimZigJs
      ? (process.env.CRAFT_ZIG || (typeof builder.resolveZig === 'function' ? await builder.resolveZig() : undefined))
      : undefined
    await builder.buildMacOSNative({
      outdir: hostDirectory,
      nativeBundle,
      minimumSystemVersion: config.minimumSystemVersion,
      ...(updater ? { updater: true } : {}),
      ...(testDriver ? { testDriver: true } : {}),
      ...(slimZigJs ? { zigJS: slimZigJs, ...(resolvedZig ? { zig: resolvedZig } : {}) } : {}),
    })
  }
  else {
    // eslint-disable-next-line no-console
    console.log(`[mail-desktop] Reusing cached Craft AppKit host (${formatMB(statSync(hostBinary).size)})`)
  }

  // 3. Resolve slim home-app runtime, or fall back to ~35 KB native Mach-O thin launcher in development
  let launcherRuntime: 'home-app' | 'thin-bun' = 'home-app'
  let launcherBinary: string
  try {
    launcherBinary = await resolveHomeAppRuntime('darwin-arm64', { root })
    // eslint-disable-next-line no-console
    console.log(`[mail-desktop] Using Home runtime v${HOME_APP_VERSION}: ${basename(launcherBinary)}`)
  }
  catch (err) {
    if (distribution === 'developer-id' && process.env.MAIL_DESKTOP_ALLOW_THIN_LAUNCHER !== '1')
      throw err
    launcherRuntime = 'thin-bun'
    launcherBinary = compileThinMacosLauncher(join(work, 'mail-os-launcher'), join(work, 'launcher-src'), config.minimumSystemVersion)
    // eslint-disable-next-line no-console
    console.log(`[mail-desktop] home-app unavailable locally; compiled ~${formatKB(statSync(launcherBinary).size)} native Mach-O thin launcher.`)
  }

  // 4. Bundle NativeAgent.ts with our Craft-compatible desktop launcher
  const launcherModule = resolve(root, 'app/Desktop/launcher.ts')
  const nativeAgentEntry = resolve(root, config.agent?.entry || 'app/Desktop/NativeAgent.ts')
  const agentHomeEntry = join(work, 'agent-home-entry.ts')
  writeFileSync(agentHomeEntry, [
    '// Generated by scripts/build-desktop-home.ts',
    `import process from 'node:process'`,
    `import { findDesktopAgentManifest, readDesktopAgentManifest, runMailDesktopApp } from ${JSON.stringify(launcherModule)}`,
    `import nativeAgentHandler from ${JSON.stringify(nativeAgentEntry)}`,
    '',
    'const file = findDesktopAgentManifest()',
    'if (!file) {',
    `  console.error('No desktop-agent.json beside this executable, and STACKS_DESKTOP_AGENT_MANIFEST is not set.')`,
    '  process.exit(1)',
    '}',
    'const manifest = readDesktopAgentManifest(file)',
    'process.exit(await runMailDesktopApp({',
    '  manifest,',
    '  handler: nativeAgentHandler,',
    '}))',
    '',
  ].join('\n'))

  const virtualExe = join(output, `${config.appName}.app`, 'Contents', 'MacOS', config.executable)
  let bundleZst: Uint8Array | null = null
  let thinAgentJs: string | null = null
  if (launcherRuntime === 'home-app') {
    const bundleJs = await bundleForHomeApp(agentHomeEntry, virtualExe, { root, minify: true })
    bundleZst = compressHomeAppBundleZstd(bundleJs)
    // eslint-disable-next-line no-console
    console.log(`[mail-desktop] Bundled NativeAgent: ${formatKB(Buffer.byteLength(bundleJs))} JS -> ${formatKB(bundleZst.byteLength)} zstd`)
  }
  else {
    thinAgentJs = await bundleForBunThinLauncher(agentHomeEntry)
    // eslint-disable-next-line no-console
    console.log(`[mail-desktop] Bundled NativeAgent for thin launcher: ${formatKB(Buffer.byteLength(thinAgentJs))} JS`)
  }

  // 5. Build Retina AppIcon.icns
  let optimizedIconPath: string | undefined
  if (config.icon) {
    const iconSrc = resolve(root, config.icon)
    if (existsSync(iconSrc) && !iconSrc.endsWith('.icns')) {
      optimizedIconPath = join(work, 'AppIcon.icns')
      buildOptimizedIcns(iconSrc, optimizedIconPath, join(work, 'icon-scratch'))
    }
  }

  // 6. Signing identity
  const identity = argValue('--identity')
    || (distribution === 'developer-id'
      ? (process.env.DESKTOP_SIGNING_IDENTITY || process.env.APPLE_SIGNING_IDENTITY || findDeveloperIdIdentity() || (rehearsal ? '-' : undefined))
      : (process.env.DESKTOP_SIGNING_IDENTITY || process.env.APPLE_DEVELOPMENT_IDENTITY || findDevelopmentIdentity() || '-'))
  if (!identity)
    throw new Error('A Developer ID build requires a Developer ID Application certificate.')

  const effectiveConfig = {
    ...config,
    ...(optimizedIconPath ? { icon: optimizedIconPath } : {}),
    agent: config.agent ?? {
      entry: 'app/Desktop/NativeAgent.ts',
      appRoutes: false,
      port: 47910,
    },
  }

  const manifest = {
    appName: config.appName,
    bundleId: config.bundleId,
    version: config.version,
    hostArguments: agentHostArguments(config),
    ...(effectiveConfig.agent.port ? { port: effectiveConfig.agent.port } : {}),
    appRoutes: false,
  }

  // 7. Assemble Mail OS.app
  const sandboxed = distribution === 'development' && process.env.DESKTOP_SANDBOX === '1'
  const assembled = assembleMacosApp({
    config: effectiveConfig,
    root,
    host: hostBinary,
    nativeBundle,
    output,
    distribution,
    signingIdentity: identity,
    unsandboxed: !sandboxed,
    agent: {
      launcher: launcherBinary,
      manifest,
    },
    rehearsal,
  })

  // 8. Stage agent bundle (zstd for home-app or ESM agent.js for thin launcher)
  if (bundleZst) {
    const bundleOut = join(assembled.appPath, 'Contents/Resources/launcher.bundle.js.zst')
    writeFileSync(bundleOut, bundleZst)
    chmodSync(bundleOut, 0o644)
  }
  else if (thinAgentJs) {
    const agentOut = join(assembled.appPath, 'Contents/Resources/agent.js')
    writeFileSync(agentOut, thinAgentJs)
    chmodSync(agentOut, 0o644)
  }

  // Ensure packaged craft-app.json includes the local HTTP agent apiUrl
  // (packaged Release builds ignore CLI --api-url overrides).
  ensurePackagedApiUrl(join(assembled.appPath, 'Contents/Resources/craft-app.json'), effectiveConfig.agent.port)

  // 9. Re-sign outer app bundle
  const signArgs = [
    'codesign',
    '--force',
    '--options',
    'runtime',
    ...(identity === '-' ? [] : ['--timestamp']),
    '--entitlements',
    assembled.entitlementsPath,
    '--sign',
    identity,
    assembled.appPath,
  ]
  execFileSync(signArgs[0]!, signArgs.slice(1), { stdio: 'inherit' })
  execFileSync('codesign', ['--verify', '--deep', '--strict', assembled.appPath], { stdio: 'inherit' })

  if (distribution === 'developer-id' && !(rehearsal && identity === '-')) {
    const signature = Bun.spawnSync(['codesign', '-dvv', assembled.appPath], { stderr: 'pipe' })
    const problem = developerIdProblem(`${signature.stdout.toString()}${signature.stderr.toString()}`)
    if (problem)
      throw new Error(`${assembled.appPath} is not a valid Developer ID build: ${problem}`)
  }

  assertNoWebKitOrBun(assembled.appPath, config.executable)

  const record = {
    appName: config.appName,
    bundleId: config.bundleId,
    version: config.version,
    buildNumber: config.buildNumber,
    runtime: launcherRuntime,
    ...(launcherRuntime === 'home-app' ? { homeAppVersion: HOME_APP_VERSION } : {}),
    webkit: false,
    signedWith: identity === '-' ? 'ad hoc' : identity,
    distribution,
    architecture: process.arch,
  }
  writeFileSync(macosBuildRecordFile(output, config.appName), `${JSON.stringify(record, null, 2)}\n`)

  rmSync(work, { recursive: true, force: true })
  // eslint-disable-next-line no-console
  console.log(`\n[mail-desktop] Built ${assembled.appPath} (ZERO Bun, ZERO WebKit)`)

  if (launching) {
    // Stage outside ~/Documents into ~/Applications so macOS LaunchServices
    // never stalls behind a Documents folder TCC prompt.
    const appsDir = join(homedir(), 'Applications')
    const stagedApp = join(appsDir, `${config.appName}.app`)
    mkdirSync(appsDir, { recursive: true })
    rmSync(stagedApp, { recursive: true, force: true })
    execFileSync('cp', ['-R', assembled.appPath, stagedApp], { stdio: 'inherit' })
    // eslint-disable-next-line no-console
    console.log(`[mail-desktop] Opening ${stagedApp}...`)
    Bun.spawn(['open', '-n', stagedApp], { stdout: 'inherit', stderr: 'inherit' })
  }
}

void main().catch((error: unknown) => {
  // eslint-disable-next-line no-console
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
})

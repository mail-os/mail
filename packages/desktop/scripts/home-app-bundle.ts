/**
 * Home standalone runtime (`home-app` v0.3.6) bundler, checksum-verified
 * runtime resolver, and Retina `.icns` optimizer for Mail OS Desktop.
 */
import { Buffer } from 'node:buffer'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

export const HOME_APP_VERSION = '0.3.6'
export const HOME_APP_TAG = `home-app-v${HOME_APP_VERSION}`
export const HOME_APP_REPO = 'home-lang/home'

export type HomeAppTarget = 'darwin-arm64' | 'linux-x64' | 'windows-x64'

export interface HomeAppAsset {
  readonly filename: string
  readonly url: string
  readonly sha256: string
}

const RELEASE_BASE = `https://github.com/${HOME_APP_REPO}/releases/download/${HOME_APP_TAG}`

export const HOME_APP_ASSETS: Record<HomeAppTarget, HomeAppAsset> = {
  'darwin-arm64': {
    filename: 'home-app-darwin-arm64',
    url: `${RELEASE_BASE}/home-app-darwin-arm64`,
    sha256: '3f564bf95af7590f72f88eb4e8c87979ed8697f8c2718fbd68a21214b3031dd6',
  },
  'linux-x64': {
    filename: 'home-app-linux-x64',
    url: `${RELEASE_BASE}/home-app-linux-x64`,
    sha256: 'b77a6358b9ec5e3d67f06d222f94c52e2efa38d26f63bd8bc670bb60f0c7e379',
  },
  'windows-x64': {
    filename: 'home-app-windows-x64.exe',
    url: `${RELEASE_BASE}/home-app-windows-x64.exe`,
    sha256: '75542ca2a4fe606d292fff115df10a5fb57ec71015350e37d7b70a5de8d236fc',
  },
}

export const HOME_APP_BUILTIN_FILTER = /^(?:node:|bun$|bun:|fs$|fs\/promises$|path$|path\/posix$|path\/win32$|os$|process$|crypto$|child_process$|events$|url$|util$|util\/types$|stream$|stream\/consumers$|stream\/promises$|zlib$|tty$|readline$|buffer$|http$|https$|http2$|net$|tls$|dns$|dns\/promises$|dgram$|cluster$|assert$|assert\/strict$|querystring$|string_decoder$|timers$|timers\/promises$|async_hooks$|module$|perf_hooks$|worker_threads$|diagnostics_channel$|v8$|vm$|inspector$|punycode$|constants$)/

export const HOME_APP_DEFAULT_PACKAGE_SHIMS: Record<string, string> = {
  'hash-wasm': [
    'const { createHash } = (globalThis.__home_require || globalThis.__zigjs_require)("node:crypto");',
    'const digestHex = (alg) => async (data) => {',
    '  const input = typeof data === "string" ? data : Buffer.from(data instanceof Uint8Array ? data : new Uint8Array(data));',
    '  return createHash(alg).update(input).digest("hex");',
    '};',
    'module.exports = { md5: digestHex("md5"), sha1: digestHex("sha1"), sha256: digestHex("sha256"), sha512: digestHex("sha512") };',
  ].join('\n'),
  'bunfig': [
    'async function loadConfig(options) { return (options && options.defaultConfig) || {}; }',
    'module.exports = { loadConfig, config: loadConfig, default: { loadConfig, config: loadConfig } };',
  ].join('\n'),
}

export const PRUNED_MODULE_SHIM = [
  'const noop = () => {};',
  'const proxy = new Proxy(function () { return {}; }, {',
  '  get(_t, prop) {',
  '    if (prop === "__esModule") return true;',
  '    if (prop === "default") return proxy;',
  '    if (prop === "then") return undefined;',
  '    return proxy;',
  '  },',
  '  apply() { return {}; },',
  '  construct() { return {}; },',
  '});',
  'module.exports = proxy;',
  'module.exports.default = proxy;',
  'module.exports.noop = noop;',
].join('\n')

export const MAIL_PRUNED_PACKAGES: readonly RegExp[] = [
  /^@stacksjs\/config(?:\/.*)?$/,
  /^@stacksjs\/server(?:\/.*)?$/,
  /^@stacksjs\/router$/,
  /^@stacksjs\/stx(?:\/.*)?$/,
  /^@stacksjs\/database(?:\/.*)?$/,
  /^@stacksjs\/orm(?:\/.*)?$/,
  /^@stacksjs\/ts-cloud(?:\/.*)?$/,
  /^@stacksjs\/ts-faker(?:\/.*)?$/,
  /^@stacksjs\/payments(?:\/.*)?$/,
  /^@stacksjs\/mail(?:\/.*)?$/,
  /^@stacksjs\/notifications(?:\/.*)?$/,
  /^@stacksjs\/realtime(?:\/.*)?$/,
  /^@stacksjs\/search-engine(?:\/.*)?$/,
  /^@stacksjs\/bun-queue(?:\/.*)?$/,
]

export interface BundleForHomeAppOptions {
  readonly minify?: boolean
  readonly root?: string
  readonly builtinShims?: Record<string, string>
  readonly packageShims?: Record<string, string>
  readonly prunePackages?: readonly RegExp[]
  readonly prelude?: string
}

export function sha256File(filePath: string): string {
  const hash = createHash('sha256')
  hash.update(fs.readFileSync(filePath))
  return hash.digest('hex')
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export async function resolveHomeAppRuntime(
  target: HomeAppTarget,
  options: { root?: string, cacheDir?: string, verifyEnvHash?: boolean } = {},
): Promise<string> {
  const asset = HOME_APP_ASSETS[target]
  const targetEnvKey = `HOME_APP_RUNTIME_${target.toUpperCase().replace(/-/g, '_')}`
  const envOverride = [
    process.env[targetEnvKey],
    process.env.HOME_APP_RUNTIME,
    process.env.ZIG_JS_RUNTIME,
  ].find((candidate): candidate is string => Boolean(candidate && candidate.trim()))

  if (envOverride) {
    const resolved = path.resolve(envOverride.trim())
    if (!fs.existsSync(resolved))
      throw new Error(`Configured home-app runtime does not exist: ${resolved}`)
    if (options.verifyEnvHash) {
      const actual = sha256File(resolved)
      if (actual !== asset.sha256)
        throw new Error(`SHA-256 mismatch for ${resolved}: expected ${asset.sha256}, got ${actual}`)
    }
    return resolved
  }

  const root = options.root ?? process.cwd()
  const cacheDir = options.cacheDir ?? path.join(root, 'storage/framework/cache/home-app', HOME_APP_TAG)
  const cached = path.join(cacheDir, asset.filename)

  if (fs.existsSync(cached)) {
    const actual = sha256File(cached)
    if (actual === asset.sha256) {
      if (process.platform !== 'win32' && !cached.endsWith('.exe'))
        fs.chmodSync(cached, 0o755)
      return cached
    }
    fs.rmSync(cached, { force: true })
  }

  fs.mkdirSync(cacheDir, { recursive: true })
  const response = await fetch(asset.url, { redirect: 'follow' })
  if (!response.ok)
    throw new Error(`Could not download ${asset.url}: HTTP ${response.status}`)

  const bytes = Buffer.from(await response.arrayBuffer())
  const actual = createHash('sha256').update(bytes).digest('hex')
  if (actual !== asset.sha256)
    throw new Error(`SHA-256 mismatch for ${asset.url}: expected ${asset.sha256}, got ${actual}`)

  const tmp = `${cached}.${process.pid}.tmp`
  fs.writeFileSync(tmp, bytes)
  if (process.platform !== 'win32' && !cached.endsWith('.exe'))
    fs.chmodSync(tmp, 0o755)
  fs.renameSync(tmp, cached)
  return cached
}

export async function bundleForHomeApp(
  entrypoint: string,
  virtualOutfile: string,
  options: BundleForHomeAppOptions = {},
): Promise<string> {
  const builtinShims = options.builtinShims ?? {}
  const packageShims = options.packageShims ?? HOME_APP_DEFAULT_PACKAGE_SHIMS
  const packageShimNames = Object.keys(packageShims)
  const packageShimFilter = packageShimNames.length > 0
    ? new RegExp(`^(?:${packageShimNames.map(escapeRegExp).join('|')})$`)
    : undefined
  const pruneRegexes = options.prunePackages ?? MAIL_PRUNED_PACKAGES

  const built = await Bun.build({
    entrypoints: [entrypoint],
    target: 'browser',
    format: 'esm',
    minify: options.minify ?? true,
    define: {
      'import.meta.url': JSON.stringify(`file:///${virtualOutfile.replace(/\\/g, '/').replace(/^\/+/, '')}`),
      'import.meta.dir': JSON.stringify(path.dirname(virtualOutfile)),
      'import.meta.path': JSON.stringify(virtualOutfile),
      'import.meta.main': 'false',
    },
    plugins: [{
      name: 'home-app-bundler',
      setup(build) {
        build.onResolve({ filter: HOME_APP_BUILTIN_FILTER }, args => ({
          path: args.path,
          namespace: 'home-app-builtin',
        }))
        build.onLoad({ filter: /.*/, namespace: 'home-app-builtin' }, args => ({
          contents: builtinShims[args.path] ?? `module.exports = (globalThis.__home_require || globalThis.__zigjs_require)(${JSON.stringify(args.path)});`,
          loader: 'js',
        }))
        if (packageShimFilter) {
          build.onResolve({ filter: packageShimFilter }, args => ({
            path: args.path,
            namespace: 'home-app-pkg-shim',
          }))
          build.onLoad({ filter: /.*/, namespace: 'home-app-pkg-shim' }, args => ({
            contents: packageShims[args.path] ?? PRUNED_MODULE_SHIM,
            loader: 'js',
          }))
        }
        for (const regex of pruneRegexes) {
          build.onResolve({ filter: regex }, args => ({
            path: args.path,
            namespace: 'home-app-pruned',
          }))
        }
        build.onLoad({ filter: /.*/, namespace: 'home-app-pruned' }, () => ({
          contents: PRUNED_MODULE_SHIM,
          loader: 'js',
        }))
      },
    }],
  })

  if (!built.success)
    throw new Error(`Bundling ${entrypoint} for home-app failed: ${built.logs.map(l => l.message).join('; ')}`)
  const output = built.outputs[0]
  if (!output)
    throw new Error(`Bundling ${entrypoint} for home-app produced no output.`)

  const rawCode = (await output.text())
    .replace(/^#![^\n]*\n/, '')
    .replace(/\bimport\s+([$\w]+)\s+from\s*["'](?:node:)?process["'];?/g, 'const $1=globalThis.process;')
    .replace(/\bimport\.meta\.require\b/g, '(globalThis.__home_require||globalThis.__zigjs_require)')
    .replace(/\bimport\.meta\.resolve\b/g, '(s=>s)')
  const prelude = options.prelude ? `${options.prelude}\n` : ''
  return `(async () => {\n${prelude}${rawCode}\n})().catch(e => { console.error(e && e.stack ? e.stack : String(e)); process.exit(1); });\n`
}

export function compressHomeAppBundleZstd(bundleJs: string | Uint8Array): Uint8Array {
  const input = typeof bundleJs === 'string' ? Buffer.from(bundleJs, 'utf8') : Buffer.from(bundleJs)
  return Bun.zstdCompressSync(input, { level: 19 })
}

export const THIN_MACOS_LAUNCHER_C = String.raw`
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int is_exec(const char *p) {
  return p && p[0] != '\0' && access(p, X_OK) == 0;
}

static int find_bun(char *out, size_t out_len) {
  const char *env_bun = getenv("STACKS_BUN");
  if (!is_exec(env_bun)) env_bun = getenv("BUN_BIN");
  if (is_exec(env_bun)) {
    snprintf(out, out_len, "%s", env_bun);
    return 1;
  }
  const char *home = getenv("HOME");
  if (home && home[0] != '\0') {
    const char *home_candidates[] = {
      "/.local/share/pantry/global/packages/bun.com/v1/bin/bun",
      "/.local/share/pantry/global/bin/bun",
      "/.bun/bin/bun",
      NULL
    };
    for (int i = 0; home_candidates[i]; i++) {
      snprintf(out, out_len, "%s%s", home, home_candidates[i]);
      if (is_exec(out)) return 1;
    }
  }
  const char *sys_candidates[] = { "/opt/homebrew/bin/bun", "/usr/local/bin/bun", NULL };
  for (int i = 0; sys_candidates[i]; i++) {
    if (is_exec(sys_candidates[i])) {
      snprintf(out, out_len, "%s", sys_candidates[i]);
      return 1;
    }
  }
  const char *path_env = getenv("PATH");
  if (path_env) {
    char copy[4096];
    snprintf(copy, sizeof(copy), "%s", path_env);
    char *save = NULL;
    for (char *dir = strtok_r(copy, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
      snprintf(out, out_len, "%s/bun", dir);
      if (is_exec(out)) return 1;
    }
  }
  return 0;
}

int main(int argc, char **argv) {
  char raw_exe[PATH_MAX];
  uint32_t raw_size = sizeof(raw_exe);
  if (_NSGetExecutablePath(raw_exe, &raw_size) != 0) return 1;
  char exe_path[PATH_MAX];
  if (!realpath(raw_exe, exe_path)) snprintf(exe_path, sizeof(exe_path), "%s", raw_exe);

  char macos_dir[PATH_MAX];
  snprintf(macos_dir, sizeof(macos_dir), "%s", exe_path);
  char *slash = strrchr(macos_dir, '/');
  if (!slash) return 1;
  *slash = '\0';

  char contents_dir[PATH_MAX];
  snprintf(contents_dir, sizeof(contents_dir), "%s", macos_dir);
  slash = strrchr(contents_dir, '/');
  if (!slash) return 1;
  *slash = '\0';

  char agent_js[PATH_MAX];
  char manifest_json[PATH_MAX];
  snprintf(agent_js, sizeof(agent_js), "%s/Resources/agent.js", contents_dir);
  snprintf(manifest_json, sizeof(manifest_json), "%s/Resources/desktop-agent.json", contents_dir);
  setenv("STACKS_DESKTOP_AGENT_MANIFEST", manifest_json, 1);

  char bun_path[PATH_MAX];
  if (!find_bun(bun_path, sizeof(bun_path))) {
    const char *osa[] = {
      "/usr/bin/osascript", "-e",
      "display alert \"Bun runtime required\" message \"Install Bun via Pantry or https://bun.sh to launch Mail OS.\" as critical",
      NULL
    };
    execv("/usr/bin/osascript", (char *const *)osa);
    return 127;
  }

  char **child_argv = (char **)calloc((size_t)argc + 3, sizeof(char *));
  if (!child_argv) return 1;
  child_argv[0] = bun_path;
  child_argv[1] = agent_js;
  for (int i = 1; i < argc; i++) child_argv[i + 1] = argv[i];
  child_argv[argc + 1] = NULL;
  execv(bun_path, child_argv);
  perror("execv(bun)");
  return 127;
}
`

export function compileThinMacosLauncher(outBinary: string, scratch: string, minimumSystemVersion = '13.0'): string {
  fs.mkdirSync(scratch, { recursive: true })
  const srcPath = path.join(scratch, 'launcher.c')
  fs.writeFileSync(srcPath, THIN_MACOS_LAUNCHER_C)
  execFileSync('xcrun', [
    'clang',
    '-O2',
    `-mmacosx-version-min=${minimumSystemVersion}`,
    srcPath,
    '-o',
    outBinary,
  ], { stdio: 'inherit' })
  fs.chmodSync(outBinary, 0o755)
  return outBinary
}

export function ensurePackagedApiUrl(craftAppJsonPath: string, port?: number): boolean {
  if (!port || !fs.existsSync(craftAppJsonPath))
    return false
  const craftApp = JSON.parse(fs.readFileSync(craftAppJsonPath, 'utf8')) as Record<string, unknown>
  if (craftApp.apiUrl)
    return false
  craftApp.apiUrl = `http://127.0.0.1:${port}`
  fs.writeFileSync(craftAppJsonPath, `${JSON.stringify(craftApp, null, 2)}\n`)
  return true
}

export async function bundleForBunThinLauncher(entrypoint: string): Promise<string> {
  const built = await Bun.build({
    entrypoints: [entrypoint],
    target: 'bun',
    format: 'esm',
    minify: true,
    define: {
      'import.meta.main': 'false',
    },
    plugins: [{
      name: 'thin-launcher-pruner',
      setup(build) {
        for (const regex of MAIL_PRUNED_PACKAGES) {
          build.onResolve({ filter: regex }, args => ({
            path: args.path,
            namespace: 'thin-pruned',
          }))
        }
        build.onLoad({ filter: /.*/, namespace: 'thin-pruned' }, () => ({
          contents: PRUNED_MODULE_SHIM,
          loader: 'js',
        }))
      },
    }],
  })
  if (!built.success)
    throw new Error(`Bundling ${entrypoint} for thin launcher failed: ${built.logs.map(l => l.message).join('; ')}`)
  const output = built.outputs[0]
  if (!output)
    throw new Error(`Bundling ${entrypoint} produced no output.`)
  return output.text()
}

export function buildOptimizedIcns(sourcePng: string, outIcns: string, scratch: string): void {
  const specs: Array<{ type: string, size: number }> = [
    { type: 'icp4', size: 16 },
    { type: 'icp5', size: 32 },
    { type: 'icp6', size: 64 },
    { type: 'ic07', size: 128 },
    { type: 'ic08', size: 256 },
    { type: 'ic09', size: 512 },
    { type: 'ic10', size: 1024 },
  ]

  fs.mkdirSync(scratch, { recursive: true })
  const chunks: Buffer[] = []
  for (const spec of specs) {
    const rawPng = path.join(scratch, `raw-${spec.size}.png`)
    execFileSync('sips', ['-z', String(spec.size), String(spec.size), sourcePng, '--out', rawPng], { stdio: 'ignore' })
    const pngBytes = fs.readFileSync(rawPng)
    const header = Buffer.alloc(8)
    header.write(spec.type, 0, 4, 'ascii')
    header.writeUInt32BE(8 + pngBytes.length, 4)
    chunks.push(header, pngBytes)
  }

  const totalLen = 8 + chunks.reduce((sum, b) => sum + b.length, 0)
  const fileHeader = Buffer.alloc(8)
  fileHeader.write('icns', 0, 4, 'ascii')
  fileHeader.writeUInt32BE(totalLen, 4)
  fs.mkdirSync(path.dirname(outIcns), { recursive: true })
  fs.writeFileSync(outIcns, Buffer.concat([fileHeader, ...chunks]))
}

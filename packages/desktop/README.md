# Mail OS Desktop (`packages/desktop`)

Native macOS desktop mail application built with **Stacks**, **STX Native**, **Craft AppKit**, and the **Home** standalone runtime — designed as a fast, zero-Electron, zero-WebKit replacement for Apple `Mail.app`.

## Architecture

- **Pure Native AppKit UI** (`resources/native/desktop/Main.stx` & `Settings.stx`): Compiled via `@stacksjs/stx/native` and hosted directly by Craft's AppKit runtime (no WebKit, no Chromium), with zero dynamic fallback icons and clickable native attachment downloads (`~/Downloads/Mail OS/`).
- **Local Multi-Account Proxy Agent** (`app/Desktop/NativeAgent.ts`, `launcher.ts`, `mail-proxy.ts`, `accounts.ts`): Runs locally on `127.0.0.1:47910` via a Craft-compatible loopback session handshake. Persists multi-account Mail OS sessions in `~/.config/mail-os/desktop-accounts.json` (`0600`) and proxies `/__desktop/mail/*` to any Mail OS server (`/webmail/*`) with cookie rotation and same-origin headers.
- **Desktop Build Pipeline** (`scripts/build-desktop-home.ts`, `scripts/home-app-bundle.ts`): Assembles a compact, signed `Mail OS.app` bundle using Craft AppKit + `home-app` (or a ~33 KB native Mach-O thin launcher fallback) + Retina `AppIcon.icns`, and stages `--launch` runs into `~/Applications/Mail OS.app`.

## Pages & Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `⌘1` | **Overview** — Inbox Health ring, 2×2 glass cards, unread highlights, weekly calendar |
| `⌘2` | **Inbox & Folders** — Draggable native `SplitView`, search, filters, reader & quick reply |
| `⌘3` | **Attention** — Flagged, Follow-Up, Snoozed, and Saved triage queues |
| `⌘4` | **Sent & Drafts** — Sent history, 1-click Draft resume, Outbox cancel/review |
| `⌘5` | **Screener & Rules** — First-time sender approval/decline + server-side inbox rules |
| `⌘6` | **Contacts** — CardDAV address book search, add contact, 1-click compose |
| `⌘N` | Compose new message |
| `⌘K` | Switch mail account |
| `⌘R` / `⌘⇧R` / `⌘⇧F` | Reply / Reply All / Forward |
| `⌘E` / `⌘⌫` | Archive / Move to Trash |
| `⌘⇧U` / `⌘⇧L` | Toggle Read/Unread · Toggle Flag |
| `⌘⇧N` | Check for new mail |
| `⌘,` | Open native Mail OS Settings window |

## Development & Building

```bash
# Run unit tests & STX native compilation checks
cd packages/desktop
bun run test

# Build & launch Mail OS.app locally (macOS)
bun run desktop:dev

# Build production Developer ID bundle
DESKTOP_DISTRIBUTION=developer-id bun run desktop:build

# Run the local proxy agent standalone for debugging
bun run dev:agent
```

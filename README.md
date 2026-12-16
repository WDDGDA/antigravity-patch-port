# Antigravity Patch Port

Cut Antigravity Hub's background SSD writes by over 98% on Windows and macOS, with lower CPU usage, bounded memory and disk cache, and ready-to-use Agent Skills so your coding agent can apply, verify, and upgrade the patches for you.

> Source-only repository (MIT License). No Antigravity binaries, installers, or prebuilt zips are included.

## What It Does

Antigravity Hub can write gigabytes per day in the background through 32K SQLite pages, FTS5 summary indexing, unpruned turn metadata, telemetry retries, disk-backed OS notifications, and unbounded caches. This repo fixes those write paths while keeping conversations, search, login, and restart auto-resume intact:

- Cuts background `language_server` writes, WAL churn, and bloated SQLite databases.
- Caps Electron disk cache and Go heap growth (`GOMEMLIMIT=1536MiB` + idle cache eviction).
- Replaces disk-writing desktop notifications with a RAM-only overlay, adds Windows graceful shutdown so restart auto-resume keeps working at zero runtime write cost, deduplicates no-op `app_storage.json` rewrites, filters repetitive `language_server.log` noise, and disables renderer accessibility IPC bursts (`--disable-renderer-accessibility`) plus child `.pyc` churn (`PYTHONDONTWRITEBYTECODE=1`).
- Includes optional NTFS anti-delete locks and a zero-poll sentinel on Windows, plus a zero-dependency macOS toolkit.

## Before vs. After (Measured on Windows)

| Metric | Stock | Patched |
|---|---:|---:|
| Background writes (`language_server`) | `~3-6 MiB/s` | `~37-48 KiB/s` (`>98%` lower; `0 B` idle rewrites) |
| Steady CPU (`language_server`) | Frequent SQLite/FTS5 spikes | `0.6%-3.9%` single core |
| `conversation_summaries.db` size | `134-155 MiB` | `~2.2 MiB` (`-98%`) |
| Electron `Cache` size | `340+ MiB` (unbounded) | `12.9 MiB` (`64 MiB` cap) |
| `app_storage.json` no-op rewrites | `~52.5 KiB/s` (`2` byte-identical rewrites / 15s) | `0` identical-hash rewrites |
| Renderer → Browser UIA IPC peak | `1,546 KiB/s` (`1.5-2.8 MiB` bursts) | `77.4 KiB/s` (`-95%`; `uiautomationcore.dll` unloaded) |
| `language_server.log` growth (~2h) | `251.2 KiB` (`1,781` lines) | `20.5 KiB` (`211` lines, `-92%`, `0` deprecated-tool spam) |
| Notifications & restart auto-resume | Disk writes / hard-kill skips flush | RAM-only overlay + graceful exit flush |

## How to Use (via Agent Skills)

The easiest way to run this repo is through the bundled Skills (works with Antigravity, Claude Code, Codex, and other agent hosts that support `SKILL.md`).

### 1. Clone and install the Skill

```bash
git clone https://github.com/WDDGDA/antigravity-patch-port.git
```

Copy the Skill folder for your OS into your agent's skills directory (for example `~/.gemini/antigravity/skills/` globally or `<workspace>/.agents/skills/` per project):

- **Windows**: `skills/antigravity-patch-port/`
- **macOS (Apple Silicon / Intel)**: `skills/antigravity-patch-port-macos/`

### 2. Ask your agent to run it

Open the cloned folder in your agent and prompt it directly, for example:

- Windows: `"Use the antigravity-patch-port skill to inspect my Antigravity install, build and verify the patches, and apply them safely."`
- macOS: `"Use the antigravity-patch-port-macos skill to run preview, apply the safe baseline patch, and verify my databases."`

The Skill walks the agent through version checks, backing up the stock binary, running offline and live verification, and rolling back cleanly if anything does not match.

### Prerequisites & Quick Notes

- **Windows**: requires Python `3.11` (`py -3.11`) with `capstone`, `pillow`, `psutil`, and `pywin32`. Custom install paths can be set via `AGY_LS_PATH`, `AGY_INSTALL_DIR`, `AGY_GEMINI_DIR`, and `AGY_LOG_ROOT`.
- **macOS**: uses only the Python 3 standard library and POSIX shell (no extra packages). After any official `Antigravity.app` update, launch the stock app once before modifying files inside the bundle so macOS does not flag it as damaged.

## Repository Layout

- `skills/`: Agent Skills for Windows (`antigravity-patch-port`) and macOS (`antigravity-patch-port-macos`), each with progressive-disclosure `references/`.
- `windows/antigravity-log-append-patch/`: Patch generators, static/native verifiers, DB health and compaction tools, and detailed version-by-version build notes (`README.md`).
- `windows/antigravity-zero-write-toast/`: RAM-only toast overlay, `db-rings` monitor, Windows graceful shutdown hook, `app_storage.json` write deduplication, and `language_server.log` noise filter.
- `windows/antigravity-patch-lock/`: NTFS High-IL anti-delete lock (`patch-lock.ps1`).
- `windows/reference-machine-specific/`: Sanitized example launcher, keeper, and sentinel scripts.
- `windows/knowledge/`: Root-cause analysis notes on the write paths.
- `macos-toolkit/`: Read-only recon, safe baseline patcher with ad-hoc `codesign`, toast installer, launcher, and SQLite maintenance scripts.

## License

MIT. See [LICENSE](LICENSE).

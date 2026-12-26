# maclook

A lightweight, zero-dependency `zsh` script that audits a Mac for **system health issues, software crashes, and security holes**, and produces both a detailed technical log and a plain-English summary with clear next steps.

## What It Checks

1. **Hardware & System Health**
   - Memory pressure (`memory_pressure`) and virtual memory swap usage (`sysctl vm.swapusage`)
   - Startup disk free space on the APFS Data volume (`/System/Volumes/Data`)
   - Internal drive SMART health (`diskutil info disk0`)
   - Battery condition & cycle count (`system_profiler SPPowerDataType`)
   - CPU thermal throttling (`pmset -g therm`)
   - Time Machine latest backup (`tmutil latestbackup`)

2. **Software Bugs, Crashes & Stability (Last 7 Days)**
   - Kernel panics (`/Library/Logs/DiagnosticReports` & `~/Library/Logs/DiagnosticReports`)
   - App/process crash reports with a top-5 crashing apps summary
   - Runaway processes using ≥ 85% CPU or ≥ 30% RAM

3. **Software & Updates**
   - Pending macOS software updates (`softwareupdate -l --no-scan`)
   - Errored Homebrew background services (`brew services list`)

4. **Security & Intrusion**
   - FileVault disk encryption (`fdesetup status`)
   - System Integrity Protection (`csrutil status`)
   - Gatekeeper (`spctl --status`)
   - Application Firewall & Stealth Mode (`socketfilterfw`)
   - Remote Login / SSH (`systemsetup -getremotelogin`)
   - Screen Sharing / VNC (`launchctl`)
   - Inventory of third-party `LaunchAgents` and `LaunchDaemons`

## Usage

### 1. Read-only audit (recommended first)
Checks everything without making any changes:
```zsh
sudo zsh maclook.zsh
```
*(You can also run `zsh maclook.zsh` without `sudo`, though SSH status and automated security fixes require administrator privileges.)*

### 2. Dry-run mode
Shows what automated fixes would run without changing anything:
```zsh
sudo zsh maclook.zsh --dry-run
```

### 3. Guided interactive fix mode
Pauses on each fixable finding, runs a pre-flight safety check (for example, blocking SSH disable if an active SSH session is detected), and asks `[y/N]` before applying:
```zsh
sudo zsh maclook.zsh --fix
```

### Ignoring specific Homebrew services
```zsh
sudo zsh maclook.zsh --ignore-service postgresql@16,redis
```
Or list service names (one per line) in `~/.config/mac_audit_guided/ignore_services.conf`.

## Output

At the end of each run, `maclook` prints a plain-English summary to Terminal and saves two timestamped files to your Desktop:

- `mac_audit_guided_YYYYMMDD_HHMMSS.txt` — Full technical report with `[OK]`, `[INFO]`, and `[WARN]` details.
- `mac_client_summary_YYYYMMDD_HHMMSS.txt` — Clean, client-friendly handout listing **What Was Found**, **What Was Fixed Today**, and **Recommended Next Steps**.

### Example Terminal Output
```text
========================================
MAC HEALTH & SECURITY CHECKUP SUMMARY
========================================
Date: December 26, 2026 at 11:45 AM
Host: MacBook Pro | macOS 15.2
Warnings: 2 | Fixed: 0 | Skipped: 0 | Blocked: 0

WHAT WAS FOUND
  • Startup disk is running low on space (89% full, 52G free).
  • Application Firewall was off.

WHAT WAS FIXED TODAY
  • No fixes applied.

RECOMMENDED NEXT STEPS
  → Free up disk space in System Settings > General > Storage (aim for 15–20% free).
  → Application Firewall needs attention (available fix: /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on).
```

## License

See [LICENSE](LICENSE).

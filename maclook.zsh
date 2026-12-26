#!/bin/zsh
set -u

FIX_MODE=0
DRY_RUN=0
PAUSE_ON_FINDING=0
PREV_ARG=""
CLI_IGNORED_SERVICES=""

add_cli_ignore() {
  local raw="$1"
  local item rest
  rest="$raw"
  while [ -n "$rest" ]; do
    case "$rest" in
      *,*)
        item="${rest%%,*}"
        rest="${rest#*,}"
        ;;
      *)
        item="$rest"
        rest=""
        ;;
    esac
    item=$(printf '%s' "$item" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    if [ -n "$item" ]; then
      CLI_IGNORED_SERVICES="${CLI_IGNORED_SERVICES}${item}"$'\n'
    fi
  done
}

for arg in "$@"; do
  case "$arg" in
    --fix) FIX_MODE=1; PAUSE_ON_FINDING=1 ;;
    --pause-fix) FIX_MODE=1; PAUSE_ON_FINDING=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --ignore-service=*)
      add_cli_ignore "${arg#--ignore-service=}"
      ;;
    *)
      if [ "$PREV_ARG" = "--ignore-service" ]; then
        add_cli_ignore "$arg"
        PREV_ARG=""
        continue
      fi
      if [ "$arg" = "--ignore-service" ]; then
        PREV_ARG="--ignore-service"
        continue
      fi
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--dry-run | --fix | --pause-fix] [--ignore-service name1,name2]" >&2
      exit 2
      ;;
  esac
  PREV_ARG=""
done

if [ "$PREV_ARG" = "--ignore-service" ]; then
  echo "Missing value for --ignore-service" >&2
  exit 2
fi

if [ "$DRY_RUN" -eq 1 ] && [ "$FIX_MODE" -eq 1 ]; then
  echo "[INFO] Both --dry-run and --fix supplied; defaulting to --dry-run (no changes will be applied)." >&2
  FIX_MODE=0
  PAUSE_ON_FINDING=0
fi

IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1

REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME=$(eval echo "~${REAL_USER}" 2>/dev/null || echo "$HOME")
MACOS_VER=$(sw_vers -productVersion 2>/dev/null || echo "0.0")
MACOS_MAJOR="${MACOS_VER%%.*}"

STAMP=$(date +"%Y%m%d_%H%M%S")
REPORT="${REAL_HOME}/Desktop/mac_audit_guided_${STAMP}.txt"
CLIENT_REPORT="${REAL_HOME}/Desktop/mac_client_summary_${STAMP}.txt"

ISSUES=0
FIXED=0
DRY_COUNT=0
SKIPPED=0
BLOCKED=0

CLIENT_FINDINGS=""
CLIENT_FIXED=""
CLIENT_TODO=""

log() { echo "$1" >> "$REPORT"; }
section() {
  log ""
  log "========================================"
  log "$1"
  log "========================================"
}
ok()   { log "[OK]   $1"; }
info() { log "[INFO] $1"; }
warn() {
  ISSUES=$((ISSUES + 1))
  log "[WARN] $1"
  log "       WHAT TO LOOK FOR: $2"
  log "       HOW TO FIX:       $3"
}

note_client_finding() { CLIENT_FINDINGS="${CLIENT_FINDINGS}  • $1"$'\n'; }
note_client_fixed()   { CLIENT_FIXED="${CLIENT_FIXED}  ✓ $1"$'\n'; }
note_client_todo()    { CLIENT_TODO="${CLIENT_TODO}  → $1"$'\n'; }

CONFIG_DIR="${XDG_CONFIG_HOME:-$REAL_HOME/.config}/mac_audit_guided"
IGNORE_FILE="${CONFIG_DIR}/ignore_services.conf"
IGNORED_SERVICES_LIST=$'\n'

add_ignored_service() {
  local svc
  svc=$(printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  if [ -n "$svc" ]; then
    case "$IGNORED_SERVICES_LIST" in
      *$'\n'"${svc}"$'\n'*) ;;
      *) IGNORED_SERVICES_LIST="${IGNORED_SERVICES_LIST}${svc}"$'\n' ;;
    esac
  fi
}

is_ignored_service() {
  case "$IGNORED_SERVICES_LIST" in
    *$'\n'"${1}"$'\n'*) return 0 ;;
    *) return 1 ;;
  esac
}

if [ -r "$IGNORE_FILE" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%%#*}
    add_ignored_service "$line"
  done < "$IGNORE_FILE"
fi

if [ -n "$CLI_IGNORED_SERVICES" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    add_ignored_service "$line"
  done <<EOF
$CLI_IGNORED_SERVICES
EOF
fi

PREFLIGHT_STATUS="SAFE"
PREFLIGHT_REASON=""

run_preflight() {
  local fix_id="$1"
  PREFLIGHT_STATUS="SAFE"
  PREFLIGHT_REASON="No immediate blockers detected."

  case "$fix_id" in
    gatekeeper)
      if ! command -v spctl >/dev/null 2>&1; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="spctl binary not found."
        return
      fi
      if [ "$IS_ROOT" -ne 1 ]; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="Requires sudo/root privileges to modify Gatekeeper."
        return
      fi
      if [ "${MACOS_MAJOR:-0}" -ge 15 ] 2>/dev/null; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="macOS 15+ removed CLI spctl --master-enable; enable Gatekeeper in System Settings > Privacy & Security."
        return
      fi
      if case "$(csrutil status 2>&1)" in *disabled*) true ;; *) false ;; esac; then
        PREFLIGHT_STATUS="CAUTION"
        PREFLIGHT_REASON="SIP is disabled; Gatekeeper policy may not enforce consistently until SIP is re-enabled."
      else
        PREFLIGHT_REASON="Reversible toggle; unsigned local/dev tools may trigger GUI prompts (xattr/CLI workflows still work)."
      fi
      ;;
    firewall)
      local fw_bin="/usr/libexec/ApplicationFirewall/socketfilterfw"
      if [ ! -x "$fw_bin" ]; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="ApplicationFirewall binary missing at $fw_bin."
        return
      fi
      if [ "$IS_ROOT" -ne 1 ]; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="Requires sudo/root privileges to enable Application Firewall."
        return
      fi
      local listeners
      listeners=$(lsof -iTCP -sTCP:LISTEN -n -P 2>/dev/null | awk 'NR>1{print $1}' | sort -u | tr '\n' ',' | sed 's/,$//')
      if [ -n "$listeners" ]; then
        PREFLIGHT_STATUS="CAUTION"
        PREFLIGHT_REASON="Active listening processes detected (${listeners}); inbound connections may need per-app firewall rules."
      fi
      ;;
    stealth)
      local fw_bin="/usr/libexec/ApplicationFirewall/socketfilterfw"
      if [ ! -x "$fw_bin" ]; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="ApplicationFirewall binary missing at $fw_bin."
        return
      fi
      if [ "$IS_ROOT" -ne 1 ]; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="Requires sudo/root privileges to enable Stealth Mode."
        return
      fi
      local fw_state
      fw_state=$("$fw_bin" --getglobalstate 2>&1 || true)
      case "$fw_state" in
        *enabled*)
          PREFLIGHT_REASON="Drops ICMP/ping and unsolicited probes; may interfere with LAN ping monitors or device discovery."
          ;;
        *)
          PREFLIGHT_STATUS="CAUTION"
          PREFLIGHT_REASON="Application Firewall is currently off; enabling stealth without firewall rules can disrupt LAN discovery/mDNS probes."
          ;;
      esac
      ;;
    ssh_off)
      if ! command -v systemsetup >/dev/null 2>&1; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="systemsetup binary not found."
        return
      fi
      if [ "$IS_ROOT" -ne 1 ]; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="Requires sudo/root privileges to disable Remote Login (SSH)."
        return
      fi
      local active_ssh
      active_ssh=$(lsof -iTCP:22 -sTCP:ESTABLISHED -n -P 2>/dev/null || true)
      if [ -n "$active_ssh" ]; then
        PREFLIGHT_STATUS="BLOCKED"
        PREFLIGHT_REASON="Active SSH session detected on TCP:22 — disabling now could drop your current connection."
        return
      fi
      PREFLIGHT_REASON="No active SSH sessions on TCP:22; safe to disable if you don't need inbound shells."
      ;;
    brew_service)
      PREFLIGHT_REASON="Restarts the Homebrew background service; verify no active write transaction is mid-flight."
      ;;
  esac
}

prompt_fix() {
  local prompt_msg="$1"
  local reply=""

  if [ ! -r /dev/tty ]; then
    echo "[SKIP] No interactive TTY available for prompt: ${prompt_msg}"
    return 1
  fi

  printf "%s [y/N]: " "$prompt_msg" > /dev/tty
  IFS= read -r reply < /dev/tty || return 1
  case "$reply" in
    [yY]|[yY][eE][sS]) return 0 ;;
    *) return 1 ;;
  esac
}

pause_and_fix() {
  local fix_id="$1"
  local label="$2"
  local verify_cmd="$3"
  local client_fix_msg="$4"
  shift 4
  local cmd_str="$*"

  run_preflight "$fix_id"
  log "       PREFLIGHT [${PREFLIGHT_STATUS}]: ${PREFLIGHT_REASON}"

  if [ "$DRY_RUN" -eq 1 ]; then
    DRY_COUNT=$((DRY_COUNT + 1))
    echo "[DRY-RUN] ${label} (${PREFLIGHT_STATUS}: ${PREFLIGHT_REASON}) -> ${cmd_str}"
    log "       DRY-RUN CMD: ${cmd_str}"
    note_client_todo "${label} needs attention (previewed fix: ${cmd_str})."
    return 0
  fi

  if [ "$FIX_MODE" -eq 0 ] || [ "$PAUSE_ON_FINDING" -eq 0 ]; then
    note_client_todo "${label} needs attention (available fix: ${cmd_str})."
    return 0
  fi

  if [ "$PREFLIGHT_STATUS" = "BLOCKED" ]; then
    BLOCKED=$((BLOCKED + 1))
    echo "[PAUSED/BLOCKED] ${label}: ${PREFLIGHT_REASON}"
    log "       FIX BLOCKED by pre-flight check."
    note_client_todo "${label} was paused/skipped for safety (${PREFLIGHT_REASON})."
    return 1
  fi

  echo ""
  echo "=== PAUSED ON FINDING: ${label} ==="
  echo "Safety check [${PREFLIGHT_STATUS}]: ${PREFLIGHT_REASON}"
  echo "Proposed fix: ${cmd_str}"
  if prompt_fix "Apply this fix now and continue?"; then
    if eval "$cmd_str" >/dev/null 2>&1; then
      local after
      after=$(eval "$verify_cmd" 2>&1 || true)
      FIXED=$((FIXED + 1))
      echo "[FIXED] ${label} -> ${after}"
      log "       FIX APPLIED: ${cmd_str} (verify: ${after})"
      note_client_fixed "$client_fix_msg"
      return 0
    else
      echo "[FAIL]  Fix failed for ${label}"
      log "       FIX FAILED: ${cmd_str}"
      note_client_todo "Automatic fix failed for ${label}; manual review required."
      return 1
    fi
  else
    SKIPPED=$((SKIPPED + 1))
    echo "[SKIPPED] ${label} — continuing audit."
    log "       FIX SKIPPED by user at pause prompt."
    note_client_todo "${label} was left unchanged at your request."
    return 1
  fi
}

find_brew_bin() {
  if command -v brew >/dev/null 2>&1; then
    command -v brew
    return 0
  fi
  for candidate in /opt/homebrew/bin/brew /usr/local/bin/brew; do
    if [ -x "$candidate" ]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

MODE_LABEL="AUDIT ONLY (read-only)"
[ "$DRY_RUN" -eq 1 ] && MODE_LABEL="DRY-RUN (no prompts)"
[ "$FIX_MODE" -eq 1 ] && MODE_LABEL="PAUSE-ON-FINDING INTERACTIVE --fix"

log "macOS Guided Audit & Remediation Report - $(date)"
log "Host: $(scutil --get ComputerName 2>/dev/null || hostname)"
log "macOS: ${MACOS_VER} ($(sw_vers -buildVersion 2>/dev/null))"
log "Privileges: $([ "$IS_ROOT" -eq 1 ] && echo "root (sudo)" || echo "standard user — run with sudo for full security checks & fixes")"
log "Mode: ${MODE_LABEL}"

# ============================================================================
# 1. HARDWARE & SYSTEM HEALTH
# ============================================================================
section "1. HARDWARE & SYSTEM HEALTH"

# 1a. Memory pressure
MEM_FREE=$(memory_pressure 2>/dev/null | awk -F': ' '/System-wide memory free percentage/{print $2}' | tr -d '% ')
if [ -z "${MEM_FREE:-}" ]; then
  info "Memory headroom could not be determined (memory_pressure returned no percentage)."
elif [ "$MEM_FREE" -lt 20 ] 2>/dev/null; then
  warn "Low memory headroom (${MEM_FREE}% free)" "Beachballing, sluggishness, and heavy swap." "Quit heavy apps or reboot."
  note_client_finding "Memory (multitasking space) was running low (${MEM_FREE}% free)."
  note_client_todo "Quit unused heavy apps or restart your Mac to free up memory."
else
  ok "Memory headroom looks healthy (${MEM_FREE}% free)"
fi

# 1b. Swap usage
SWAP_RAW=$(sysctl -n vm.swapusage 2>/dev/null || true)
SWAP_USED=$(printf '%s' "$SWAP_RAW" | awk -F'used = ' '{print $2}' | awk '{print $1}' | sed 's/M$//;s/\..*//')
if [ -n "${SWAP_USED:-}" ] && [ "$SWAP_USED" -ge 2048 ] 2>/dev/null; then
  warn "High swap usage (${SWAP_USED} MB used)" "System is paging heavily to SSD, causing slowdowns and SSD wear." "Close memory-hungry apps or restart your Mac."
  note_client_finding "High virtual memory swap usage (${SWAP_USED} MB)."
  note_client_todo "Close memory-hungry apps (e.g., browser tabs) or reboot to clear swap."
elif [ -n "$SWAP_RAW" ]; then
  ok "Swap usage is normal (${SWAP_USED:-0} MB used)"
fi

# 1c. Disk free space (APFS Data volume on Catalina+, fallback to /)
DISK_TARGET="/"
[ -d "/System/Volumes/Data" ] && DISK_TARGET="/System/Volumes/Data"
DISK_PCT=$(df -H "$DISK_TARGET" 2>/dev/null | awk 'NR==2{gsub("%",""); print $5}')
DISK_AVAIL=$(df -H "$DISK_TARGET" 2>/dev/null | awk 'NR==2{print $4}')
if [ -n "${DISK_PCT:-}" ] && [ "$DISK_PCT" -ge 85 ] 2>/dev/null; then
  warn "Startup disk (${DISK_TARGET}) is ${DISK_PCT}% full (${DISK_AVAIL} available)" "Low disk space causes macOS crashes, failed updates, and severe slowdowns." "Free up at least 15–20% disk space (System Settings > General > Storage)."
  note_client_finding "Startup disk is running low on space (${DISK_PCT}% full, ${DISK_AVAIL} free)."
  note_client_todo "Free up disk space in System Settings > General > Storage (aim for 15–20% free)."
elif [ -n "${DISK_PCT:-}" ]; then
  ok "Startup disk space is healthy (${DISK_PCT}% used, ${DISK_AVAIL} available on ${DISK_TARGET})"
fi

# 1d. Disk SMART health
SMART_STATUS=$(diskutil info disk0 2>/dev/null | awk -F': *' '/SMART Status/{print $2}')
if [ -n "${SMART_STATUS:-}" ]; then
  case "$SMART_STATUS" in
    Verified|"Not Supported")
      ok "Internal disk SMART status: ${SMART_STATUS}"
      ;;
    *)
      warn "Internal disk SMART status: ${SMART_STATUS}" "Hardware drive failure may be imminent." "Back up your data immediately and have the Mac serviced."
      note_client_finding "Internal drive reported SMART warning (${SMART_STATUS})."
      note_client_todo "Back up your Mac immediately — drive health warning detected."
      ;;
  esac
fi

# 1e. Battery health (laptops only)
PWR_INFO=$(system_profiler SPPowerDataType 2>/dev/null || true)
BATT_COND=$(printf '%s\n' "$PWR_INFO" | awk -F': *' '/Condition:/{print $2; exit}')
BATT_CYCLES=$(printf '%s\n' "$PWR_INFO" | awk -F': *' '/Cycle Count:/{print $2; exit}')
if [ -n "${BATT_COND:-}" ]; then
  if [ "$BATT_COND" != "Normal" ]; then
    warn "Battery condition is '${BATT_COND}' (${BATT_CYCLES:-?} cycles)" "Reduced battery life or unexpected shutdowns." "Consider battery service at Apple or an authorized provider."
    note_client_finding "Battery condition reported as '${BATT_COND}' (${BATT_CYCLES:-?} cycles)."
    note_client_todo "Schedule battery service at Apple or an authorized provider."
  elif [ -n "${BATT_CYCLES:-}" ] && [ "$BATT_CYCLES" -ge 800 ] 2>/dev/null; then
    info "Battery condition is Normal, but cycle count is high (${BATT_CYCLES} cycles)."
  else
    ok "Battery health is Normal (${BATT_CYCLES:-?} cycles)"
  fi
fi

# 1f. Thermal throttling
THERM_OUT=$(pmset -g therm 2>/dev/null || true)
CPU_LIMIT=$(printf '%s\n' "$THERM_OUT" | awk -F'= *' '/CPU_Speed_Limit/{print $2; exit}' | tr -d ' ')
if [ -n "${CPU_LIMIT:-}" ] && [ "$CPU_LIMIT" -lt 100 ] 2>/dev/null; then
  warn "CPU thermal throttling active (Speed Limit: ${CPU_LIMIT}%)" "Overheating, blocked vents, or failing cooling fan." "Check vents/fans, quit heavy processes, and let the Mac cool down."
  note_client_finding "Mac is currently thermally throttled (CPU limited to ${CPU_LIMIT}%)."
  note_client_todo "Check vents/fans, quit heavy apps in Activity Monitor, and let the Mac cool down."
else
  ok "No CPU thermal throttling detected"
fi

# 1g. Time Machine backup status
if command -v tmutil >/dev/null 2>&1; then
  TM_LATEST=$(tmutil latestbackup 2>/dev/null || true)
  if [ -z "$TM_LATEST" ]; then
    info "Time Machine: No local/mounted latest backup found (verify backups are running)."
  else
    ok "Time Machine latest backup: $(basename "$TM_LATEST")"
  fi
fi

# ============================================================================
# 2. SOFTWARE BUGS, CRASHES & STABILITY (LAST 7 DAYS)
# ============================================================================
section "2. SOFTWARE BUGS, CRASHES & STABILITY"

# 2a. Kernel panics (last 7 days)
PANIC_COUNT=0
PANIC_LIST=""
for diag_dir in /Library/Logs/DiagnosticReports "${REAL_HOME}/Library/Logs/DiagnosticReports"; do
  if [ -d "$diag_dir" ]; then
    found_panics=$(find "$diag_dir" -maxdepth 2 -type f \( -name "*panic*" -o -name "Kernel_*.ips" \) -mtime -7 2>/dev/null || true)
    if [ -n "$found_panics" ]; then
      c=$(printf '%s\n' "$found_panics" | wc -l | tr -d ' ')
      PANIC_COUNT=$((PANIC_COUNT + c))
      PANIC_LIST="${PANIC_LIST}${found_panics}"$'\n'
    fi
  fi
done

if [ "$PANIC_COUNT" -gt 0 ]; then
  warn "${PANIC_COUNT} kernel panic(s) detected in the last 7 days" "Severe OS/driver/hardware crash causing sudden reboots." "Inspect panic logs in Console.app, update macOS/drivers, and unplug suspect USB/Thunderbolt peripherals."
  note_client_finding "${PANIC_COUNT} kernel panic(s) (sudden system crashes) occurred in the past 7 days."
  note_client_todo "Review recent kernel panic logs in Console.app and check for macOS or peripheral driver updates."
  printf '%s' "$PANIC_LIST" | head -n 5 | while IFS= read -r pf; do
    [ -n "$pf" ] && log "       PANIC LOG: $pf"
  done
else
  ok "No kernel panics in the last 7 days"
fi

# 2b. App crashes (last 7 days)
CRASH_TMP=$(mktemp "${TMPDIR:-/tmp}/maclook_crashes.XXXXXX")
for diag_dir in /Library/Logs/DiagnosticReports "${REAL_HOME}/Library/Logs/DiagnosticReports"; do
  if [ -d "$diag_dir" ]; then
    find "$diag_dir" -maxdepth 2 -type f \( -name "*.ips" -o -name "*.crash" \) ! -name "*panic*" -mtime -7 2>/dev/null >> "$CRASH_TMP" || true
  fi
done
CRASH_COUNT=$(wc -l < "$CRASH_TMP" | tr -d ' ')
if [ "$CRASH_COUNT" -gt 0 ]; then
  TOP_CRASHERS=$(sed 's|.*/||; s/-[0-9]\{4\}-.*//; s/_[0-9]\{4\}-.*//' "$CRASH_TMP" | sort | uniq -c | sort -rn | head -n 5 | awk '{cnt=$1; sub(/^[[:space:]]*[0-9]+[[:space:]]+/, ""); printf "%s (%sx), ", $0, cnt}' | sed 's/, $//')
  if [ "$CRASH_COUNT" -ge 5 ]; then
    warn "${CRASH_COUNT} app/process crash report(s) in the last 7 days (Top: ${TOP_CRASHERS})" "Buggy apps, outdated plugins, or corrupted preferences." "Update or reinstall the top crashing apps; check Console.app for details."
    note_client_finding "${CRASH_COUNT} app crashes in the last 7 days (top: ${TOP_CRASHERS})."
    note_client_todo "Update or troubleshoot frequently crashing apps: ${TOP_CRASHERS}."
  else
    info "${CRASH_COUNT} app/process crash report(s) in the last 7 days (${TOP_CRASHERS})."
  fi
else
  ok "No app crash reports in the last 7 days"
fi
rm -f "$CRASH_TMP"

# 2c. Runaway CPU / Memory processes
RUNAWAY=$(ps -arcwwwxo pid,pcpu,pmem,comm 2>/dev/null | awk 'NR>1 && ($2+0 >= 85 || $3+0 >= 30) {pid=$1; cpu=$2; mem=$3; $1=$2=$3=""; sub(/^[[:space:]]+/, ""); sub(/.*\//, ""); printf "%s (PID %s: %s%% CPU, %s%% MEM); ", $0, pid, cpu, mem}' | sed 's/; $//')
if [ -n "$RUNAWAY" ]; then
  warn "High resource process(es) detected: ${RUNAWAY}" "Hung or runaway process causing fan noise, heat, or freezes." "Inspect in Activity Monitor and quit/restart if unresponsive."
  note_client_finding "High CPU/memory process(es) active: ${RUNAWAY}."
  note_client_todo "Inspect high-usage process(es) in Activity Monitor and quit/restart if hung: ${RUNAWAY}."
else
  ok "No runaway CPU/memory processes detected"
fi

# ============================================================================
# 3. SOFTWARE & UPDATES
# ============================================================================
section "3. SOFTWARE & UPDATES"

# 3a. macOS Software Updates
SWU_OUT=$(softwareupdate -l --no-scan 2>&1 || true)
case "$SWU_OUT" in
  *"No new software available"*)
    ok "macOS appears up to date (cached check)"
    ;;
  *"*"*|*"Label:"*)
    SWU_LABELS=$(printf '%s\n' "$SWU_OUT" | awk -F'Label: ' '/Label:/{print $2}' | paste -sd ',' - | sed 's/,/, /g')
    warn "Pending macOS software update(s): ${SWU_LABELS:-available}" "Missing security patches and bug fixes." "Install updates in System Settings > General > Software Update."
    note_client_finding "Pending macOS updates available (${SWU_LABELS:-see System Settings})."
    note_client_todo "Install pending macOS updates in System Settings > General > Software Update."
    ;;
  *)
    info "macOS update status could not be determined from cache (run 'softwareupdate -l' manually)."
    ;;
esac

# 3b. Homebrew services (flag errored services; ignore 'none'/'stopped' by default)
BREW_BIN=$(find_brew_bin || true)
if [ -n "$BREW_BIN" ]; then
  if [ "$IS_ROOT" -eq 1 ] && [ -n "${SUDO_USER:-}" ]; then
    BREW_SVC_OUT=$(su - "$SUDO_USER" -c "\"$BREW_BIN\" services list" 2>&1 || true)
  else
    BREW_SVC_OUT=$("$BREW_BIN" services list 2>&1 || true)
  fi
  BREW_TMP=$(mktemp "${TMPDIR:-/tmp}/maclook_brew.XXXXXX")
  printf '%s\n' "$BREW_SVC_OUT" > "$BREW_TMP"
  BREW_ERRORS=0
  while IFS= read -r svc_line; do
    [ -z "$svc_line" ] && continue
    svc_name=$(printf '%s\n' "$svc_line" | awk '{print $1}')
    svc_status=$(printf '%s\n' "$svc_line" | awk '{print $2}')
    [ "$svc_name" = "Name" ] && continue
    case "$svc_status" in
      error*|unknown*)
        if ! is_ignored_service "$svc_name"; then
          BREW_ERRORS=$((BREW_ERRORS + 1))
          warn "Homebrew service '${svc_name}' is in '${svc_status}' state" "Background daemon crashed or failed to start." "Restart it or inspect its logs."
          note_client_finding "Background helper '${svc_name}' had an error (${svc_status})."
          if [ "$IS_ROOT" -eq 1 ] && [ -n "${SUDO_USER:-}" ]; then
            pause_and_fix "brew_service" "Homebrew service: ${svc_name}" \
              "su - \"$SUDO_USER\" -c '\"$BREW_BIN\" services info ${svc_name}'" \
              "Restarted Homebrew service '${svc_name}'." \
              "su - \"$SUDO_USER\" -c '\"$BREW_BIN\" services restart ${svc_name}'"
          else
            pause_and_fix "brew_service" "Homebrew service: ${svc_name}" \
              "\"$BREW_BIN\" services info ${svc_name}" \
              "Restarted Homebrew service '${svc_name}'." \
              "\"$BREW_BIN\" services restart ${svc_name}"
          fi
        fi
        ;;
    esac
  done < "$BREW_TMP"
  rm -f "$BREW_TMP"
  [ "$BREW_ERRORS" -eq 0 ] && ok "No errored Homebrew services detected"
fi

# ============================================================================
# 4. SECURITY & INTRUSION CHECKS
# ============================================================================
section "4. SECURITY & INTRUSION CHECKS"

# 4a. FileVault disk encryption
FV=$(fdesetup status 2>&1 || true)
case "$FV" in
  *"FileVault is On"*) ok "FileVault disk encryption is On" ;;
  *"Encryption in progress"*) ok "FileVault encryption is in progress" ;;
  *)
    warn "FileVault disk encryption is OFF" "Data on the drive is unencrypted if the Mac is lost or stolen." "Enable FileVault in System Settings > Privacy & Security > FileVault."
    note_client_finding "FileVault disk encryption was turned off."
    note_client_todo "Enable FileVault in System Settings > Privacy & Security."
    ;;
esac

# 4b. System Integrity Protection (SIP)
SIP=$(csrutil status 2>&1 || true)
case "$SIP" in
  *"enabled"*) ok "System Integrity Protection (SIP) is enabled" ;;
  *)
    warn "System Integrity Protection (SIP) is disabled or modified (${SIP})" "Core macOS system files can be tampered with by malware." "Reboot into macOS Recovery and run 'csrutil enable'."
    note_client_finding "System Integrity Protection (SIP) was not fully enabled."
    note_client_todo "Re-enable SIP from macOS Recovery ('csrutil enable')."
    ;;
esac

# 4c. Gatekeeper
GK=$(spctl --status 2>&1 || true)
case "$GK" in
  *"assessments enabled"*) ok "Gatekeeper enabled" ;;
  *)
    warn "Gatekeeper disabled" "Unsigned or malicious apps can run without warning." "Enable Gatekeeper."
    note_client_finding "Gatekeeper (app safety lock) was off."
    pause_and_fix "gatekeeper" "Gatekeeper" "spctl --status" \
      "Turned on Gatekeeper." "spctl --master-enable"
    ;;
esac

# 4d. Application Firewall
FW=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1 || true)
case "$FW" in
  *enabled*) ok "Firewall enabled" ;;
  *)
    warn "Firewall disabled" "Inbound network probes allowed." "Enable Firewall."
    note_client_finding "Application Firewall was off."
    pause_and_fix "firewall" "Application Firewall" \
      "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate" \
      "Turned on Application Firewall." \
      "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"
    ;;
esac

# 4e. Firewall Stealth Mode
STEALTH=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode 2>&1 || true)
case "$STEALTH" in
  *enabled*|*on*) ok "Stealth Mode enabled" ;;
  *)
    warn "Stealth Mode off" "Mac responds to network pings/probes on public Wi-Fi." "Enable Stealth Mode."
    note_client_finding "Firewall Stealth Mode was off."
    pause_and_fix "stealth" "Firewall Stealth Mode" \
      "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode" \
      "Turned on Stealth Mode." \
      "/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on"
    ;;
esac

# 4f. Remote Login (SSH)
if [ "$IS_ROOT" -ne 1 ]; then
  info "Remote Login (SSH) check skipped — run with sudo to verify."
else
  SSH=$(systemsetup -getremotelogin 2>&1 || true)
  case "$SSH" in
    *": On"*)
      warn "Remote Login (SSH) is ON" "Inbound shell exposed." "Disable if unused."
      note_client_finding "Remote Login (SSH) was enabled."
      pause_and_fix "ssh_off" "Disable Remote Login (SSH)" \
        "systemsetup -getremotelogin" \
        "Disabled unused Remote Login (SSH)." \
        "systemsetup -f -setremotelogin off"
      ;;
    *": Off"*)
      ok "Remote Login (SSH) is Off"
      ;;
    *)
      info "Remote Login (SSH) status unclear: ${SSH}"
      ;;
  esac
fi

# 4g. Screen Sharing (VNC)
if launchctl print system/com.apple.screensharing >/dev/null 2>&1; then
  warn "Screen Sharing (VNC) service is loaded/active" "Remote desktop access may be exposed." "Disable in System Settings > General > Sharing if unused."
  note_client_finding "Screen Sharing (remote desktop) is enabled."
  note_client_todo "Turn off Screen Sharing in System Settings > General > Sharing if you don't use it."
else
  ok "Screen Sharing (VNC) is Off"
fi

# 4h. Third-party LaunchAgents / LaunchDaemons inventory
PERSIST_COUNT=0
for pdir in /Library/LaunchDaemons /Library/LaunchAgents "${REAL_HOME}/Library/LaunchAgents"; do
  if [ -d "$pdir" ]; then
    pc=$(find "$pdir" -maxdepth 1 -name "*.plist" ! -name "com.apple.*" 2>/dev/null | wc -l | tr -d ' ')
    PERSIST_COUNT=$((PERSIST_COUNT + pc))
  fi
done
info "Third-party background startup items (LaunchAgents/Daemons): ${PERSIST_COUNT} found."
if [ "$PERSIST_COUNT" -gt 0 ]; then
  for pdir in /Library/LaunchDaemons /Library/LaunchAgents "${REAL_HOME}/Library/LaunchAgents"; do
    if [ -d "$pdir" ]; then
      find "$pdir" -maxdepth 1 -name "*.plist" ! -name "com.apple.*" 2>/dev/null | sort | while IFS= read -r pf; do
        log "       STARTUP ITEM: $pf"
      done
    fi
  done
fi

# ============================================================================
# SUMMARY
# ============================================================================
section "SUMMARY"
log "Warnings: ${ISSUES} | Fixed: ${FIXED} | Skipped: ${SKIPPED} | Blocked: ${BLOCKED}"

{
  echo "========================================"
  echo "MAC HEALTH & SECURITY CHECKUP SUMMARY"
  echo "========================================"
  echo "Date: $(date '+%B %d, %Y at %I:%M %p')"
  echo "Host: $(scutil --get ComputerName 2>/dev/null || hostname) | macOS ${MACOS_VER}"
  echo "Warnings: ${ISSUES} | Fixed: ${FIXED} | Skipped: ${SKIPPED} | Blocked: ${BLOCKED}"
  echo ""
  echo "WHAT WAS FOUND"
  [ -n "$CLIENT_FINDINGS" ] && printf "%s" "$CLIENT_FINDINGS" || echo "  • No issues flagged."
  echo ""
  echo "WHAT WAS FIXED TODAY"
  [ -n "$CLIENT_FIXED" ] && printf "%s" "$CLIENT_FIXED" || echo "  • No fixes applied."
  echo ""
  echo "RECOMMENDED NEXT STEPS"
  [ -n "$CLIENT_TODO" ] && printf "%s" "$CLIENT_TODO" || echo "  • All set."
} > "$CLIENT_REPORT"

if [ "$IS_ROOT" -eq 1 ] && [ -n "${SUDO_USER:-}" ]; then
  chown "$SUDO_USER" "$REPORT" "$CLIENT_REPORT" 2>/dev/null || true
fi

echo ""
cat "$CLIENT_REPORT"
echo ""
echo "Full technical report -> $REPORT"
echo "Client summary        -> $CLIENT_REPORT"
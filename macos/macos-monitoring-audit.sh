#!/usr/bin/env bash
# macos-monitoring-audit.sh - read-only responder inventory of surveillance-capable
# software on a macOS endpoint.
#
# For incident responders examining a Mac during an investigation, for example a
# suspected unauthorized remote-access tool, stalkerware, or a capture/keylogging
# product installed outside change control. It inventories launch agents and daemons,
# background items, system extensions, MDM enrollment and configuration profile
# metadata, privacy (TCC) grants such as screen recording, input monitoring and
# accessibility, remote viewing services, running processes, installed applications
# and established TCP connections. It then flags name-based indicators of activity
# monitoring, remote access and endpoint management/security agents, so the responder
# can compare what is present with what the organization has approved.
#
# The script changes nothing: no permissions, profiles, processes or configuration.
# It only writes report files into a new folder with owner-only permissions.
#
# Compatible with the Bash 3.2 that ships with macOS.

set -euo pipefail
umask 077
export LC_ALL=C

readonly SCRIPT_NAME="${0##*/}"

# Name-based indicators. A match is a lead to review, never proof of monitoring.
readonly PATTERN_ACTIVITY='activtrak|teramind|hubstaff|time[ ._-]?doctor|insightful|workpuls|veriato|controlio|desktime|monitask|kickidler|staffcop|interguard|workexaminer|empmonitor|currentware|browsereporter|ekran|trackabi|sentrypc'
readonly PATTERN_REMOTE='screenconnect|connectwise.?control|anydesk|teamviewer|splashtop|beyondtrust|bomgar|logmein|gotoassist|rustdesk|zoho.?assist|remotepc|realvnc'
readonly PATTERN_MANAGEMENT='jamf|kandji|mosyle|intune|company.?portal|microsoft.?defender|sophos|carbon.?black|zscaler|tanium|qualys|osquery|kolide|fleetdm|addigy|jumpcloud|hexnode|manageengine|automox|rapid7|ninjaone|atera|kaseya'
readonly PATTERN_GENERIC='keylog|activity.?monitor|employee.?monitor|screen.?capture|screen.?record'

# Defaults, overridable by arguments.
OUTPUT_PARENT="${HOME:-/tmp}/Downloads"
OUT=""
DRY_RUN=0
SKIP_CONNECTIONS=0

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} [options]

Read-only responder inventory of monitoring, remote-access and management software
and of privacy permission grants on a Mac. Nothing on the system is changed.

Options:
  -o, --output-dir DIR   Parent folder for the report folder (default: ~/Downloads)
      --no-connections   Skip the list of established TCP connections
  -n, --dry-run          Show what would be collected and exit without writing anything
  -h, --help             Show this help

Reading the privacy (TCC) databases usually requires granting your terminal app
Full Disk Access. Without it, the report says the databases were unreadable rather
than treating them as empty.
EOF
}

die() {
  printf '%s: %s\n' "${SCRIPT_NAME}" "$1" >&2
  exit "${2:-1}"
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -o | --output-dir)
        [ "$#" -ge 2 ] || die "option $1 requires a directory argument" 2
        OUTPUT_PARENT="$2"
        shift 2
        ;;
      --no-connections)
        SKIP_CONNECTIONS=1
        shift
        ;;
      -n | --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        usage >&2
        die "unknown option: $1" 2
        ;;
    esac
  done
}

section() {
  printf '\n========== %s ==========\n' "$1"
}

# collect FILE COMMAND [ARGS...]: run a read-only command and save its output.
# Individual commands may fail on locked-down Macs; failures are recorded, not fatal.
collect() {
  local outfile="$1"
  shift
  {
    printf 'COMMAND:'
    printf ' %q' "$@"
    printf '\n\n'
    "$@" || printf '\n(command exited with status %s)\n' "$?"
  } >"${OUT}/${outfile}" 2>&1
}

# The planned collection, used by --dry-run and as documentation of the report layout.
print_plan() {
  cat <<EOF
Report folder: ${OUTPUT_PARENT}/mac-monitoring-audit-<timestamp> (mode 700)
00-readme.txt                  sw_vers, uname -m, date
01-processes.txt               ps -ww -axo pid,ppid,user,comm
02-installed-software.txt      *.app bundles in /Applications and ~/Applications; pkgutil --pkgs
03-startup-agents.txt          LaunchAgents/LaunchDaemons plists; launchctl list
04-system-extensions.txt       systemextensionsctl list
05-background-items.txt        sfltool dumpbtm
06-management-profiles.txt     profiles status -type enrollment; filtered profile metadata
07-sensitive-permissions.txt   read-only sqlite3 query of the user and system TCC databases
08-remote-access.txt           screen sharing / remote management service state and preferences
EOF
  if [ "${SKIP_CONNECTIONS}" -eq 0 ]; then
    echo '09-active-tcp-connections.txt  lsof -nP -iTCP -sTCP:ESTABLISHED'
  else
    echo '09-active-tcp-connections.txt  (skipped: --no-connections)'
  fi
  echo '00-review-first.txt            summary of name matches and ALLOWED privacy grants'
}

# print_matches PATTERN LIMIT FILE...: case-insensitive extended-regex matches, prefixed
# with the file name, limited to LIMIT lines; prints "(none)" when nothing matches.
print_matches() {
  local pattern="$1" limit="$2" found
  shift 2
  found="$(grep -EiH -- "${pattern}" "$@" 2>/dev/null | head -n "${limit}" || true)"
  if [ -n "${found}" ]; then
    printf '%s\n' "${found}"
  else
    echo '(none)'
  fi
}

# build_review DIR: write 00-review-first.txt from the inventory files already in DIR.
build_review() {
  local dir="$1"
  local inventory=""
  local f
  for f in 01-processes.txt 02-installed-software.txt 03-startup-agents.txt \
    04-system-extensions.txt 05-background-items.txt 07-sensitive-permissions.txt; do
    if [ -f "${dir}/${f}" ]; then
      inventory="${inventory} ${f}"
    fi
  done
  (
    cd "${dir}" || exit 1
    if [ -z "${inventory}" ]; then
      echo 'No inventory files were found; nothing to summarize.'
      exit 0
    fi
    # shellcheck disable=SC2086 # word splitting of the file list is intended
    {
      section 'HIGH INTEREST: ACTIVITY MONITORING / CAPTURE PRODUCT NAMES'
      print_matches "${PATTERN_ACTIVITY}" 100 ${inventory}
      section 'REMOTE SUPPORT OR REMOTE VIEWING TOOL NAMES'
      print_matches "${PATTERN_REMOTE}" 100 ${inventory}
      section 'ENDPOINT MANAGEMENT / SECURITY AGENT NAMES (not necessarily activity monitoring)'
      print_matches "${PATTERN_MANAGEMENT}" 140 ${inventory}
      section 'GENERIC MONITORING TERMS (often false positives)'
      print_matches "${PATTERN_GENERIC}" 100 ${inventory}
    }
    section 'PRIVACY GRANTS: ALLOWED (review every non-Apple client)'
    if [ -f 07-sensitive-permissions.txt ]; then
      print_matches '[|] ALLOWED [|]' 200 07-sensitive-permissions.txt
    else
      echo '(permissions file not collected)'
    fi
    section 'WHAT TO CHECK IN SYSTEM SETTINGS'
    echo 'Privacy & Security > Screen & System Audio Recording'
    echo 'Privacy & Security > Input Monitoring'
    echo 'Privacy & Security > Accessibility'
    echo 'Privacy & Security > Automation, Full Disk Access, Microphone, Camera'
    echo 'General > Login Items & Extensions'
    echo 'General > Sharing > Screen Sharing and Remote Management'
    echo 'If the privacy databases were unreadable, this report cannot certify their contents.'
    section 'INTERPRETATION'
    echo 'A name match is only a lead. Compare it with the software the organization has approved; management and security agents collect telemetry without capturing the screen.'
    echo 'An ALLOWED privacy grant shows capability, not current or past use.'
    echo 'No matches does NOT prove the absence of monitoring (for example browser-based tracking or privileged tools).'
  ) >"${dir}/00-review-first.txt" 2>&1
}

readonly TCC_SQL="SELECT CASE service
 WHEN 'kTCCServiceScreenCapture' THEN 'SCREEN CAPTURE'
 WHEN 'kTCCServiceListenEvent' THEN 'INPUT MONITORING'
 WHEN 'kTCCServiceAccessibility' THEN 'ACCESSIBILITY'
 WHEN 'kTCCServicePostEvent' THEN 'SEND INPUT EVENTS'
 WHEN 'kTCCServiceAppleEvents' THEN 'AUTOMATION'
 WHEN 'kTCCServiceSystemPolicyAllFiles' THEN 'FULL DISK ACCESS'
 WHEN 'kTCCServiceMicrophone' THEN 'MICROPHONE'
 WHEN 'kTCCServiceCamera' THEN 'CAMERA'
 ELSE service END AS permission,
 client,
 CASE auth_value WHEN 0 THEN 'DENIED' WHEN 1 THEN 'UNKNOWN'
 WHEN 2 THEN 'ALLOWED' WHEN 3 THEN 'LIMITED' ELSE CAST(auth_value AS TEXT) END AS decision,
 auth_reason AS reason_code,
 datetime(last_modified,'unixepoch') AS last_changed_utc
 FROM access
 WHERE service IN (
 'kTCCServiceScreenCapture','kTCCServiceListenEvent',
 'kTCCServiceAccessibility','kTCCServicePostEvent',
 'kTCCServiceAppleEvents','kTCCServiceSystemPolicyAllFiles',
 'kTCCServiceMicrophone','kTCCServiceCamera')
 ORDER BY permission, client;"

collect_permissions() {
  local db result
  section 'MACOS PRIVACY PERMISSION DECISIONS (TCC)'
  if ! command -v sqlite3 >/dev/null 2>&1; then
    echo 'sqlite3 is unavailable; review the Privacy & Security settings manually.'
    return 0
  fi
  for db in "${HOME}/Library/Application Support/com.apple.TCC/TCC.db" \
    '/Library/Application Support/com.apple.TCC/TCC.db'; do
    printf '\nDATABASE: %s\n' "${db}"
    if [ ! -f "${db}" ]; then
      echo 'NOT PRESENT OR NOT VISIBLE'
      continue
    fi
    if result="$(sqlite3 -readonly -header -separator ' | ' "${db}" "${TCC_SQL}" 2>&1)"; then
      printf '%s\n' "${result:-NO MATCHING DECISIONS IN THIS DATABASE}"
    else
      printf 'UNREADABLE: %s\n' "${result}"
      echo 'Review System Settings > Privacy & Security manually,'
      echo 'or grant your terminal app Full Disk Access and run the audit again.'
    fi
  done
  printf '\nReminder: ALLOWED means capable, not evidence that recording took place.\n'
}

collect_inventory() {
  local root label

  {
    section 'DEVICE INFO'
    sw_vers || true
    printf 'Architecture: '
    uname -m
    printf 'Generated: '
    date
    printf '\nNothing is removed or modified. These files can contain user names, paths and network addresses.\n'
  } >"${OUT}/00-readme.txt" 2>&1

  collect '01-processes.txt' ps -ww -axo pid,ppid,user,comm

  {
    section 'APPLICATION BUNDLES (non-system locations)'
    for root in /Applications "${HOME}/Applications"; do
      if [ -d "${root}" ]; then
        find "${root}" -maxdepth 4 -type d -name '*.app' -prune -print 2>/dev/null || true
      fi
    done | sort -u
    section 'INSTALLED PACKAGE RECEIPTS'
    pkgutil --pkgs 2>&1 || true
  } >"${OUT}/02-installed-software.txt" 2>&1

  {
    section 'LAUNCH AGENT AND DAEMON PLISTS'
    for root in /Library/LaunchAgents /Library/LaunchDaemons "${HOME}/Library/LaunchAgents"; do
      if [ -d "${root}" ]; then
        find "${root}" -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null || true
      fi
    done | sort -u
    section 'CURRENT USER LAUNCHD JOBS'
    launchctl list 2>&1 || true
  } >"${OUT}/03-startup-agents.txt" 2>&1

  collect '04-system-extensions.txt' systemextensionsctl list
  collect '05-background-items.txt' sfltool dumpbtm

  {
    section 'MDM ENROLLMENT STATUS'
    profiles status -type enrollment 2>&1 || true
    section 'CONFIGURATION PROFILE METADATA (filtered; not full payloads)'
    { profiles show -type configuration 2>&1 || true; } |
      grep -Ei 'PayloadType|PayloadIdentifier|PayloadDisplayName|TCC|ScreenCapture|Accessibility|ListenEvent|Input|RemoteManagement|WebContentFilter|NetworkExtension|VPN|SystemPolicyAllFiles' |
      head -n 350 || true
    printf '\nProfile values were filtered to avoid exporting full configuration payloads.\n'
  } >"${OUT}/06-management-profiles.txt" 2>&1

  collect_permissions >"${OUT}/07-sensitive-permissions.txt" 2>&1

  {
    section 'REMOTE VIEWING SERVICE STATUS (best effort)'
    for label in com.apple.screensharing com.apple.RemoteDesktop.agent; do
      echo "SERVICE: ${label}"
      { launchctl print "system/${label}" 2>&1 || true; } |
        grep -Ei 'state =|path =|program =|active count|Could not find|not found' | head -n 25 || true
    done
    section 'REMOTE MANAGEMENT PREFERENCES (if present)'
    { defaults read /Library/Preferences/com.apple.RemoteManagement 2>&1 || true; } | head -n 60 || true
  } >"${OUT}/08-remote-access.txt" 2>&1

  if [ "${SKIP_CONNECTIONS}" -eq 0 ]; then
    collect '09-active-tcp-connections.txt' lsof -nP -iTCP -sTCP:ESTABLISHED
  fi
}

on_exit() {
  local status=$?
  if [ "${status}" -ne 0 ] && [ -n "${OUT}" ] && [ -d "${OUT}" ]; then
    printf '%s: stopped with status %s; partial report left in %s\n' "${SCRIPT_NAME}" "${status}" "${OUT}" >&2
  fi
}

main() {
  parse_args "$@"

  if [ "${DRY_RUN}" -eq 1 ]; then
    echo 'DRY RUN: nothing will be collected or written.'
    print_plan
    return 0
  fi

  if [ "$(uname -s)" != 'Darwin' ]; then
    die 'this audit only runs on macOS (use --dry-run to see the plan elsewhere)'
  fi
  if [ "$(id -u)" -eq 0 ]; then
    echo 'Note: running as root reads the system databases, but the per-user TCC database and launch agents belong to the invoking user.' >&2
  fi

  [ -d "${OUTPUT_PARENT}" ] || die "output folder does not exist: ${OUTPUT_PARENT}"
  OUT="${OUTPUT_PARENT}/mac-monitoring-audit-$(date '+%Y%m%d-%H%M%S')"
  mkdir "${OUT}" || die "cannot create report folder: ${OUT}"
  chmod 700 "${OUT}"
  trap on_exit EXIT

  collect_inventory
  build_review "${OUT}"

  printf '\nAudit finished. Reports (owner-only permissions) are in:\n%s\n\n' "${OUT}"
  printf 'START HERE: %s/00-review-first.txt\n' "${OUT}"
  printf 'Detailed grants: %s/07-sensitive-permissions.txt\n\n' "${OUT}"
  printf 'The reports contain sensitive endpoint details; store them with the case evidence.\n'
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi

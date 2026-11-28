#!/usr/bin/env bash
# Container test for macos/macos-monitoring-audit.sh: argument parsing, dry-run output,
# platform guard, pure matching functions and report generation from synthetic fixtures.
# Runs on Linux; never executes the macOS inventory commands.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
SCRIPT="${REPO}/macos/macos-monitoring-audit.sh"
FIXTURES="${REPO}/tests/fixtures/macos"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

PASS=0
FAIL=0

ok() {
  PASS=$((PASS + 1))
  printf 'ok   - %s\n' "$1"
}
not_ok() {
  FAIL=$((FAIL + 1))
  printf 'FAIL - %s\n' "$1"
}
assert_contains() { # haystack needle description
  if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else not_ok "$3 (missing: $2)"; fi
}
assert_not_contains() {
  if printf '%s' "$1" | grep -qF -- "$2"; then not_ok "$3 (unexpected: $2)"; else ok "$3"; fi
}
assert_eq() {
  if [ "$1" = "$2" ]; then ok "$3"; else not_ok "$3 (expected '$2', got '$1')"; fi
}

# --- CLI behaviour (separate processes) -------------------------------------------
out="$(bash "${SCRIPT}" --help 2>&1)"
assert_eq "$?" "0" "--help exits 0"
assert_contains "${out}" "Usage:" "--help prints usage"

bash "${SCRIPT}" --bogus >/dev/null 2>&1
assert_eq "$?" "2" "unknown option exits 2"

bash "${SCRIPT}" --output-dir >/dev/null 2>&1
assert_eq "$?" "2" "--output-dir without a value exits 2"

out="$(bash "${SCRIPT}" --dry-run --output-dir "${WORK}" 2>&1)"
assert_eq "$?" "0" "--dry-run exits 0 on a non-macOS host"
assert_contains "${out}" "DRY RUN" "--dry-run announces itself"
assert_contains "${out}" "07-sensitive-permissions.txt" "--dry-run lists the TCC report"
assert_contains "${out}" "lsof -nP -iTCP" "--dry-run lists connections by default"
assert_eq "$(find "${WORK}" -mindepth 1 | wc -l | tr -d ' ')" "0" "--dry-run writes nothing"

out="$(bash "${SCRIPT}" -n --no-connections 2>&1)"
assert_contains "${out}" "skipped: --no-connections" "--no-connections is reflected in the plan"

out="$(bash "${SCRIPT}" --output-dir "${WORK}" 2>&1)"
assert_eq "$?" "1" "a real run refuses to start on a non-macOS host"
assert_contains "${out}" "only runs on macOS" "platform guard message"
assert_eq "$(find "${WORK}" -mindepth 1 | wc -l | tr -d ' ')" "0" "platform guard writes nothing"

# --- Functions (sourced; main is not executed) ------------------------------------
# shellcheck source=SCRIPTDIR/../../macos/macos-monitoring-audit.sh
source "${SCRIPT}"
set +e

parse_args -o /tmp/example --no-connections -n
assert_eq "${OUTPUT_PARENT}" "/tmp/example" "parse_args sets the output folder"
assert_eq "${SKIP_CONNECTIONS}" "1" "parse_args sets --no-connections"
assert_eq "${DRY_RUN}" "1" "parse_args sets --dry-run"

for name in AnyDesk TeamViewer 'Zoho Assist' rustdesk; do
  if printf '%s' "${name}" | grep -Eiq -- "${PATTERN_REMOTE}"; then ok "remote pattern matches ${name}"; else not_ok "remote pattern matches ${name}"; fi
done
for name in 'Time Doctor' 'time-doctor' 'timedoctor' ActivTrak; do
  if printf '%s' "${name}" | grep -Eiq -- "${PATTERN_ACTIVITY}"; then ok "activity-monitoring pattern matches ${name}"; else not_ok "activity-monitoring pattern matches ${name}"; fi
done
if printf 'Notes Calendar Safari' | grep -Eiq -- "${PATTERN_ACTIVITY}|${PATTERN_REMOTE}|${PATTERN_MANAGEMENT}"; then
  not_ok "patterns do not match ordinary Apple apps"
else
  ok "patterns do not match ordinary Apple apps"
fi

cd "${FIXTURES}" || exit 1
out="$(print_matches 'anydesk' 10 01-processes.txt 02-installed-software.txt)"
assert_contains "${out}" "01-processes.txt:" "print_matches prefixes the file name"
assert_eq "$(printf '%s\n' "${out}" | wc -l | tr -d ' ')" "2" "print_matches finds one hit per file"
out="$(print_matches 'anydesk' 1 01-processes.txt 02-installed-software.txt)"
assert_eq "$(printf '%s\n' "${out}" | wc -l | tr -d ' ')" "1" "print_matches honours the limit"
out="$(print_matches 'no-such-product' 10 01-processes.txt)"
assert_eq "${out}" "(none)" "print_matches prints (none) without matches"
cd - >/dev/null || exit 1

OUT="${WORK}/collect"
mkdir -p "${OUT}"
collect 'failing.txt' false
assert_eq "$?" "0" "collect does not abort on a failing command"
assert_contains "$(cat "${OUT}/failing.txt")" "exited with status 1" "collect records the failure status"
collect 'echo.txt' echo 'hello world'
assert_contains "$(cat "${OUT}/echo.txt")" "COMMAND: echo hello\\ world" "collect records the quoted command"

REVIEW_DIR="${WORK}/review"
mkdir -p "${REVIEW_DIR}"
cp "${FIXTURES}"/*.txt "${REVIEW_DIR}/"
build_review "${REVIEW_DIR}"
review="$(cat "${REVIEW_DIR}/00-review-first.txt")"
assert_contains "${review}" "02-installed-software.txt:/Applications/Example Time Doctor Demo.app" "review lists the activity-monitoring match"
assert_contains "${review}" "01-processes.txt:  733" "review lists the remote tool process"
assert_contains "${review}" "jamf-agent-sample" "review lists the management agent"
assert_contains "${review}" "screen-record-helper" "review lists generic monitoring terms"
assert_contains "${review}" "SCREEN CAPTURE | com.anydesk.anydeskmacos | ALLOWED" "review lists ALLOWED grants"
assert_not_contains "${review}" "MICROPHONE | com.example.recorder | DENIED" "review omits DENIED grants"
assert_contains "${review}" "An ALLOWED privacy grant shows capability" "review includes the interpretation notes"

EMPTY_DIR="${WORK}/empty"
mkdir -p "${EMPTY_DIR}"
build_review "${EMPTY_DIR}"
assert_contains "$(cat "${EMPTY_DIR}/00-review-first.txt")" "No inventory files" "review handles a folder without inventory"

printf '\n%s passed, %s failed\n' "${PASS}" "${FAIL}"
[ "${FAIL}" -eq 0 ]

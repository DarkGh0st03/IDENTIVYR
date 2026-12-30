#!/usr/bin/env bash
# Replaces the password with which the read plane reads the lab's midPoint (ADR-063). Lab only.
#
#   midpoint-lab.sh rotate          give the read plane a new password of the reader and check that midPoint refuses the old
#                                   one; if interrupted, run it again
#   midpoint-lab.sh accepts DIR     what midPoint answers to a copy of a password (file 'password' in DIR)
#
# The rest of the lab is midpoint_lab.py, which must be up, with the password already in the read plane's credential
# directory (admin-plane.sh midpoint-discover puts it there). Scope: the password of the user that reads, this lab's copy and
# the read plane's. Passwords are never printed or passed as arguments. Requires openssl, Docker and python3 (3.11+).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
export IDV_LAB_PROJECT="${IDV_LAB_PROJECT:-identivyr-admin}"
if [[ ! "$IDV_LAB_PROJECT" =~ ^identivyr-[a-z0-9-]{1,40}$ ]]; then
  echo "FAIL: IDV_LAB_PROJECT must match identivyr-[a-z0-9-]+ (got '$IDV_LAB_PROJECT')" >&2
  exit 2
fi
WORK="$REPOSITORY/.lab-data/$IDV_LAB_PROJECT/midpoint"
KEPT="$WORK/secrets/reader"
ROTATION="$WORK/rotation"
READ_PLANE_SECRETS_DIR="${IDV_MP_READ_PLANE_SECRETS_DIR:-$REPOSITORY/infra/admin-plane/.secrets/read-plane-midpoint}"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

native_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
python_cmd() { if command -v python3 >/dev/null 2>&1; then echo python3; else echo python; fi; }
tool() { "$(python_cmd)" "$(native_path "$HERE/midpoint_lab.py")" "$@"; }

replace_file() { # source destination: whole or not at all, readable by its owner only
  install -m 600 "$1" "$2.new"
  mv -f "$2.new" "$2"
}

# In one step, so that an interruption never leaves half of the old credential.
forget_old() {
  rm -rf "$ROTATION/gone"
  mv "$ROTATION/old" "$ROTATION/gone"
  rm -rf "$ROTATION/gone"
}

# What midPoint answers to the password in a directory, as the connector signs in: "accepted", "refused", or a status.
sign_in_with() { tool accepts "$(native_path "$1/password")" || true; } # directory

cmd_accepts() { # directory
  [[ -s "${1:-}/password" ]] || fail "usage: $0 accepts <directory with a copy of the file password>"
  sign_in_with "$1"
}

cmd_rotate() {
  local old="$ROTATION/old" next="$ROTATION/next" held="$READ_PLANE_SECRETS_DIR/midpoint_password" answer value
  [[ -s "$KEPT" ]] || fail "no midPoint: run 'midpoint_lab.py up' first"
  [[ -s "$held" ]] || fail "the read plane has no password yet: run 'admin-plane.sh midpoint-discover' first"
  echo "rotate: if this stops before its last line, discovery can be refused: run '$0 rotate' again"
  (umask 077; mkdir -p "$ROTATION")
  if [[ -d "$old" ]]; then
    echo "rotate: a rotation was interrupted; it starts again"
  else
    rm -rf "$old.new"
    (umask 077; mkdir "$old.new")
    install -m 600 "$held" "$old.new/password"
    mv "$old.new" "$old"
    answer="$(sign_in_with "$old")"
    [[ "$answer" == accepted ]] || { forget_old; fail "the password in use is not accepted before the rotation: $answer (after three wrong ones midPoint refuses the right one too, for 15 minutes)"; }
    pass "control: midPoint accepts the password in use"
  fi
  rm -rf "$next"
  value="$(openssl rand -hex 24)" || fail "no new password: nothing was changed"
  # The beginning satisfies midPoint's rule for passwords: a capital, a small letter, a digit.
  (umask 077; mkdir "$next"; printf 'aZ7-%s' "$value" > "$next/password")
  tool password "$(native_path "$next/password")" || fail "the password was not changed"
  replace_file "$next/password" "$KEPT"
  replace_file "$next/password" "$held"
  pass "new password set in midPoint and given to the read plane"
  # The old one first. After three wrong passwords midPoint refuses the right one too, for 15 minutes: the new one accepted
  # afterwards shows that the old one was refused for what it is.
  answer="$(sign_in_with "$old")"
  [[ "$answer" == refused ]] || fail "midPoint does not refuse the old password: $answer"
  # What the read plane holds, not this lab's own copy.
  replace_file "$held" "$next/password"
  answer="$(sign_in_with "$next")"
  [[ "$answer" == accepted ]] || fail "midPoint does not accept what the read plane holds: $answer"
  pass "midPoint refuses the old password and accepts the new one"
  rm -rf "$next"
  forget_old
  pass "password of the reader rotated: the read plane uses the new one at its next run"
}

case "${1:-}" in
  rotate) cmd_rotate ;;
  accepts) cmd_accepts "${2:-}" ;;
  *) sed -n '4,6p' "$0" >&2; exit 2 ;;
esac

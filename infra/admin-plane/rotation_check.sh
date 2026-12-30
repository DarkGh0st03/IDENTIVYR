#!/usr/bin/env bash
# Interrupts the rotation of a connector's credential at every command, on a running lab.
#
#   rotation_check.sh infra/postgresql-lab/postgresql-lab.sh
#   rotation_check.sh infra/active-directory-lab/ad-lab.sh
#   rotation_check.sh infra/enterprise-keycloak-lab/keycloak-lab.sh
#   rotation_check.sh infra/midpoint-lab/midpoint-lab.sh
#
# For N = 1, 2, … it kills "rotate" (SIGKILL) just before the N-th place where it runs a command, until one run reaches the
# end. After each kill it repeats "rotate" and checks that this alone is enough: it succeeds, the target
# refuses the credential in use before the interruption and accepts the one that the read plane holds now.
# With a second argument it begins there, to go on after a stop. It leaves the lab with a new credential, and
# nothing else changed. Environment: as the lab's script.
set -euo pipefail

LAB="${1:?usage: $0 <lab script> [first interruption]}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fail() { echo "FAIL $*" >&2; exit 1; }
case "$LAB" in
  *postgresql-lab.sh) SOURCE=postgresql ;;
  *ad-lab.sh) SOURCE=active-directory ;;
  *keycloak-lab.sh) SOURCE=keycloak ;;
  *midpoint-lab.sh) SOURCE=midpoint ;;
  *) fail "not a lab with a credential to rotate: $LAB" ;;
esac
HELD="$HERE/.secrets/read-plane-$SOURCE"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# What the read plane holds, under the names that "accepts" expects.
held() { # directory
  rm -rf "$1"
  (umask 077; mkdir "$1")
  if [[ "$SOURCE" == postgresql ]]; then
    cp "$HELD/postgresql_client.pem" "$1/client.pem"
    openssl pkcs8 -inform DER -nocrypt -in "$HELD/postgresql_client.pk8" -out "$1/client.key"
  elif [[ "$SOURCE" == keycloak ]]; then
    cp "$HELD/keycloak_client_secret" "$1/reader"
  elif [[ "$SOURCE" == midpoint ]]; then
    cp "$HELD/midpoint_password" "$1/password"
  else
    cp "$HELD/active_directory_password" "$1/password"
  fi
}
accepts() { "$LAB" accepts "$1"; }

cat > "$WORK/kill.sh" <<'EOF'
count=0
declare -A seen
at_command() { # each place in the program once: a loop over all the certificates ever issued has no end
  [[ $BASHPID == "$$" && " ${FUNCNAME[*]} " == *" cmd_rotate "* ]] || return 0
  local place="${BASH_LINENO[*]} $1"
  [[ -z "${seen[$place]:-}" ]] || return 0
  seen[$place]=1
  count=$((count + 1))
  [[ $count -lt $STOP_AT ]] || { printf '%s' "$1" > "$STOP_FILE"; kill -9 $$; }
}
if [[ "${STOP_AT:-}" && "$0" == *-lab.sh ]]; then
  set -T
  trap 'at_command "$BASH_COMMAND"' DEBUG
fi
EOF

first="${2:-1}"
n=$((first - 1))
without=0
while :; do
  n=$((n + 1))
  held "$WORK/before"
  [[ "$(accepts "$WORK/before")" == accepted* ]] || fail "before interruption $n the read plane's credential is not accepted"
  rm -f "$WORK/stopped"
  status=0
  { STOP_AT=$n STOP_FILE="$WORK/stopped" BASH_ENV="$WORK/kill.sh" "$LAB" rotate > "$WORK/log" 2>&1; } 2>/dev/null || status=$?
  if [[ ! -e "$WORK/stopped" ]]; then
    [[ $status == 0 ]] || { cat "$WORK/log" >&2; fail "the rotation that was not interrupted failed ($status)"; }
    break
  fi
  [[ $status == 137 ]] || fail "interruption $n: status $status instead of a kill"
  held "$WORK/between" 2>/dev/null || fail "interruption $n left an unreadable file in the read plane"
  between="$(accepts "$WORK/between" 2>/dev/null)" || between="target not ready"
  [[ "$between" == accepted* ]] || without=$((without + 1))
  "$LAB" rotate > "$WORK/log" 2>&1 || { cat "$WORK/log" >&2; fail "interruption $n, before: $(cat "$WORK/stopped"): the repeated rotation failed"; }
  held "$WORK/after"
  [[ "$(accepts "$WORK/after")" == accepted* ]] || fail "interruption $n: the read plane's credential is not accepted after the repetition"
  [[ -z "$(find "$HELD" -type f \( -name 'postgresql_client.*' -o -name active_directory_password -o -name keycloak_client_secret -o -name midpoint_password \) ! -perm 600)" ]] || fail "interruption $n: a credential of the read plane is not 0600"
  old="$(accepts "$WORK/before")"
  [[ "$old" == revoked || "$old" == refused || "$old" == "refused refused" ]] || fail "interruption $n: the old credential is not refused: $old"
  printf '%3d  read plane meanwhile: %-8s  before: %.90s\n' "$n" "${between%% *}" "$(head -n 1 "$WORK/stopped")"
done
[[ $n -gt 10 ]] || fail "only $n commands: the interruption does not work"
echo "ok   interruptions $first to $((n - 1)) of $SOURCE: each repaired by repeating the command; after $without of them the read plane was refused until then"

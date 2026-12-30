#!/usr/bin/env bash
# IDENTIVYR M1.3 lab: a dedicated, disposable Samba AD domain controller as the target of Active Directory
# discovery. Built from the E-02a experiment (docs/08-engineering/e-02a-results.md).
#
#   ad-lab.sh bootstrap     create the target's PKI (a lab CA of its own, the DC's certificate for
#                           dc1.lab.identivyr.test), build the DC image and start the DC on its own Docker
#                           network, with no published port
#   ad-lab.sh fixtures      export the synthetic directory fixtures of the lab dataset and add them as the
#                           provisioning identity; the evaluation manifest is written apart and never given
#                           to discovery
#   ad-lab.sh adversarial   add the separate adversarial accounts (adversarial.ldif, M1.4c C-61) as the
#                           provisioning identity; run only after the baseline identity evaluation
#   ad-lab.sh identity      create the discovery identity svc-idv-discovery: an ordinary domain user outside
#                           the covered subtree, no group but Domain Users, no delegation
#   ad-lab.sh credential    copy the discovery identity's password and the target CA into the read plane's
#                           Active Directory credential directory, and write the connector's settings
#   ad-lab.sh rotate        give the read plane a new password of the discovery identity and check that the DC
#                           refuses the old one at once; repeat it if it was interrupted
#   ad-lab.sh denials       check, from a probe container on the lab network bound as the discovery identity,
#                           that the DC refuses every write, credential read and deleted-object read it must
#   ad-lab.sh delete-user SAM       delete one fixture user (provisioning identity)
#   ad-lab.sh move-user SAM         move one fixture user to the top of the covered subtree
#   ad-lab.sh reader-changes USN    as the discovery identity: what an incremental query from USN would
#                                   see (uSNChanged >= USN in the covered subtree, and deleted objects)
#   ad-lab.sh churn SECONDS         as the provisioning identity, change one group's description many
#                                   times a second for SECONDS of wall time (in the background): concurrent
#                                   change during a scan
#   ad-lab.sh churn-wait    wait until the last churn has stopped writing (at most 120 s)
#   ad-lab.sh relay MODE    answer "busy" in the DC's place on port 1636 of its container (once, binds or none:
#                           see busy_relay.py); relay-stop ends it and prints what was asked and answered
#   ad-lab.sh membership STEP       as the provisioning identity: the groups of M2-8 (fixtures, outside, foreign,
#                                   no-foreign, hidden, shown, closed), generated SEED ACCOUNTS GROUPS (M2-13), hide or show the
#                                   member list of any GROUP, remove GROUP SAM, number SAM NUMBER, or dump: stored memberships and tokenGroups as
#                                   JSON; see membership_target.py
#   ad-lab.sh usn           print the DC's highestCommittedUSN
#   ad-lab.sh reprovision   delete the domain and provision a new one (another domain SID)
#   ad-lab.sh facts         print the network, the domain SID and the DC's invocation id
#   ad-lab.sh status        show the DC's state and resource use
#   ad-lab.sh teardown      delete the DC, its volume and network, and this lab's files
#
# Scope: the Compose project <IDV_LAB_PROJECT>-ad (its container, volume and network <IDV_LAB_PROJECT>-ad),
# the image identivyr-ad-dc:m1.3, probe containers it starts with --rm, and the files under
# infra/active-directory-lab/.secrets, .lab-data/<project>/active-directory and the Active Directory files
# of the read plane's credential directory. No other container, volume, network or directory is touched.
#
# Credentials: the provisioning identity is local root on the DC's database (docker exec and the ldb tools
# on sam.ldb); no administrator password is chosen or kept (ADR-040 §4). Fixture accounts have no
# password. The discovery identity's password is random, written to files only (never an argument), and
# given to the read plane only. Secret values are never printed.
#
# Requires Docker with Compose v2, openssl and python3 (3.11+).
# Decisions: docs/05-architecture-design/adr/ADR-040-database-and-directory-discovery.md
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
PROJECT="${IDV_LAB_PROJECT:-identivyr-admin}"
if [[ ! "$PROJECT" =~ ^identivyr-[a-z0-9-]{1,40}$ ]]; then
  echo "FAIL: IDV_LAB_PROJECT must match identivyr-[a-z0-9-]+ (got '$PROJECT')" >&2
  exit 2
fi
COMPOSE_PROJECT="$PROJECT-ad"
NETWORK="$PROJECT-ad"
IMAGE=identivyr-ad-dc:m1.3
DC_HOST=dc1.lab.identivyr.test
SAM=/var/lib/samba/private/sam.ldb
DOMAIN_DN="DC=lab,DC=identivyr,DC=test"
ROOT_DN="OU=IDV-Sample-Bank,$DOMAIN_DN"
PLATFORM_DN="OU=Platform,$DOMAIN_DN"
READER=svc-idv-discovery
READER_UPN="$READER@lab.identivyr.test"
SECRETS="$HERE/.secrets"
CA_DIR="$SECRETS/ca"
TARGET_SECRETS="$SECRETS/target"
READER_DIR="$SECRETS/reader"
WORK="$REPOSITORY/.lab-data/$PROJECT/active-directory"
FIXTURES_DIR="$WORK/fixtures"
EVALUATION_DIR="$WORK/evaluation"
DATASET_DIR="$REPOSITORY/.lab-data/$PROJECT/synthetic-org"
READ_PLANE_SECRETS_DIR="${IDV_AD_READ_PLANE_SECRETS_DIR:-$REPOSITORY/infra/admin-plane/.secrets/read-plane-active-directory}"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

mixed_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

python_cmd() {
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo python3
  elif command -v python >/dev/null 2>&1 && python -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo python
  else
    fail "Python 3.11 or later is required"
  fi
}

compose() {
  IDV_AD_SECRET_DIR="$(native_path "$TARGET_SECRETS")" IDV_AD_NETWORK="$NETWORK" \
    docker compose -p "$COMPOSE_PROJECT" -f "$(native_path "$HERE/compose.yaml")" "$@"
}

dc() { echo "$COMPOSE_PROJECT-dc-1"; }

# The provisioning identity: local root on the DC's database.
dc_ldb() { # tool [arguments...]
  local tool="$1"
  shift
  MSYS_NO_PATHCONV=1 docker exec -i "$(dc)" "$tool" -H "$SAM" "$@"
}

container_running() {
  [[ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc)" 2>/dev/null)" == healthy ]]
}

require_target() {
  container_running || fail "the Active Directory target is not running: run '$0 bootstrap' first"
}

ossl() {
  MSYS_NO_PATHCONV=1 openssl "$@" 2>/dev/null || { MSYS_NO_PATHCONV=1 openssl "$@" >&2 || true; fail "openssl $1 failed"; }
}

random_password() { # 32 characters from four classes (the domain's complexity policy)
  "$(python_cmd)" -c 'import secrets,string
a=string.ascii_letters+string.digits
print("".join(secrets.choice(a) for _ in range(28))+"aZ7!",end="")'
}

# The target's PKI: a lab CA for this target only (EC P-256, 30 days) and the DC's server certificate
# with the name dc1.lab.identivyr.test only.
create_pki() {
  if [[ -s "$CA_DIR/ca.pem" && -s "$TARGET_SECRETS/server.key" && -s "$TARGET_SECRETS/server.pem" ]]; then
    pass "target PKI kept ($CA_DIR)"
    return
  fi
  command -v openssl >/dev/null 2>&1 || fail "openssl is required"
  rm -rf "$CA_DIR" "$TARGET_SECRETS"
  mkdir -p "$CA_DIR" "$TARGET_SECRETS"
  chmod 700 "$SECRETS" "$CA_DIR" "$TARGET_SECRETS"
  local ext="$CA_DIR/ext.cnf"
  (
    umask 077
    ossl ecparam -name prime256v1 -genkey -noout -out "$(native_path "$CA_DIR/ca.key")"
    ossl req -x509 -new -key "$(native_path "$CA_DIR/ca.key")" -sha256 -days 30 -subj "/O=IDENTIVYR lab/CN=IDENTIVYR Active Directory lab CA" \
      -addext "basicConstraints=critical,CA:true,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out "$(native_path "$CA_DIR/ca.pem")"
    cat > "$ext" <<EOF
[server]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DC_HOST
EOF
    ossl ecparam -name prime256v1 -genkey -noout -out "$(native_path "$TARGET_SECRETS/server.key")"
    ossl req -new -key "$(native_path "$TARGET_SECRETS/server.key")" -subj "/O=IDENTIVYR lab/CN=$DC_HOST" -out "$(native_path "$CA_DIR/server.csr")"
    ossl x509 -req -in "$(native_path "$CA_DIR/server.csr")" -CA "$(native_path "$CA_DIR/ca.pem")" -CAkey "$(native_path "$CA_DIR/ca.key")" \
      -CAcreateserial -days 30 -sha256 -extfile "$(native_path "$ext")" -extensions server -out "$(native_path "$TARGET_SECRETS/server.pem")"
  )
  rm -f "$CA_DIR"/*.csr "$CA_DIR"/*.srl "$ext"
  cp "$CA_DIR/ca.pem" "$TARGET_SECRETS/ca.pem"
  pass "target PKI created: lab CA (this target only), DC certificate for $DC_HOST"
}

cmd_bootstrap() {
  create_pki
  # In a container that cannot reach the package mirrors from a build, tools/validation/cloud.sh builds the
  # same Dockerfile beforehand and sets this.
  if [[ "${IDV_LAB_PREBUILT_IMAGES:-}" == 1 ]]; then
    docker image inspect "$IMAGE" >/dev/null 2>&1 || fail "IDV_LAB_PREBUILT_IMAGES is set, but $IMAGE does not exist"
  else
    compose build -q
  fi
  compose up -d --wait --wait-timeout 300 >/dev/null
  cmd_exposure
  pass "Samba AD DC running on network $NETWORK as $DC_HOST ($IMAGE, $(docker image inspect -f '{{.Id}}' "$IMAGE" | cut -c1-19))"
}

cmd_exposure() {
  local id
  id="$(dc)"
  [[ -z "$(docker port "$id")" ]] || fail "the DC publishes ports: $(docker port "$id")"
  [[ "$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id")" == "$NETWORK " ]] \
    || fail "the DC is attached to networks other than $NETWORK"
  parameter() { MSYS_NO_PATHCONV=1 docker exec "$id" testparm -s --parameter-name="$1" 2>/dev/null; }
  [[ "$(parameter 'tls priority')" == 'NORMAL:-VERS-ALL:+VERS-TLS1.3' ]] || fail "TLS 1.3 only is not configured"
  [[ "$(parameter 'ldap server require strong auth')" == Yes ]] || fail "strong LDAP authentication is not required"
  [[ "$(parameter 'restrict anonymous')" == 2 ]] || fail "anonymous access is not restricted"
  [[ "$(parameter 'tls certfile')" == /var/lib/samba/private/tls/idv-server.pem ]] || fail "the DC does not use the lab certificate"
  pass "DC publishes no port; attached to $NETWORK only; TLS 1.3 only; strong LDAP authentication required"
}

ldb_value() { # base scope filter attribute: the attribute's single value, read as the provisioning identity
  dc_ldb ldbsearch -b "$1" -s "$2" "$3" "$4" 2>/dev/null | sed -n "s/^$4: //p" | head -n 1
}

ldb_sid() { # base scope filter: the entry's objectSid in string form
  dc_ldb ldbsearch -b "$1" -s "$2" "$3" objectSid 2>/dev/null | sed -n 's/^objectSid: //p' | head -n 1
}

cmd_fixtures() {
  require_target
  [[ -f "$DATASET_DIR/manifest.json" ]] || fail "no synthetic dataset in $DATASET_DIR: run 'admin-plane.sh seed' first"
  "$(python_cmd)" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" export-active-directory "$(native_path "$DATASET_DIR")" \
    --output "$(native_path "$FIXTURES_DIR")" --evaluation "$(native_path "$EVALUATION_DIR")" --force >/dev/null
  if [[ -n "$(ldb_value "$ROOT_DN" base '(objectClass=organizationalUnit)' ou)" ]]; then
    pass "fixtures already added; kept (evaluation manifest rewritten in $EVALUATION_DIR)"
    return
  fi
  dc_ldb ldbadd < "$FIXTURES_DIR/fixtures.ldif" >/dev/null
  # The non-default primary group needs the group's RID, known only once it exists.
  local change account group rid
  change="$("$(python_cmd)" -c 'import json,sys; c=json.load(open(sys.argv[1]))["primary_group_change"]; print(c["account_dn"]+"|"+c["group_dn"])' \
    "$(native_path "$EVALUATION_DIR/evaluation.json")")"
  account="${change%%|*}"
  group="${change##*|}"
  rid="$(ldb_sid "$group" base '(objectClass=group)')"
  rid="${rid##*-}"
  [[ "$rid" =~ ^[0-9]+$ ]] || fail "no RID for $group"
  dc_ldb ldbmodify >/dev/null <<EOF
dn: $account
changetype: modify
replace: primaryGroupID
primaryGroupID: $rid
EOF
  # Hardening the lab domain, as a real one should be: ordinary users may not join computers (the AD
  # default lets every authenticated user create ten computer accounts).
  dc_ldb ldbmodify >/dev/null <<EOF
dn: $DOMAIN_DN
changetype: modify
replace: ms-DS-MachineAccountQuota
ms-DS-MachineAccountQuota: 0
EOF
  pass "fixtures added under $ROOT_DN (and one user under OU=Outside); primary group of one account changed; machine account quota 0"
}

cmd_adversarial() {
  require_target
  local ldif="$FIXTURES_DIR/adversarial.ldif" sam
  [[ -s "$ldif" ]] || fail "no adversarial fixtures in $FIXTURES_DIR: run '$0 fixtures' first"
  sam="$(sed -n 's/^sAMAccountName: //p' "$ldif" | head -n 1)"
  [[ "$sam" =~ ^[a-z0-9.-]{1,40}$ ]] || fail "$ldif names no account"
  if [[ -n "$(ldb_value "$ROOT_DN" sub "(&(objectClass=user)(sAMAccountName=$sam))" sAMAccountName)" ]]; then
    pass "adversarial account $sam already added; kept"
    return
  fi
  dc_ldb ldbadd < "$ldif" >/dev/null
  pass "adversarial account $sam added under $ROOT_DN (C-61); the baseline fixtures are unchanged"
}

cmd_identity() {
  require_target
  mkdir -p "$READER_DIR"
  chmod 700 "$READER_DIR"
  if [[ -z "$(ldb_value "$PLATFORM_DN" base '(objectClass=organizationalUnit)' ou)" ]]; then
    printf 'dn: %s\nobjectClass: organizationalUnit\n\n' "$PLATFORM_DN" | dc_ldb ldbadd >/dev/null
  fi
  if [[ -z "$(ldb_value "$PLATFORM_DN" sub "(sAMAccountName=$READER)" sAMAccountName)" ]]; then
    (umask 077; random_password > "$READER_DIR/password")
    # The password goes from its file to the DC's database through standard input only.
    "$(python_cmd)" - "$(native_path "$READER_DIR/password")" "$PLATFORM_DN" "$READER" "$READER_UPN" <<'EOF' | dc_ldb ldbadd >/dev/null
import base64, sys
secret = open(sys.argv[1], encoding="utf-8").read().strip()
pwd = base64.b64encode(f'"{secret}"'.encode("utf-16-le")).decode()
sys.stdout.buffer.write((f"dn: CN={sys.argv[3]},{sys.argv[2]}\nobjectClass: user\nsAMAccountName: {sys.argv[3]}\n"
                         f"userPrincipalName: {sys.argv[4]}\nuserAccountControl: 66048\nunicodePwd:: {pwd}\n\n").encode())
EOF
  fi
  [[ -s "$READER_DIR/password" ]] || fail "the discovery identity exists but its password file is missing: run '$0 teardown' and start again"
  local entry
  entry="$(dc_ldb ldbsearch -b "$PLATFORM_DN" -s sub "(sAMAccountName=$READER)" memberOf adminCount primaryGroupID userAccountControl 2>/dev/null)"
  ! grep -q '^memberOf:' <<<"$entry" || fail "the discovery identity is a member of a group"
  ! grep -q '^adminCount:' <<<"$entry" || fail "the discovery identity is marked adminCount"
  grep -q '^primaryGroupID: 513$' <<<"$entry" || fail "the discovery identity's primary group is not Domain Users"
  grep -q '^userAccountControl: 66048$' <<<"$entry" || fail "the discovery identity is not a plain enabled user"
  pass "discovery identity $READER: ordinary user in $PLATFORM_DN, only Domain Users (primary), no adminCount, no delegation"
}

domain_sid() {
  ldb_sid "$DOMAIN_DN" base '(objectClass=domain)'
}

invocation_id() {
  local service
  service="$(dc_ldb ldbsearch -b '' -s base '(objectClass=*)' dsServiceName 2>/dev/null | sed -n 's/^dsServiceName: //p' | head -n 1)"
  dc_ldb ldbsearch -b "$service" -s base '(objectClass=*)' invocationId 2>/dev/null | sed -n 's/^invocationId: //p' | head -n 1
}

cmd_usn() {
  dc_ldb ldbsearch -b '' -s base '(objectClass=*)' highestCommittedUSN 2>/dev/null | sed -n 's/^highestCommittedUSN: //p' | head -n 1
}

cmd_credential() {
  [[ -s "$READER_DIR/password" ]] || fail "no discovery identity: run '$0 identity' first"
  mkdir -p "$READ_PLANE_SECRETS_DIR"
  chmod 700 "$READ_PLANE_SECRETS_DIR"
  install -m 600 "$READER_DIR/password" "$READ_PLANE_SECRETS_DIR/active_directory_password"
  mkdir -p "$WORK"
  cp "$CA_DIR/ca.pem" "$WORK/ca.pem"
  local sid base
  sid="$(domain_sid)"
  [[ "$sid" =~ ^S-1-5-21-[0-9]+-[0-9]+-[0-9]+$ ]] || fail "could not read the domain SID"
  base="$(tr 'A-Z' 'a-z' <<<"$ROOT_DN")"
  {
    echo "network=$NETWORK"
    echo "host=$DC_HOST"
    echo "user=$READER_UPN"
    echo "ca-file=$(mixed_path "$WORK/ca.pem")"
    echo "base-dns=$base"
    echo "domain-sid=$sid"
    echo "source-identity=$sid"
  } > "$WORK/connector.properties"
  pass "password of $READER copied into the read plane's Active Directory credential directory"
}

# --- Denials: the discovery identity on the wire ------------------------------------------------------

# A probe container on the lab network, from the DC image (its ldb tools speak LDAP), bound as the
# discovery identity over LDAP with Kerberos or NTLM signing and sealing (the DC requires strong
# authentication). Its credentials file is built in the probe's private tmpfs from the mounted password
# file, never passed as an argument.
probe() { # script
  # As the invoking user (the password file is 0600 on Linux), with private writable scratch directories.
  MSYS_NO_PATHCONV=1 docker run --rm -i --network "$NETWORK" --read-only --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,size=16m,mode=1777 --tmpfs /run/samba:rw,size=4m,mode=1777 \
    --tmpfs /var/lib/samba:rw,size=16m,mode=1777 --tmpfs /var/cache/samba:rw,size=4m,mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges --memory 128m --pids-limit 64 -e HOME=/tmp \
    --mount "type=bind,source=$(native_path "$READER_DIR"),target=/run/idv,readonly" \
    --entrypoint sh "$IMAGE" -s <<EOF
set -u
umask 077
printf '[global]\n  realm = LAB.IDENTIVYR.TEST\n  workgroup = IDVLAB\n  client ldap sasl wrapping = seal\n' > /tmp/smb.conf
printf 'username = $READER\ndomain = IDVLAB\npassword = %s\n' "\$(cat /run/idv/password)" > /tmp/auth
export L="-H ldap://$DC_HOST --configfile=/tmp/smb.conf -A /tmp/auth"
$1
EOF
}

# --- Rotation -----------------------------------------------------------------------------------------

# What the DC answers to the password in a directory, as the connector signs in (simple bind over LDAPS) and
# with NTLM: "accepted accepted", "refused refused", or the error.
login_with() { # directory
  cp "$CA_DIR/ca.pem" "$1/ca.pem"
  READER_DIR="$1" probe "$(cat <<EOF
printf '  tls cafile = /run/idv/ca.pem\n  tls verify peer = ca_and_name\n' >> /tmp/smb.conf
answer() {
  if r="\$(ldbsearch "\$@" --configfile=/tmp/smb.conf -A /tmp/auth -b "$PLATFORM_DN" -s base dn 2>&1)"; then echo accepted
  elif printf '%s' "\$r" | grep 'LDAP_INVALID_CREDENTIALS.*data 52e' >/dev/null; then echo refused
  else printf '%s' "\$r" | tr '\n' ' ' | cut -c1-200; fi
}
echo "\$(answer -H ldaps://$DC_HOST --simple-bind-dn=$READER_UPN) \$(answer -H ldap://$DC_HOST --use-kerberos=off)"
EOF
)" || true
}

# Two changes. After one, a DC goes on accepting the password before it for some time ("old password allowed
# period", 60 minutes), also for a simple bind. The first change is to a password that nobody keeps: it is
# that one which stays valid, and the old one is refused at once.
change_password() { # file with the new password
  "$(python_cmd)" - "$(native_path "$1")" "CN=$READER,$PLATFORM_DN" <<'EOF' | dc_ldb ldbmodify >/dev/null
import base64, secrets, sys
for password in (secrets.token_urlsafe(32) + "aZ7!", open(sys.argv[1], encoding="utf-8").read().strip()):
    value = base64.b64encode(f'"{password}"'.encode("utf-16-le")).decode()
    print(f"dn: {sys.argv[2]}\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: {value}\n")
EOF
}

replace_file() { # source destination: whole or not at all, readable by its owner only
  install -m 600 "$1" "$2.new"
  mv -f "$2.new" "$2"
}

# In one step, so that an interruption never leaves half of the old credential.
forget_old() {
  rm -rf "$SECRETS/gone"
  mv "$SECRETS/old" "$SECRETS/gone"
  rm -rf "$SECRETS/gone"
}

cmd_accepts() { # directory: what the target answers to a copy of a credential, for example a kept old one
  require_target
  [[ -d "${1:-}" ]] || fail "usage: $0 accepts <directory with a copy of the file password>"
  login_with "$1"
}

cmd_rotate() {
  require_target
  [[ -s "$READER_DIR/password" ]] || fail "no discovery identity: run '$0 identity' first"
  [[ -s "$READ_PLANE_SECRETS_DIR/active_directory_password" ]] || fail "the read plane has no password yet: run '$0 credential'"
  local old="$SECRETS/old" next="$SECRETS/next" answer
  echo "rotate: if this stops before its last line, discovery can be refused: run '$0 rotate' again"
  if [[ -d "$old" ]]; then
    echo "rotate: a rotation was interrupted; it starts again"
  else
    rm -rf "$old.new"
    (umask 077; mkdir "$old.new")
    install -m 600 "$READER_DIR/password" "$old.new/password"
    mv "$old.new" "$old"
    answer="$(login_with "$old")"
    [[ "$answer" == "accepted accepted" ]] || { forget_old; fail "the password in use is not accepted before the rotation: $answer"; }
    pass "control: the DC accepts the password in use"
  fi
  rm -rf "$next"
  (umask 077; mkdir "$next"; random_password > "$next/password")
  change_password "$next/password"
  replace_file "$next/password" "$READER_DIR/password"
  replace_file "$next/password" "$READ_PLANE_SECRETS_DIR/active_directory_password"
  pass "new password set in the directory and given to the read plane"
  # What the read plane holds, not this lab's own copy.
  replace_file "$READ_PLANE_SECRETS_DIR/active_directory_password" "$next/password"
  answer="$(login_with "$next")"
  [[ "$answer" == "accepted accepted" ]] || fail "the DC does not accept what the read plane holds: $answer"
  answer="$(login_with "$old")"
  [[ "$answer" == "refused refused" ]] || fail "the DC does not refuse the old password: $answer"
  pass "the DC accepts the new password and refuses the old one (simple bind over LDAPS, NTLM)"
  rm -rf "$next"
  forget_old
  pass "password of $READER rotated: the read plane uses the new one at its next run"
}

cmd_denials() {
  require_target
  [[ -s "$READER_DIR/password" ]] || fail "no discovery identity: run '$0 identity' first"
  local evaluation user group out
  evaluation="$(native_path "$EVALUATION_DIR/evaluation.json")"
  user="$("$(python_cmd)" -c 'import json,sys; o=json.load(open(sys.argv[1]))["objects"]; print(next(v["dn"] for k,v in sorted(o.items()) if v["type"]=="ad.user"))' "$evaluation")"
  group="$("$(python_cmd)" -c 'import json,sys; o=json.load(open(sys.argv[1]))["objects"]; print(o["grp-all-staff"]["dn"])' "$evaluation")"
  out="$(probe "$(cat <<EOF
try() { # label: the command on stdin must fail with insufficient access (LDAP 50) or constraint (19)
  label="\$1"; r="\$(sh 2>&1)"; s=\$?
  if [ \$s -ne 0 ] && printf '%s' "\$r" | grep -qiE 'INSUFF_ACCESS_RIGHTS|insufficient access|\\(50\\)|CONSTRAINT_VIOLATION|\\(19\\)|UNWILLING_TO_PERFORM|\\(53\\)'; then
    echo "DENIED \$label"
  else
    echo "ACCEPTED \$label: \$(printf '%s' "\$r" | tr '\n' ' ' | cut -c1-160)"
  fi
}
control() { label="\$1"; if r="\$(sh 2>&1)"; then echo "CONTROL \$label \$(printf '%s' "\$r" | grep -c '^dn:')"; else echo "CONTROL-FAILED \$label: \$(printf '%s' "\$r" | tr '\n' ' ' | cut -c1-160)"; fi; }
echo 'ldbsearch \$L -b "$ROOT_DN" -s sub "(objectClass=user)" sAMAccountName' | control read-users
echo 'ldbsearch \$L -b "" -s base "(objectClass=*)" highestCommittedUSN' | control read-rootdse
printf 'dn: $user\nchangetype: modify\nreplace: description\ndescription: idv-denial\n' > /tmp/m1
echo 'ldbmodify \$L /tmp/m1' | try write.modify-other-user
printf 'dn: CN=idv-denial-user,OU=People,$ROOT_DN\nobjectClass: user\nsAMAccountName: idv-denial-user\n' > /tmp/m2
echo 'ldbadd \$L /tmp/m2' | try write.add-user
printf 'dn: CN=IDV-DENIAL-PC,OU=Computers,$ROOT_DN\nobjectClass: computer\nsAMAccountName: IDV-DENIAL-PC\$\n' > /tmp/m3
echo 'ldbadd \$L /tmp/m3' | try write.join-computer
printf 'dn: CN=idv-denial-pc2,CN=Computers,$DOMAIN_DN\nobjectClass: computer\nsAMAccountName: idv-denial-pc2\$\n' > /tmp/m3b
echo 'ldbadd \$L /tmp/m3b' | try write.join-computer-default-container
echo 'ldbdel \$L "$user"' | try write.delete-user
printf 'dn: $group\nchangetype: modify\nadd: member\nmember: CN=$READER,$PLATFORM_DN\n' > /tmp/m4
echo 'ldbmodify \$L /tmp/m4' | try escalation.add-self-to-group
printf 'dn: CN=Domain Admins,CN=Users,$DOMAIN_DN\nchangetype: modify\nadd: member\nmember: CN=$READER,$PLATFORM_DN\n' > /tmp/m5
echo 'ldbmodify \$L /tmp/m5' | try escalation.add-self-to-domain-admins
printf 'dn: CN=$READER,$PLATFORM_DN\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 66080\n' > /tmp/m6
echo 'ldbmodify \$L /tmp/m6' | try escalation.self-account-control
printf 'dn: CN=$READER,$PLATFORM_DN\nchangetype: modify\nreplace: description\ndescription: idv-denial\n' > /tmp/m6b
echo 'ldbmodify \$L /tmp/m6b' | try write.self-description
printf 'dn: CN=$READER,$PLATFORM_DN\nchangetype: modify\nreplace: servicePrincipalName\nservicePrincipalName: HTTP/idv-denial\n' > /tmp/m6c
echo 'ldbmodify \$L /tmp/m6c' | try escalation.self-service-principal-name
printf 'dn: $user\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: IgBJAGQAdgAtAGQAZQBuAGkAYQBsAC0AMQAhACIA\n' > /tmp/m7
echo 'ldbmodify \$L /tmp/m7' | try credential.reset-other-password
printf 'dn: $DOMAIN_DN\nchangetype: modify\nreplace: ms-DS-MachineAccountQuota\nms-DS-MachineAccountQuota: 10\n' > /tmp/m8
echo 'ldbmodify \$L /tmp/m8' | try write.domain-policy
# Credential attributes: the search must succeed and return the users, without one value of the attribute.
for a in unicodePwd dBCSPwd ntPwdHistory lmPwdHistory supplementalCredentials msDS-KeyCredentialLink msDS-ManagedPassword; do
  if r="\$(ldbsearch \$L -b "$ROOT_DN" -s sub "(objectClass=user)" \$a 2>&1)"; then
    users="\$(printf '%s\n' "\$r" | grep -c '^dn:')"; n="\$(printf '%s\n' "\$r" | grep -ci "^\$a:")"
    [ "\$users" -gt 0 ] && [ "\$n" = 0 ] && echo "DENIED credential.read-\$a (\$users users, no value)" || echo "ACCEPTED credential.read-\$a: \$n value(s) of \$users users"
  else
    echo "CONTROL-FAILED credential.read-\$a: \$(printf '%s' "\$r" | tr '\n' ' ' | cut -c1-160)"
  fi
done
# Deleted objects (tombstones), with the show-deleted control: the search succeeds and returns nothing.
if r="\$(ldbsearch \$L --controls=show_deleted:1 -b "$DOMAIN_DN" -s sub "(isDeleted=TRUE)" dn 2>&1)"; then
  # The Deleted Objects container itself is visible (it is marked isDeleted); its tombstones must not be.
  n="\$(printf '%s\n' "\$r" | grep '^dn:' | grep -vc '^dn: CN=Deleted Objects,DC=')"
  [ "\$n" = 0 ] && echo "DENIED deleted-objects.read" || echo "ACCEPTED deleted-objects.read: \$n entr(y/ies)"
else
  echo "CONTROL-FAILED deleted-objects.read: \$(printf '%s' "\$r" | tr '\n' ' ' | cut -c1-160)"
fi
EOF
)")"
  local accepted controls denied
  controls="$(grep -c '^CONTROL ' <<<"$out" || true)"
  denied="$(grep -c '^DENIED ' <<<"$out" || true)"
  accepted="$(grep -E '^(ACCEPTED|CONTROL-FAILED)' <<<"$out" || true)"
  sed 's/^/     /' <<<"$out"
  [[ -z "$accepted" ]] || fail "the DC accepted operations of the discovery identity it must refuse, or a control failed"
  [[ "$controls" == 2 && "$denied" -ge 20 ]] || fail "unexpected denial results ($controls controls, $denied denials)"
  pass "target-side denials: $denied operations of $READER refused by the DC; $controls read controls accepted"
  pass "residual recorded: the identity may change its own password (the SELF right of every user), and read the directory beyond the covered subtree"
}

cmd_delete_user() { # sam
  require_target
  [[ "${1:-}" =~ ^[a-z0-9.-]{1,40}$ ]] || fail "usage: $0 delete-user SAM"
  local dn
  dn="$(dc_ldb ldbsearch -b "$ROOT_DN" -s sub "(&(objectClass=user)(sAMAccountName=$1))" dn 2>/dev/null | sed -n 's/^dn: //p' | head -n 1)"
  [[ -n "$dn" ]] || fail "no user $1 under $ROOT_DN"
  dc_ldb ldbdel "$dn" >/dev/null
  echo "$dn"
}

cmd_move_user() { # sam
  require_target
  [[ "${1:-}" =~ ^[a-z0-9.-]{1,40}$ ]] || fail "usage: $0 move-user SAM"
  local dn
  dn="$(dc_ldb ldbsearch -b "$ROOT_DN" -s sub "(&(objectClass=user)(sAMAccountName=$1))" dn 2>/dev/null | sed -n 's/^dn: //p' | head -n 1)"
  [[ -n "$dn" ]] || fail "no user $1 under $ROOT_DN"
  dc_ldb ldbrename "$dn" "${dn%%,*},$ROOT_DN" >/dev/null
  echo "${dn%%,*},$ROOT_DN"
}

cmd_reader_changes() { # usn: what an incremental query of the discovery identity from that USN sees
  require_target
  [[ "${1:-}" =~ ^[0-9]+$ ]] || fail "usage: $0 reader-changes USN"
  probe "$(cat <<EOF
ldbsearch \$L -b "$ROOT_DN" -s sub "(uSNChanged>=$1)" dn 2>/dev/null | sed -n 's/^dn: /changed /p'

echo "deleted \$(ldbsearch \$L --controls=show_deleted:1 -b "$DOMAIN_DN" -s sub "(&(isDeleted=TRUE)(uSNChanged>=$1))" dn 2>/dev/null | grep '^dn:' | grep -vc '^dn: CN=Deleted Objects,DC=')"
EOF
)"
}

cmd_churn() { # seconds
  require_target
  [[ "${1:-}" =~ ^[0-9]{1,3}$ ]] || fail "usage: $0 churn SECONDS"
  # Bounded by wall time, not by a count of writes: one ldbmodify takes longer on a slow host, and a
  # churn that outlives its window would make the next, "quiet" run fuzzy. A marker says when it stopped.
  MSYS_NO_PATHCONV=1 docker exec "$(dc)" rm -f /run/idv-churn.done
  # One process, one transaction for each change. Starting ldbmodify for every change left gaps longer than
  # a whole scan: a scan could fall between two changes, and was then bracketed, rightly.
  MSYS_NO_PATHCONV=1 docker exec -d "$(dc)" sh -c 'timeout -k 5 "$(($3 + 30))" python3 -c "$1" "$2" "$3" "$4"; touch /run/idv-churn.done' churn '
import sys, time
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
end, i = time.monotonic() + int(sys.argv[2]), 0
lp = LoadParm()
lp.load_default()
db = SamDB(url=sys.argv[1], session_info=system_session(), lp=lp)
while time.monotonic() < end:
    db.modify_ldif("dn: %s\nchangetype: modify\nreplace: description\ndescription: churn %d\n" % (sys.argv[3], i))
    i += 1
    time.sleep(0.02)
' "$SAM" "$1" "CN=grp-orphan-empty,OU=Groups,$ROOT_DN"
}

cmd_churn_wait() {
  require_target
  local waited=0
  until MSYS_NO_PATHCONV=1 docker exec "$(dc)" test -f /run/idv-churn.done; do
    (( waited < 120 )) || fail "the churn did not stop within 120 s"
    sleep 1; waited=$((waited + 1))
  done
}

cmd_membership() { # step [group [member]]
  require_target
  [[ "$*" =~ ^[a-z-]{1,20}(\ [A-Za-z0-9.\$-]{1,64}){0,3}$ ]] || fail "usage: $0 membership STEP [GROUP [MEMBER]]"
  MSYS_NO_PATHCONV=1 docker exec -i "$(dc)" python3 - "$@" < "$HERE/membership_target.py"
}

cmd_relay() { # once|binds|none
  require_target
  [[ "${1:-}" =~ ^(once|binds|none)$ ]] || fail "usage: $0 relay once|binds|none"
  local waited=0
  MSYS_NO_PATHCONV=1 docker exec "$(dc)" sh -c 'test ! -f /run/idv-relay.log' || fail "a relay is already there: run '$0 relay-stop'"
  MSYS_NO_PATHCONV=1 docker exec -d "$(dc)" sh -c 'echo $$ > /run/idv-relay.pid; exec python3 -c "$1" 1636 "$2"' relay "$(cat "$HERE/busy_relay.py")" "$1"
  until MSYS_NO_PATHCONV=1 docker exec "$(dc)" test -f /run/idv-relay.log; do
    (( waited < 20 )) || fail "the relay did not start"
    sleep 1; waited=$((waited + 1))
  done
}

cmd_relay_stop() {
  require_target
  MSYS_NO_PATHCONV=1 docker exec "$(dc)" sh -c 'kill "$(cat /run/idv-relay.pid)" && cat /run/idv-relay.log && rm -f /run/idv-relay.log /run/idv-relay.pid'
}

cmd_facts() {
  require_target
  echo "network=$NETWORK"
  echo "domain-sid=$(domain_sid)"
  echo "invocation-id=$(invocation_id)"
  echo "highest-committed-usn=$(cmd_usn)"
}

cmd_reprovision() {
  compose down --volumes >/dev/null 2>&1 || true
  rm -rf "$READER_DIR" "$SECRETS/old" "$SECRETS/next"
  cmd_bootstrap
}

cmd_status() {
  if ! container_running; then
    echo "Active Directory target: not running"
    return
  fi
  docker stats --no-stream --format 'Active Directory target: {{.Name}} cpu {{.CPUPerc}} mem {{.MemUsage}} pids {{.PIDs}}' "$(dc)"
}

cmd_teardown() {
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$SECRETS" "$WORK"
  rm -f "$READ_PLANE_SECRETS_DIR/active_directory_password"
  pass "Active Directory lab removed (project $COMPOSE_PROJECT, its volume and network, this lab's files)"
}

case "${1:-}" in
  bootstrap) cmd_bootstrap ;;
  fixtures) cmd_fixtures ;;
  adversarial) cmd_adversarial ;;
  identity) cmd_identity ;;
  credential) cmd_credential ;;
  rotate) cmd_rotate ;;
  accepts) cmd_accepts "${2:-}" ;;
  denials) cmd_denials ;;
  delete-user) cmd_delete_user "${2:-}" ;;
  move-user) cmd_move_user "${2:-}" ;;
  reader-changes) cmd_reader_changes "${2:-}" ;;
  churn) cmd_churn "${2:-}" ;;
  churn-wait) cmd_churn_wait ;;
  membership) cmd_membership "${@:2}" ;;
  relay) cmd_relay "${2:-}" ;;
  relay-stop) cmd_relay_stop ;;
  usn) require_target; cmd_usn ;;
  reprovision) cmd_reprovision ;;
  exposure) require_target; cmd_exposure ;;
  facts) cmd_facts ;;
  status) cmd_status ;;
  teardown) cmd_teardown ;;
  *) sed -n '2,44p' "$0" >&2; exit 2 ;;
esac

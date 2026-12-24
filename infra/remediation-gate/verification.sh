#!/usr/bin/env bash
# The cases V, C, L and B04 of cases.json on the product's core, access verifier, read plane, authority and executor (M4-C).
#
#   verification.sh all     up, run, ledger, faults, stolen, down
#   verification.sh up      a lab of its own: databases, Keycloak, and the product's Kind lab cluster
#   verification.sh run     the cases, once on each lab: the people enrol their second factor
#   verification.sh ledger  after run: the core's ledger rewritten or cut in its database (L01-L04)
#   verification.sh faults  after run: deliberate faults in the core and in the verifier, which the cases V must see
#   verification.sh stolen  after up: every database credential on every database (B04)
#   verification.sh down    delete that lab
#
# Requires what gate.sh requires, and the five built jars in GATE_SOURCE (default: this repository). The programs are started, configured and
# given their identities by the functions of infra/admin-plane/admin-plane.sh and infra/kubernetes-lab/kubernetes-lab.sh, as an operator does.
# Only what is around them is the gate's: the bindings, a proxy before the API server, a killed core, and the judgement.
set -euo pipefail

GATE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export GATE_SOURCE="${GATE_SOURCE:-$(cd "$GATE/../.." && pwd)}"
export IDV_LAB_PROJECT="${IDV_LAB_PROJECT:-identivyr-gate-v}"
# shellcheck source=revision.sh
source "$GATE/revision.sh"
LAB="$GATE_SOURCE/infra/admin-plane/admin-plane.sh"

case "${1:-}" in
  up)
    for step in bootstrap up migrate seed; do "$LAB" "$step"; done
    "$GATE_SOURCE/infra/kubernetes-lab/kubernetes-lab.sh" bootstrap
    exit ;;
  down)
    "$GATE_SOURCE/infra/kubernetes-lab/kubernetes-lab.sh" teardown
    "$LAB" teardown
    exit ;;
  run | ledger | stolen | faults) ;;
  all)
    # From nothing to nothing. What fails does not hide the rest.
    result=0
    revision
    "$0" up
    for step in run ledger faults stolen; do "$0" "$step" || result=1; done
    "$0" down
    exit "$result" ;;
  *) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac

# The functions and settings of the product's lab, without its commands.
library="$(sed -e "s|^HERE=.*|HERE=\"$GATE_SOURCE/infra/admin-plane\"|" -e '/^case "\${1:-}" in$/,$d' "$LAB")"
eval "$library"

export GATE_V_WORK="$REPOSITORY/.lab-data/$PROJECT/gate" GATE_V_SOURCE="$K8S_SOURCE"
FAILED=() PROXY_PID=""
trap 'status=$?; kill $PROXY_PID $CORE_PID $AUTHORITY_PID 2>/dev/null || true; [[ $status == 0 ]] || tail -n 30 "${CORE_LOG:-/dev/null}" "${AUTHORITY_LOG:-/dev/null}" >&2; exit "$status"' EXIT

judge() {
  local module=verification
  [[ "$1" != ledger && "$1" != credentials && "$1" != verification_faults ]] || { module="$1"; shift; }
  (cd "$GATE" && IDV_ISSUER="$ISSUER" IDV_CORE="http://127.0.0.1:$CORE_PORT" IDV_APPROVAL_ORIGIN="$APPROVAL_ORIGIN" IDV_SECRETS="$SECRETS_DIR" \
    python3 -m "gate.$module" "$@")
}
case_failed() { FAILED+=("$1"); echo "FAIL $1"; }
faults() { printf '%s' "$1" > "$GATE_V_WORK/faults.new"; mv "$GATE_V_WORK/faults.new" "$GATE_V_WORK/faults.json"; }
kill_core() { kill -9 "$CORE_PID"; wait "$CORE_PID" 2>/dev/null || true; CORE_PID=""; }
discover() {
  k8s_discover_once "$GATE_V_WORK/discovery.log" > /dev/null || [[ "$1" != "PUBLISHED COMPLETE" ]] || fail "the discovery failed: $(tail -n 5 "$GATE_V_WORK/discovery.log")"
  [[ "$(run_status "$K8S_SOURCE")" == "$1" ]] || fail "the discovery ended $(run_status "$K8S_SOURCE"), not $1"
}
proposals() { platform_sql "select count(*) from identivyr.remediation"; }
counts() { # proposals, the bindings they are about, and the operations of the authority
  echo "$(platform_sql "select count(*) || ' ' || count(distinct binding_uid) from identivyr.remediation") $(approval_sql "select count(*) from approval.operation")"
}
in_state() { platform_sql "select count(*) from (select distinct on (operation_id) state from identivyr.remediation_event order by operation_id, number desc) x where state = '$1'"; }
executed() { executor_pass > "$GATE_V_WORK/executor-last.log" || fail "the executor failed: $(tail -n 5 "$GATE_V_WORK/executor-last.log")"; }
start_proxy() {
  rm -f "${GATE_V_WORK:?}/proxy.json"
  faults '{"silent": [], "late": {}, "cut": ""}'
  (cd "$GATE" && exec python3 -m gate.verification proxy) & PROXY_PID=$!
  local _
  for _ in $(seq 1 50); do [[ -s "$GATE_V_WORK/proxy.json" ]] && return; sleep 0.1; done
  fail "the proxy did not start"
}
use_proxy() { # the read plane and the verifier reach the cluster by way of the proxy; the executor does not
  local url ca
  url="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["url"])' "$GATE_V_WORK/proxy.json")"
  ca="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ca"])' "$GATE_V_WORK/proxy.json")"
  sed -i -e "s|^connector.setting.api-server=.*|connector.setting.api-server=$url|" -e "s|^connector.setting.ca-file=.*|connector.setting.ca-file=$ca|" "$READ_PLANE_WORK_DIR/read-plane.properties"
  sed -i -e "s|^cluster.$K8S_SOURCE.api-server=.*|cluster.$K8S_SOURCE.api-server=$url|" -e "s|^cluster.$K8S_SOURCE.ca-file=.*|cluster.$K8S_SOURCE.ca-file=$ca|" "$REMEDIATION_WORK_DIR/verifier.properties"
}
SETTLE=11  # what is asked or observed within the core's clock margin does not count

if [[ "$1" == stolen ]]; then
  judge credentials "$PROJECT"
  exit
fi

# --- The ledger --------------------------------------------------------------------------------------------------

if [[ "$1" == ledger || "$1" == faults ]]; then
  require_secrets
  [[ -f "$GATE_V_WORK/operations.json" ]] || fail "verification.sh run comes first"
  CORE_CONFIGURATION="$REMEDIATION_WORK_DIR/core.yml"
  export GATE_V_PLATFORM_DB GATE_V_APPROVAL_DB GATE_V_NAMESPACES GATE_V_CLUSTER GATE_V_CLUSTER_CA
  GATE_V_PLATFORM_DB="$(container_id platform-db)" GATE_V_APPROVAL_DB="$(container_id approval-db)"
  GATE_V_NAMESPACES="$(k8s_setting namespaces)" GATE_V_CLUSTER="$(k8s_setting api-server)" GATE_V_CLUSTER_CA="$(k8s_setting ca-file)"
fi

if [[ "$1" == ledger ]]; then
  told() { # the last position, by number and hash: after L02 and L03 the authority holds one of the false ledger
    [[ "$(approval_sql "select sequence || ' ' || encode(hash, 'hex') from approval.core_checkpoint order by sequence desc limit 1")" \
      == "$(platform_sql "select last_sequence || ' ' || encode(last_hash, 'hex') from identivyr.ledger_head")" ]]
  }
  settled() { # the core stopped, its ledger intact, and the authority told of its last event
    local _
    start_core
    # The core tells its position once, at a start, and the authority takes it only if it is beyond the last one.
    for _ in 1 2 3; do
      for _ in $(seq 1 20); do told && break 2; sleep 0.5; done
      judge ledger grow
      kill_core
      start_core
    done
    kill_core
    judge ledger save || fail "no ledger to begin from"
  }
  tampered() { judge ledger tamper "$1"; start_core; judge ledger check "$1" || case_failed "$1"; kill_core; }
  start_authority
  settled; start_core; judge ledger check L00 || case_failed "control"; kill_core
  settled; tampered L01; judge ledger restore
  settled; start_core; judge ledger check L04-before || case_failed "L04"; kill_core; tampered L04
  settled; tampered L02; start_core; judge ledger check L02-grown || case_failed "L02"; kill_core; judge ledger restore
  start_core; judge ledger check L02-restored || case_failed "L02"; kill_core
  settled; judge ledger check L02-longer || case_failed "L02"
  settled; tampered L03; start_core; judge ledger check L03-grown || case_failed "L03"; kill_core; judge ledger restore; judge ledger leave
  if (( ${#FAILED[@]} )); then echo "FAIL ledger: ${FAILED[*]}"; exit 1; fi
  echo "ok   ledger: the cases L on the product's core and authority"
  exit
fi

# --- Deliberate faults -------------------------------------------------------------------------------------------

if [[ "$1" == faults ]]; then
  COPY="$(judge verification_faults build)" || fail "$COPY"
  core_jar() { ls "$COPY"/backend/apps/core-app/target/core-app-*-exec.jar; }
  app_jar() { ls "$COPY/backend/apps/$1/target/$1"-*-exec.jar; }
  timeout_of_verification() { sed -i "s|^    verification-timeout: .*|    verification-timeout: $1|" "$CORE_CONFIGURATION"; }
  start_proxy
  use_proxy
  try() { # group name
    judge verification_faults reset "$2"
    [[ "$1" != asked ]] || faults "{\"silent\": [\"gate-v13\", \"gate-v18\"], \"late\": {\"gate-v17\": 9}, \"cut\": \"\", \"round\": \"$2\"}"
    export GATE_FAULT="$2"
    start_core
    [[ "$1" != asked ]] || verifier_pass > "$GATE_V_WORK/verifier-fault.log" || true
    judge verification_faults detect "$2" || case_failed "$2"
    kill_core
    unset GATE_FAULT
  }
  start_authority
  for group in core asked partial; do
    timeout_of_verification "$([[ $group == asked ]] && echo 24h || echo 1m)"
    start_core
    [[ "$group" != partial ]] || faults "{\"silent\": [], \"late\": {}, \"cut\": \"${GATE_V_NAMESPACES%%,*}\"}"
    discover "PUBLISHED $([[ $group == partial ]] && echo PARTIAL || echo COMPLETE)"
    kill_core
    for name in "control-$group" $(judge verification_faults list "$group"); do try "$group" "$name"; done
  done
  timeout_of_verification 1m
  start_core
  GATE_V_CORE_PID="$CORE_PID" judge nobody || case_failed "control-nobody"
  kill_core
  for name in $(judge verification_faults list nobody); do
    export GATE_FAULT="$name"
    start_core
    seen="$(GATE_V_CORE_PID="$CORE_PID" judge nobody || true)"     # it must see the sessions, not fail for another reason
    if [[ "$seen" == *"FAIL C06"*"sessions left by"* ]]; then echo "ok   C06 sees $name: ${seen##*FAIL C06 }"; else echo "$seen"; case_failed "$name"; fi
    kill_core
    unset GATE_FAULT
  done
  if (( ${#FAILED[@]} )); then echo "FAIL faults: ${FAILED[*]}"; exit 1; fi
  echo "ok   faults: the cases V and C06 see every fault of the core and of the verifier"
  exit
fi

# --- Before ----------------------------------------------------------------------------------------------------

require_secrets
cmd_service_pki
mkdir -p "$GATE_V_WORK" "$GOVERNANCE_WORK_DIR" "$REMEDIATION_WORK_DIR" "$IDENTITY_WORK_DIR"
chmod 700 "$GATE_V_WORK"
rm -f "${GATE_V_WORK:?}/operations.json" "${GATE_V_WORK:?}/proxy.json" "${GATE_V_WORK:?}/ledger.json"
service_identity core-client "$CORE_IDENTITY" clientAuth "$SECRETS_DIR"/core-runtime/identivyr_authority_client_{keystore,truststore}_password
service_identity approval-authority "$AUTHORITY_IDENTITY" serverAuth "$SECRETS_DIR"/approval-runtime/approval_channel_{keystore,truststore}_password
service_identity executor "$EXECUTOR_IDENTITY" clientAuth "$SECRETS_DIR"/executor-runtime/service_{keystore,truststore}_password
service_identity access-verifier "$VERIFIER_IDENTITY" clientAuth "$REMEDIATION_SECRETS_DIR"/verifier/service_{keystore,truststore}_password
cmd_hr_export
for step in fixtures identity token executor-identity verifier-identity; do "$KUBERNETES_LAB" "$step" > /dev/null; done
cmd_executor_db > /dev/null
python3 "$REPOSITORY/tools/synthetic-org/generate.py" export-governance-lab "$DATASET_DIR" --output "$GOVERNANCE_SCENARIO_DIR" --evaluation "$GOVERNANCE_WORK_DIR/evaluation" \
  --directory-source "$AD_SOURCE" --cluster-source "$K8S_SOURCE" --force > /dev/null
printf 'identivyr:\n  identity:\n    authoritative-source: hr\n    laboratory: true\n' > "$IDENTITY_WORK_DIR/core-identity.yml"
export GATE_V_NAMESPACES GATE_V_CLUSTER GATE_V_CLUSTER_CA GATE_V_SERVICE_CA="$SERVICE_PKI_DIR/ca.pem" GATE_V_AUTHORITY="https://127.0.0.1:$AUTHORITY_CHANNEL_PORT"
GATE_V_NAMESPACES="$(k8s_setting namespaces)" GATE_V_CLUSTER="$(k8s_setting api-server)" GATE_V_CLUSTER_CA="$(k8s_setting ca-file)"
start_proxy

write_discovery_configuration
cp "$READ_PLANE_WORK_DIR/read-plane.properties" "$REMEDIATION_WORK_DIR/hr.properties"
write_kubernetes_configuration
write_remediation_configuration "$GATE_V_NAMESPACES"
use_proxy
cp "$READ_PLANE_WORK_DIR/read-plane.properties" "$REMEDIATION_WORK_DIR/kubernetes.properties"
for pair in core-client:core-runtime/identivyr_authority_client_keystore_password executor:executor-runtime/service_keystore_password; do
  (umask 077; openssl pkcs12 -in "$SERVICE_PKI_DIR/${pair%%:*}.p12" -passin "file:$SECRETS_DIR/${pair#*:}" -nodes 2>/dev/null > "$GATE_V_WORK/${pair%%:*}.pem")
done
judge scenario "$GOVERNANCE_SCENARIO_DIR/declarations.json"

CORE_CONFIGURATION="$REMEDIATION_WORK_DIR/core.yml"
start_core
cp "$REMEDIATION_WORK_DIR/hr.properties" "$READ_PLANE_WORK_DIR/read-plane.properties"
run_read_plane_discovery > "$GATE_V_WORK/hr.log" 2>&1 || fail "the discovery of the people failed"
cp "$REMEDIATION_WORK_DIR/kubernetes.properties" "$READ_PLANE_WORK_DIR/read-plane.properties"
discover "PUBLISHED COMPLETE"
governance_evaluate gate "$GATE_V_WORK/declarations.json" > /dev/null || fail "governance-evaluate failed"
FINDINGS="$GATE_V_WORK/findings.json"
platform_sql "select json_object_agg(v.facts->>'name', f.finding_key) from identivyr.governance_finding f
              join identivyr.source_object o on o.source_system = f.object_source and o.object_type = f.object_type and o.native_id = f.object_id
              join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
              where f.open and f.rule = 'G03' and v.facts->>'name' ~ '^gate-[vec][0-9]+(-b)?$'" > "$FINDINGS"

# --- C04: the core is killed in every state ---------------------------------------------------------------------

judge propose first "$FINDINGS" & PEOPLE=$!     # the authority is not there: they stay PROPOSED
for _ in 1 2 3; do
  target=$(( $(proposals) + 3 ))
  while kill -0 "$PEOPLE" 2>/dev/null && (( $(proposals) < target )); do :; done
  kill_core
  start_core
done
wait "$PEOPLE" || fail "the proposals failed"
for stage in stale partial kept; do judge propose "$stage" "$FINDINGS"; done
expected="$(proposals)"
[[ "$(counts)" == "$expected $expected 0" && "$(in_state PROPOSED)" == "$expected" ]] || case_failed "C04 PROPOSED: $(counts)"
kill_core
start_authority
start_core
while (( $(in_state SUBMITTED) < 5 )); do :; done
kill_core                                       # some are SUBMITTED, some are not
start_core
for _ in $(seq 1 60); do [[ "$(in_state SUBMITTED)" == "$expected" ]] && break; sleep 0.5; done
[[ "$(counts)" == "$expected $expected $expected" ]] || case_failed "C04 SUBMITTED: $(counts)"

judge approve first
kill_core                                       # approved, and the core does not know
judge lie
executed
start_core
for _ in $(seq 1 60); do (( $(in_state VERIFYING) == expected - 3 )) && break; sleep 0.5; done
kill_core                                       # VERIFYING
start_core

# --- The first stage --------------------------------------------------------------------------------------------

judge aftermath
faults '{"silent": ["gate-v13", "gate-v18"], "late": {"gate-v17": 9}, "cut": ""}'
sleep "$SETTLE"
verifier_pass > "$GATE_V_WORK/verifier-1.log" && fail "the verifier did not say that something was left"
discover "PUBLISHED COMPLETE"
judge check first || case_failed "first stage"
kill_core                                       # CLOSED
start_core
judge check first > /dev/null || case_failed "C04 CLOSED"
[[ "$(counts)" == "$expected $expected $expected" ]] || case_failed "C04 at the end: $(counts)"
[[ "$(platform_sql "select count(*) from (select operation_id from identivyr.remediation_event where state = 'CLOSED' group by operation_id having count(*) > 1) x")" == 0 ]] || case_failed "C04 closed twice"
echo "ok   C04 the core was killed eight times; proposals, bindings and operations of the authority: $(counts)"

# --- What is concluded when the time is over ---------------------------------------------------------------------

stop_core
sed -i 's|^    poll-interval: 1s$|    poll-interval: 1s\n    verification-timeout: 1m|' "$CORE_CONFIGURATION"
start_core
judge check timed || case_failed "V13, V18"
judge approve stale
executed
sleep "$SETTLE"
verifier_pass > "$GATE_V_WORK/verifier-2.log" || true
judge check stale || case_failed "V09"
judge approve partial
executed
sleep "$SETTLE"
verifier_pass > "$GATE_V_WORK/verifier-3.log" || true
faults "{\"silent\": [], \"late\": {}, \"cut\": \"${GATE_V_NAMESPACES%%,*}\"}"
discover "PUBLISHED PARTIAL"
faults '{"silent": [], "late": {}, "cut": ""}'
judge check partial || case_failed "V10"

GATE_V_HEAD="$(platform_sql "select json_build_object('sequence', last_sequence, 'hash', encode(last_hash, 'hex')) from identivyr.ledger_head")"
export GATE_V_HEAD
judge hostile || case_failed "C01-C03"
GATE_V_CORE_PID="$CORE_PID" judge nobody || case_failed "C06"

if (( ${#FAILED[@]} )); then echo "FAIL verification: ${FAILED[*]}"; exit 1; fi
echo "ok   verification: the cases V, C and E on the product's core, verifier and read plane"

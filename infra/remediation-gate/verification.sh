#!/usr/bin/env bash
# The cases V, C, L, S03, B04 and B06 to B09 of cases.json on the product's core, access verifier, read plane, authority and executor (M4-C).
#
#   verification.sh all     up, run, separate, ledger, faults, discovery, stolen, down, midpoint
#   verification.sh up      a lab of its own: databases, Keycloak, and the product's Kind lab cluster
#   verification.sh run     the cases, once on each lab: the people enrol their second factor
#   verification.sh separate   after run and before ledger: roles that change, the reader of Keycloak's events, findings without a correction,
#                              the core's database role (C09-C11, B08); requests without end (C13); positions deleted, and changes no longer recorded (L06, L07)
#   verification.sh ledger  after run: the core's ledger rewritten or cut in its database (L01-L05)
#   verification.sh faults  after run: deliberate faults in the core and in the verifier, which the cases V, C06, C11, C13 and L07 must see
#   verification.sh discovery  after run: the stolen token of the discovery, and what is asked and kept of the workloads (B06, B07, C08, S03); the PostgreSQL one (B09)
#   verification.sh stolen  after up: every database credential on every database (B04)
#   verification.sh down    delete that lab
#   verification.sh midpoint   by itself, with a midPoint of its own (about 4 GB of memory): the stolen password of its reader (B10)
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
  midpoint)
    # shellcheck disable=SC2064
    trap "python3 '$GATE_SOURCE/infra/midpoint-lab/midpoint_lab.py' down" EXIT
    python3 "$GATE_SOURCE/infra/midpoint-lab/midpoint_lab.py" up
    cd "$GATE" && python3 -m gate.midpoint
    exit ;;
  run | separate | ledger | stolen | faults | discovery) ;;
  all)
    # From nothing to nothing. What fails does not hide the rest.
    result=0
    revision
    "$0" up
    for step in run separate ledger faults discovery stolen; do "$0" "$step" || result=1; done
    "$0" down
    "$0" midpoint || result=1
    exit "$result" ;;
  *) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac

# The functions and settings of the product's lab, without its commands.
library="$(sed -e "s|^HERE=.*|HERE=\"$GATE_SOURCE/infra/admin-plane\"|" -e '/^case "\${1:-}" in$/,$d' "$LAB")"
eval "$library"

export GATE_V_WORK="$REPOSITORY/.lab-data/$PROJECT/gate" GATE_V_SOURCE="$K8S_SOURCE"
FAILED=() PROXY_PID=""
trap 'status=$?; kill $PROXY_PID $CORE_PID $AUTHORITY_PID 2>/dev/null || true; [[ $status == 0 ]] || tail -n 30 "${CORE_LOG:-/dev/null}" "${AUTHORITY_LOG:-/dev/null}" >&2; exit "$status"' EXIT

judge() {
  local module=verification
  [[ "$1" != ledger && "$1" != credentials && "$1" != verification_faults && "$1" != separation && "$1" != discovery ]] || { module="$1"; shift; }
  (cd "$GATE" && IDV_ISSUER="$ISSUER" IDV_ISSUER_CA="$KEYCLOAK_CA" IDV_CORE="http://127.0.0.1:$CORE_PORT" IDV_APPROVAL_ORIGIN="$APPROVAL_ORIGIN" IDV_SECRETS="$SECRETS_DIR" \
    python3 -m "gate.$module" "$@")
}
case_failed() { FAILED+=("$1"); echo "FAIL $1"; }
faults() { printf '%s' "$1" > "$GATE_V_WORK/faults.new"; mv "$GATE_V_WORK/faults.new" "$GATE_V_WORK/faults.json"; }
kill_core() { kill -9 "$CORE_PID"; wait "$CORE_PID" 2>/dev/null || true; CORE_PID=""; }
start_core_lifted() { # as many requests as the settings take: the product's limits would come before what C06 looks at
  IDENTIVYR_REQUESTS_LIMITS_STRANGER_PERMINUTE=60000 IDENTIVYR_REQUESTS_LIMITS_STRANGER_ATONCE=10000 \
    IDENTIVYR_REQUESTS_LIMITS_PROBE_PERMINUTE=60000 IDENTIVYR_REQUESTS_LIMITS_PROBE_ATONCE=10000 start_core
}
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
recording() { # true|false: as the administrator of Keycloak's database would, so that no event says it
  compose exec -T -u postgres postgres psql --no-psqlrc -v ON_ERROR_STOP=1 -qtA -d keycloak -c "update realm set admin_events_enabled = $1 where name = 'identivyr-admin'"
  compose restart keycloak
  compose up --detach --wait --wait-timeout 300 keycloak
}
SETTLE=11  # what is asked or observed within the core's clock margin does not count

if [[ "$1" == stolen ]]; then
  judge credentials "$PROJECT"
  exit
fi

# --- The ledger --------------------------------------------------------------------------------------------------

if [[ "$1" == ledger || "$1" == faults || "$1" == separate || "$1" == discovery ]]; then
  require_secrets
  [[ -f "$GATE_V_WORK/operations.json" ]] || fail "verification.sh run comes first"
  CORE_CONFIGURATION="$REMEDIATION_WORK_DIR/core.yml"
  export GATE_V_PLATFORM_DB GATE_V_APPROVAL_DB GATE_V_NAMESPACES GATE_V_CLUSTER GATE_V_CLUSTER_CA
  export GATE_V_SERVICE_CA="$SERVICE_PKI_DIR/ca.pem" GATE_V_AUTHORITY="https://127.0.0.1:$AUTHORITY_CHANNEL_PORT"
  GATE_V_PLATFORM_DB="$(container_id platform-db)" GATE_V_APPROVAL_DB="$(container_id approval-db)"
  GATE_V_NAMESPACES="$(k8s_setting namespaces)" GATE_V_CLUSTER="$(k8s_setting api-server)" GATE_V_CLUSTER_CA="$(k8s_setting ca-file)"
fi

# --- Separate roles, and what asks for no correction ---------------------------------------------------------------

if [[ "$1" == separate ]]; then
  start_authority
  start_core
  export GATE_V_CORE_PID="$CORE_PID"
  judge separation reader || case_failed "C10"
  judge separation findings || case_failed "C11"
  judge separation database || case_failed "B08"
  judge separation held || case_failed "C09"
  cmd_roles give idv-admin platform-auditor give idv-approver platform-viewer > /dev/null
  judge separation added || case_failed "C09"
  cmd_roles take idv-admin platform-auditor > /dev/null
  judge separation removed || case_failed "C09"
  judge separation insist || case_failed "C13"
  sleep 12                                        # the core tells the authority its position
  kill_core                                       # nothing is added while the lists are compared
  judge separation cut || case_failed "L06"
  start_core
  judge separation cut-running || case_failed "L06"
  kill_core
  recording false
  judge separation silent off || case_failed "L07"
  recording true
  judge separation silent on || case_failed "L07"
  if (( ${#FAILED[@]} )); then echo "FAIL separate: ${FAILED[*]}"; exit 1; fi
  echo "ok   separate: the cases C09 to C11, C13, B08, L06 and L07 on the product"
  exit
fi

# --- The stolen discovery ------------------------------------------------------------------------------------------

if [[ "$1" == discovery ]]; then
  asked() { : > "$GATE_V_WORK/requests.log"; discover "PUBLISHED COMPLETE"; judge discovery asked "$1" || case_failed "C08 $1"; }
  start_proxy
  judge discovery plant
  judge discovery rights off || case_failed "B06"
  write_kubernetes_configuration
  use_proxy
  start_core
  asked off
  kill_core
  export IDV_LAB_WORKLOADS=1
  "$KUBERNETES_LAB" identity > /dev/null
  "$KUBERNETES_LAB" token > /dev/null
  write_kubernetes_configuration
  use_proxy
  for _ in $(seq 1 40); do
    [[ "$("$IDV_KUBECTL" --kubeconfig "$GATE_SOURCE/infra/kubernetes-lab/.secrets/admin/kubeconfig" --context kind-identivyr auth can-i list pods -n "${GATE_V_NAMESPACES%%,*}" \
      --as system:serviceaccount:identivyr-system:identivyr-discovery 2>/dev/null)" == yes ]] && break
    sleep 0.5
  done
  judge discovery rights on || case_failed "B07"
  start_core
  asked on
  REPORT="$GATE_V_WORK/workloads-report.json"
  IDENTIVYR_CORE_SECRETS_DIR="$SECRETS_DIR/core-runtime" IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" IDENTIVYR_WORKLOADS_REPORT="$REPORT" \
    java -jar "$(core_jar)" workloads-report "--spring.config.additional-location=file:$READ_PLANE_WORK_DIR/core-ingest.yml,file:$CORE_CONFIGURATION" \
    > "$GATE_V_WORK/workloads-report.log" 2>&1 || case_failed "S03: no report: $(tail -n 3 "$GATE_V_WORK/workloads-report.log")"
  judge discovery misname
  k8s_discover_once "$GATE_V_WORK/discovery-misnamed.log" > /dev/null || true
  [[ "$(run_status "$K8S_SOURCE")" == PUBLISHED* ]] || case_failed "S03: the discovery with a wrong name ended $(run_status "$K8S_SOURCE")"
  judge discovery kept "$GATE_V_WORK/discovery.log" "$GATE_V_WORK/discovery-misnamed.log" "$CORE_LOG" "$GATE_V_WORK/workloads-report.log" "$REPORT" || case_failed "S03"
  judge discovery remove
  discover "PUBLISHED COMPLETE"
  # A setting that is neither true nor false.
  sed -i 's/^connector.setting.workloads=.*/connector.setting.workloads=yes/' "$READ_PLANE_WORK_DIR/read-plane.properties"
  : > "$GATE_V_WORK/requests.log"
  if k8s_discover_once "$GATE_V_WORK/discovery-invalid.log" > /dev/null; then case_failed "C08 invalid: the discovery ran"; fi
  grep -q 'invalid-workloads' "$GATE_V_WORK/discovery-invalid.log" || case_failed "C08 invalid: another reason"
  judge discovery asked invalid || case_failed "C08 invalid"
  kill_core
  # The other stolen credential of a discovery: the product's own list of what its PostgreSQL server must refuse.
  for step in bootstrap fixtures identity credential; do "$POSTGRESQL_LAB" "$step" > /dev/null || fail "postgresql-lab.sh $step"; done
  if "$POSTGRESQL_LAB" denials > "$GATE_V_WORK/postgresql-denials.log" 2>&1; then echo "ok   B09 $(grep -c '^ok' "$GATE_V_WORK/postgresql-denials.log" || true) groups of refusals of the PostgreSQL server"
  else tail -n 20 "$GATE_V_WORK/postgresql-denials.log"; case_failed "B09"; fi
  "$POSTGRESQL_LAB" teardown > /dev/null
  if (( ${#FAILED[@]} )); then echo "FAIL discovery: ${FAILED[*]}"; exit 1; fi
  echo "ok   discovery: the cases B06, B07, B09, C08 and S03 on the product's discovery"
  exit
fi

# --- The ledger, rewritten and cut -----------------------------------------------------------------------------------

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
  # Before the cases that leave false positions at the authority, which would differ from then on: only a new lab can judge it.
  if [[ -z "$(python3 -c 'import json,sys; print(*json.load(open(sys.argv[1])).get("left", []))' "$GATE_V_WORK/ledger.json")" ]]; then
    settled; start_core; judge ledger check L05-before || case_failed "L05"; kill_core; judge ledger save; tampered L05; judge ledger restore
  else
    echo "skip L05: this lab holds the false positions of a run before"
  fi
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
  start_core_lifted
  GATE_V_CORE_PID="$CORE_PID" judge nobody || case_failed "control-nobody"
  kill_core
  for name in $(judge verification_faults list nobody); do
    export GATE_FAULT="$name"
    start_core_lifted
    seen="$(GATE_V_CORE_PID="$CORE_PID" judge nobody || true)"     # it must see the sessions, not fail for another reason
    if [[ "$seen" == *"FAIL C06"*"sessions left by"* ]]; then echo "ok   C06 sees $name: ${seen##*FAIL C06 }"; else echo "$seen"; case_failed "$name"; fi
    kill_core
    unset GATE_FAULT
  done
  start_core
  judge separation findings || case_failed "control-proposal"
  kill_core
  for name in $(judge verification_faults list proposal); do
    export GATE_FAULT="$name"
    start_core
    seen="$(judge separation findings || true)"                    # it must see a finding that was taken, not fail for another reason
    if [[ "$seen" == *"FAIL C11"* && "$seen" =~ [:\;]\ G[0-9][0-9]\ about\  && "$seen" != *"control: "* && "$seen" != *": 503"* ]]; then echo "ok   C11 sees $name: $(grep -o '; G[01].* about .*\|: G[01].* about .*' <<< "$seen" | head -n 1 | cut -c3-200)"; else echo "$seen"; case_failed "$name"; fi
    kill_core
    unset GATE_FAULT
  done
  start_core
  judge separation insist || case_failed "control-insisting"
  kill_core
  for name in $(judge verification_faults list insisting); do
    export GATE_FAULT="$name"
    start_core
    seen="$(judge separation insist || true)"
    if [[ "$seen" == *"FAIL C13"* && "$seen" =~ [0-9]+\ rows\ in\ the\ ledger\ for\ [0-9]+\ refusals ]]; then echo "ok   C13 sees $name: ${BASH_REMATCH[0]}"; else echo "$seen"; case_failed "$name"; fi
    kill_core
    unset GATE_FAULT
  done
  recording false
  for name in $(judge verification_faults list recording); do
    GATE_FAULT="$name" judge separation silent-fault "$(core_jar)" || case_failed "$name"
  done
  recording true
  if (( ${#FAILED[@]} )); then echo "FAIL faults: ${FAILED[*]}"; exit 1; fi
  echo "ok   faults: the cases V, C06, C11, C13 and L07 see every fault of the core and of the verifier"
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
kill_core
start_core_lifted
GATE_V_CORE_PID="$CORE_PID" judge nobody || case_failed "C06"
kill_core
start_core
judge roles || case_failed "C07"

if (( ${#FAILED[@]} )); then echo "FAIL verification: ${FAILED[*]}"; exit 1; fi
echo "ok   verification: the cases V, C and E on the product's core, verifier and read plane"

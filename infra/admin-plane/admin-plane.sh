#!/usr/bin/env bash
# IDENTIVYR M0 lab: admin plane (admin PostgreSQL, admin Keycloak), platform database, database of the
# Approval Authority, synthetic data.
#
#   admin-plane.sh bootstrap   create local secrets in .secrets/ (once; existing files are kept)
#   admin-plane.sh up          start the services and wait until all are healthy
#   admin-plane.sh migrate     apply the migrations of the platform database and of the authority's database
#                              (each with its migration role; core and authority jars)
#   admin-plane.sh seed        generate the synthetic organization dataset (fixed seed) and validate it
#   admin-plane.sh verify      check health, exposure, issuer, database roles and isolation, schema,
#                              dataset and secret hygiene
#   admin-plane.sh smoke       start the core against the platform database, check readiness and that
#                              the admin API rejects unauthenticated requests, stop it; then the same for
#                              the Approval Authority: its own host name only, sign-in at Keycloak
#   admin-plane.sh service-pki create the lab's service CA and the core's and read plane's service
#                              certificates in .secrets/ (once; kept while complete)
#   admin-plane.sh hr-export   export the HR source system (two read-only CSV files) of the dataset
#   admin-plane.sh discover    M1.1 end to end: start the core with its mTLS ingest listener, run the
#                              read plane's HR discovery twice, check the published, versioned
#                              observations, stop the core
#   admin-plane.sh kubernetes-discover
#                              M1.2 end to end against the Kind lab cluster (infra/kubernetes-lab, already
#                              bootstrapped): fixtures, discovery identity, target-side denials, then four
#                              discoveries (new, unchanged, a recreated object, a narrower boundary) and one
#                              refused (unauthorized partition), compared with the evaluation manifest
#   admin-plane.sh executor-db migrate the executor's own database (M4-B) and check its isolation
#   admin-plane.sh kubernetes-executor
#                              M4-B against the prepared Kind lab cluster: the executor's identity, its
#                              target-side denials, then the executor deleting RoleBindings there, with a
#                              stand-in for the Approval Authority (ExecutorLabCheck)
#   admin-plane.sh kubernetes-lifecycle
#                              bootstrap, up, migrate, seed, Kind cluster, kubernetes-discover,
#                              kubernetes-executor, executor-db, the access verifier's identity (M4-C), teardown of both: the Kubernetes lab lifecycle, as CI runs it
#   admin-plane.sh postgresql-discover
#                              M1.3a end to end against the PostgreSQL lab target (infra/postgresql-lab, already
#                              bootstrapped): fixtures, discovery identity, target-side denials, then discoveries
#                              by the read-plane container on the target's network (new, unchanged, a recreated
#                              table, a partial run, a narrower boundary) and refused ones (unauthorized partition,
#                              wrong TLS name, a recreated database), compared with the evaluation manifest
#   admin-plane.sh postgresql-lifecycle
#                              bootstrap, up, migrate, seed, PostgreSQL target, postgresql-discover, teardown of
#                              both: the PostgreSQL lab lifecycle, as CI runs it
#   admin-plane.sh active-directory-discover
#                              M1.3b end to end against the Samba AD lab target (infra/active-directory-lab,
#                              already bootstrapped): fixtures, discovery identity, target-side denials, then
#                              bracketed discoveries by the read-plane container on the DC's network (new,
#                              unchanged, after a deletion, under concurrent change: fuzzy, quiet again), the
#                              incremental-discovery evidence, and refused ones (unauthorized subtree, wrong TLS
#                              name, a re-provisioned domain), compared with the evaluation manifest
#   admin-plane.sh active-directory-lifecycle
#                              bootstrap, up, migrate, seed, Samba AD target, active-directory-discover, teardown
#                              of both: the Active Directory lab lifecycle, as CI runs it
#   admin-plane.sh active-directory-membership
#                              M2-8, experimental, not run by CI: bootstrap, up, migrate, seed, Samba AD target with
#                              nested groups, discovery, then the core's directory-membership-report compared with the
#                              domain controller (tokenGroups and stored memberships) in seven states, and the
#                              inverse-access-report about two groups with the same (M2-9); teardown of both.
#                              IDV_AD_GENERATED="SEED ACCOUNTS GROUPS" adds a generated directory, IDV_AD_MEMBERSHIP_OUT keeps
#                              the counts of every state there, IDV_AD_FAULTS tries the faults of that directory (M2-13)
#   admin-plane.sh identity-discover
#                              M1.4c end to end (Samba AD lab target already bootstrapped): HR and Active
#                              Directory discovery into one core, then the identity derivation with the
#                              core's identity-report (read-only; trusted binding twice, for
#                              reproducibility; candidate rule only; rule declared but not enabled;
#                              classification only), checked to change nothing, and compared with the
#                              ground truth by infra/active-directory-lab/identity_evaluation.py; exports the
#                              published HR and directory state (inventory-dataset.json, synthetic data only)
#                              for the opt-in inventory contract measurement (IdentityInventoryContractIT)
#   admin-plane.sh identity-adversarial
#                              after identity-discover, in the same lab: adds the separate adversarial
#                              account (C-61, a unique spoof), discovers the directory again, evaluates, and
#                              checks with identity_adversarial.py that the comparison reports exactly the
#                              expected false definitive association
#   admin-plane.sh identity-lifecycle
#                              bootstrap, up, migrate, seed, Samba AD target, identity-discover,
#                              identity-adversarial, teardown of both: the identity lab lifecycle
#   admin-plane.sh governance-discover
#                              M3-B end to end (Samba AD and Kind lab targets already bootstrapped): HR, Active
#                              Directory and Kubernetes discovery into one core, then governance-evaluate: the
#                              seeded violations and nothing else; nothing closed by a failed discovery; closed
#                              by the discovery that shows the correction; opened again when it comes back; one
#                              evaluation at a time; compared by governance_check.py with the ground truth;
#                              the same findings read from the API (M3-C) by governance_api.py
#   admin-plane.sh governance-lifecycle
#                              bootstrap, up, migrate, seed, both targets, governance-discover, teardown of all
#   admin-plane.sh remediation-discover
#                              M4-C end to end (Kind lab target already bootstrapped, a lab of its own: it signs in as
#                              the two accounts of the realm and enrols their second factor): core, Approval
#                              Authority, executor and access verifier, each with its own certificate and identity.
#                              Four unauthorised RoleBindings are found by governance, proposed, approved by two
#                              people, deleted and verified: one VERIFIED, one with another way to the access, one
#                              created again, one whose role nobody can fully ask about (remediation_lab.py). Then
#                              which observed changes came from this path, and which were made outside it
#   admin-plane.sh remediation-lifecycle
#                              bootstrap, up, migrate, seed, the Kind target, remediation-discover, teardown of both
#   admin-plane.sh status      show service state
#   admin-plane.sh down        stop; data is kept
#   admin-plane.sh reset       delete this lab's data, then up, migrate and seed again
#   admin-plane.sh renew-keycloak
#                              delete the accounts only and import the realm again: for a lab whose realm is older
#                              than the Approval Authority. The platform's data are kept
#   admin-plane.sh teardown    stop and delete this lab's data (secrets are kept)
#   admin-plane.sh lifecycle   bootstrap, up, migrate, seed, verify, smoke, discover, reset (with a
#                              reproducibility check), verify, a restore killed at several moments, teardown: the full
#                              lab lifecycle, as CI runs it
#
# Scope of every destructive command: the Docker Compose project named by IDV_LAB_PROJECT (default
# identivyr-admin; it must start with "identivyr-") and its own volumes, and the dataset directory
# .lab-data/<project>/synthetic-org of this repository. Nothing else: no other Compose project,
# container, volume or network on this machine is touched (no prune, no global filters).
#
# Requires Docker Engine with Compose v2, curl, openssl and python3 (3.11+); migrate, smoke, service-pki and
# discover also need Java 25 (java, keytool) and the jars
# (cd backend && ./mvnw -pl apps/core-app,apps/read-plane-app,apps/approval-authority-app,apps/executor-app,apps/access-verifier-app -am package -DskipTests).
# Works in Git Bash, WSL and Linux. Secrets are never printed.
# Decisions: docs/05-architecture-design/adr/ADR-033-admin-plane-infrastructure.md (amended in M0.3),
#            ADR-035 (platform persistence), ADR-036 (synthetic organization and lab lifecycle),
#            ADR-037 (observations) and ADR-038 (service identities and the ingest listener), accepted in M1.1;
#            ADR-039 (Kubernetes discovery, coverage boundaries and connector authorization), accepted in M1.2;
#            ADR-040 (database and directory discovery, in-network read plane), proposed in M1.3;
#            ADR-052 (approval and execution authority), proposed in M4.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
SECRETS_DIR="$HERE/.secrets"
PROJECT="${IDV_LAB_PROJECT:-identivyr-admin}"
if [[ ! "$PROJECT" =~ ^identivyr-[a-z0-9-]{1,40}$ ]]; then
  echo "FAIL: IDV_LAB_PROJECT must match identivyr-[a-z0-9-]+ (got '$PROJECT')" >&2
  exit 2
fi
DATASET_DIR="$REPOSITORY/.lab-data/$PROJECT/synthetic-org"
LAB_SEED="${IDV_LAB_SEED:-20261207}"
LAB_PROFILE="${IDV_LAB_PROFILE:-small}"
CORE_PORT="${IDV_LAB_CORE_PORT:-18080}"
# Secret files, relative to .secrets/. The core's credentials are in one directory per process,
# so that the migration step and the runtime each read only their own (Spring config tree).
SECRET_NAMES=(
  postgres_superuser_password
  keycloak_db_password
  initial_admin_password
  platform_db_superuser_password
  core-migration/identivyr_migrator_db_password
  core-runtime/identivyr_app_db_password
  initial_approver_password
  approval_db_superuser_password
  approval-migration/approval_migrator_db_password
  approval-runtime/approval_app_db_password
  approval-runtime/approval_oidc_client_secret
  executor_db_superuser_password
  executor-migration/executor_migrator_db_password
  executor-runtime/executor_db_password
)
# The authority's Ed25519 signing key: a file of its own (0600), outside the directory that the authority reads
# as configuration, mounted in no container.
APPROVAL_SIGNING_KEY="$SECRETS_DIR/approval-signing/approval_signing_key.pem"
# The port of the redirect URI registered in the realm; the host name is not the console's (ADR-052).
APPROVAL_ORIGIN="http://approval.localhost:8083"
# Loopback ports of the published services. Compose reads the same variables (compose.yaml).
export IDV_LAB_KEYCLOAK_PORT="${IDV_LAB_KEYCLOAK_PORT:-8180}"
export IDV_LAB_PLATFORM_DB_PORT="${IDV_LAB_PLATFORM_DB_PORT:-15432}"
export IDV_LAB_APPROVAL_DB_PORT="${IDV_LAB_APPROVAL_DB_PORT:-15433}"
export IDV_LAB_EXECUTOR_DB_PORT="${IDV_LAB_EXECUTOR_DB_PORT:-15434}"
KEYCLOAK_PORT="$IDV_LAB_KEYCLOAK_PORT"
PLATFORM_DB_PORT="$IDV_LAB_PLATFORM_DB_PORT"
APPROVAL_DB_PORT="$IDV_LAB_APPROVAL_DB_PORT"
EXECUTOR_DB_PORT="$IDV_LAB_EXECUTOR_DB_PORT"
for port in "$KEYCLOAK_PORT" "$PLATFORM_DB_PORT" "$APPROVAL_DB_PORT" "$EXECUTOR_DB_PORT"; do
  [[ "$port" =~ ^[1-9][0-9]{3,4}$ ]] || { echo "FAIL: invalid lab port '$port'" >&2; exit 2; }
done
ISSUER="http://localhost:$KEYCLOAK_PORT/realms/identivyr-admin"

# M1.1: service identities and HR discovery. The service CA and key stores are lab-only material in
# .secrets/service-pki; each runtime reads its own store passwords from its own secrets directory.
SERVICE_PKI_DIR="$SECRETS_DIR/service-pki"
READ_PLANE_SECRETS_DIR="$SECRETS_DIR/read-plane"
SERVICE_SECRET_NAMES=(
  service-pki/ca_password
  core-runtime/identivyr_ingest_keystore_password
  core-runtime/identivyr_ingest_truststore_password
  read-plane/service_keystore_password
  read-plane/service_truststore_password
)
INGEST_PORT="${IDV_LAB_INGEST_PORT:-18443}"
CORE_IDENTITY="spiffe://identivyr.lab/core"
READ_PLANE_IDENTITY="spiffe://identivyr.lab/read-plane/default"
HR_EXPORT_DIR="$REPOSITORY/.lab-data/$PROJECT/hr"
READ_PLANE_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/read-plane"

compose() {
  docker compose --project-name "$PROJECT" --project-directory "$HERE" -f "$HERE/compose.yaml" "$@"
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

pass() {
  echo "ok   $*"
}

random_secret() {
  # 32 characters from [A-Za-z0-9]: about 190 bits of entropy.
  local value=""
  while [[ ${#value} -lt 32 ]]; do
    value+="$(head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
  done
  printf '%s' "${value:0:32}"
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

native_path() {
  # Paths handed to Windows programs (java, python) from Git Bash must be Windows paths.
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

mixed_path() {
  # Windows path with forward slashes (for properties and YAML files read by Java), or the path itself.
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

core_jar() {
  local jar
  jar="$(ls "$REPOSITORY"/backend/apps/core-app/target/core-app-*-exec.jar 2>/dev/null | head -n 1 || true)"
  [[ -n "$jar" ]] || fail "core jar not found: build it with (cd backend && ./mvnw -pl apps/core-app -am package -DskipTests)"
  printf '%s' "$jar"
}

approval_jar() {
  local jar
  jar="$(ls "$REPOSITORY"/backend/apps/approval-authority-app/target/approval-authority-app-*-exec.jar 2>/dev/null | head -n 1 || true)"
  [[ -n "$jar" ]] || fail "Approval Authority jar not found: build it with (cd backend && ./mvnw -pl apps/approval-authority-app -am package -DskipTests)"
  printf '%s' "$jar"
}

read_plane_jar() {
  local jar
  [[ -z "${IDV_FAULTY_READ_PLANE:-}" ]] || { printf '%s' "$IDV_FAULTY_READ_PLANE"; return; }
  jar="$(ls "$REPOSITORY"/backend/apps/read-plane-app/target/read-plane-app-*-exec.jar 2>/dev/null | head -n 1 || true)"
  [[ -n "$jar" ]] || fail "read plane jar not found: build it with (cd backend && ./mvnw -pl apps/read-plane-app -am package -DskipTests)"
  printf '%s' "$jar"
}

# A self-signed certificate for each database, with its key (SR-014). Its clients trust that certificate and no
# other: there is no CA whose key could make a second one.
database_certificates() {
  command -v openssl >/dev/null 2>&1 || fail "openssl is required"
  local pair database client directory key
  for pair in platform:core approval:approval executor:executor; do
    database="${pair%:*}" client="${pair#*:}"
    key="$SECRETS_DIR/database-tls/$database.key"
    if [[ ! -s "$key" ]]; then
      MSYS_NO_PATHCONV=1 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj "/CN=$database-db" \
        -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -keyout "$(native_path "$key")" -out "$(native_path "$SECRETS_DIR/database-tls/$database.pem")" 2>/dev/null \
        || fail "openssl could not create the certificate of $database-db"
      # As the passwords: the container's own user reads them, and the directory is private.
      chmod 644 "$key" "$SECRETS_DIR/database-tls/$database.pem"
      echo "Certificate of $database-db created. A database that already exists takes it with: python3 $HERE/maintenance.py database-tls"
    fi
    for directory in "$client-migration" "$client-runtime"; do
      cp "$SECRETS_DIR/database-tls/$database.pem" "$SECRETS_DIR/$directory/database_certificate.pem"
    done
  done
}

cmd_bootstrap() {
  local private=("$SECRETS_DIR" "$SECRETS_DIR"/{core-migration,core-runtime,approval-migration,approval-runtime,approval-signing,executor-migration,executor-runtime,database-tls})
  mkdir -p "${private[@]}"
  chmod 700 "${private[@]}"
  local name created=0
  umask 077
  for name in "${SECRET_NAMES[@]}"; do
    if [[ -s "$SECRETS_DIR/$name" ]]; then
      continue
    fi
    random_secret > "$SECRETS_DIR/$name"
    # The directories are private (0700). Files are world-readable inside them because containers
    # read them as non-root users (Keycloak uid 1000, postgres uid 70) through bind mounts.
    chmod 644 "$SECRETS_DIR/$name"
    created=$((created + 1))
  done
  if [[ ! -s "$APPROVAL_SIGNING_KEY" ]]; then
    command -v openssl >/dev/null 2>&1 || fail "openssl is required"
    MSYS_NO_PATHCONV=1 openssl genpkey -algorithm ed25519 -out "$(native_path "$APPROVAL_SIGNING_KEY")" 2>/dev/null \
      || fail "openssl could not create the Approval Authority's signing key"
    chmod 600 "$APPROVAL_SIGNING_KEY"
    echo "Signing key of the Approval Authority created in $APPROVAL_SIGNING_KEY."
  fi
  database_certificates
  if [[ -e "$SECRETS_DIR/identivyr_core_db_password" ]]; then
    echo "Note: .secrets/identivyr_core_db_password belongs to the role retired in M0.3 and is no longer used."
  fi
  echo "Secrets in $SECRETS_DIR: $created created, $(( ${#SECRET_NAMES[@]} - created )) kept."
  echo "The initial administrator is 'idv-admin'. Its temporary password is in"
  echo "  $SECRETS_DIR/initial_admin_password"
  echo "The first approver, for a second person, is 'idv-approver'. Its temporary password is in"
  echo "  $SECRETS_DIR/initial_approver_password"
  echo "At first login Keycloak requires a new password and TOTP enrolment."
}

require_secrets() {
  local name
  for name in "${SECRET_NAMES[@]}"; do
    [[ -s "$SECRETS_DIR/$name" ]] || fail "secret '$name' missing: run '$0 bootstrap' first"
  done
  [[ -s "$APPROVAL_SIGNING_KEY" ]] || fail "the Approval Authority's signing key is missing: run '$0 bootstrap' first"
  local database
  for database in platform approval executor; do
    [[ -s "$SECRETS_DIR/database-tls/$database.key" ]] || fail "the certificate of $database-db is missing: run '$0 bootstrap', then see 'Upgrading a lab' in admin-plane.md"
  done
}

# FIPS mode of the container host, from three facts read in a container (it shares the host's kernel):
#   $1  content of /proc/sys/crypto/fips_enabled, or "absent" / "unreadable"
#   $2  the kernel build configuration: "yes" (CONFIG_CRYPTO_FIPS=y), "no" (whole configuration read, crypto
#       present, option not enabled) or "unknown" (configuration not available or not complete)
# Prints "non-fips <reason>", "fips <reason>" or "undetermined <reason>". A missing indicator alone never
# counts as non-FIPS: it needs the kernel configuration to show that the kernel cannot be in FIPS mode.
fips_state() {
  case "$1/$2" in
    1/*) echo "fips the kernel reports fips_enabled=1" ;;
    0/*) echo "non-fips the kernel reports fips_enabled=0" ;;
    absent/no) echo "non-fips the kernel is built without FIPS support and has no fips_enabled indicator" ;;
    *) echo "undetermined fips_enabled is '$1', FIPS support in the kernel configuration is '$2'" ;;
  esac
}

# "yes", "no" or "unknown" from a kernel build configuration on standard input. "no" needs the whole
# configuration: crypto present, the last section reached, and the option nowhere set.
FIPS_SUPPORT='c=$(cat); k=unknown
  if printf "%s\n" "$c" | grep -q "^CONFIG_CRYPTO_FIPS="; then k=yes
  elif printf "%s\n" "$c" | grep -q "^CONFIG_CRYPTO=y$" && printf "%s\n" "$c" | grep -q "^# end of Kernel hacking$"; then k=no; fi
  echo "$k"'

fips_probe() {
  MSYS_NO_PATHCONV=1 docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --user 65534:65534 --entrypoint sh "$@"
}

# The kernel publishes its configuration in /proc/config.gz only if built to. Otherwise it is read from the
# file its package installs, /boot/config-<release>. The release is that of the kernel that runs the
# containers, and the file is mounted by the Docker daemon from its own host: with a remote or virtual
# daemon, the files of this machine say nothing. No such file on that host leaves the answer "unknown".
fips_facts() {
  local image answer value support release
  image="$(compose config --images postgres)" || return 1
  answer="$(fips_probe "$image" -c '
      f=/proc/sys/crypto/fips_enabled
      if [ -r "$f" ]; then v=$(cat "$f") || v=unreadable; elif [ -e "$f" ]; then v=unreadable; else v=absent; fi
      k=$(zcat /proc/config.gz 2>/dev/null | { '"$FIPS_SUPPORT"'; })
      echo "${v:-empty} $k $(uname -r)"')" || return 1
  read -r value support release <<< "$answer"
  [[ -n "$value" && -n "$support" && -n "$release" ]] || return 1
  if [[ "$value" == absent && "$support" == unknown && "$release" =~ ^[A-Za-z0-9][A-Za-z0-9._+~-]*$ ]]; then
    support="$(fips_probe --mount "type=bind,source=/boot/config-$release,target=/kernel-config,readonly" "$image" \
      -c "{ $FIPS_SUPPORT; } < /kernel-config" 2>/dev/null)" || support=unknown
  fi
  echo "$value $support"
}

# The accepted use of the Keycloak image assumes a host that is not in FIPS mode (on a FIPS host the
# JVM loads the NSS soft token and with it libsqlite3). Any other state is refused; nothing is changed
# on the host or in the JVM, and there is no option to skip the check.
require_non_fips_host() {
  local image facts state
  # Without the image nothing can be read, and that says nothing about FIPS.
  image="$(compose config --images postgres)" || fail "compose.yaml could not be read"
  docker image inspect "$image" >/dev/null 2>&1 \
    || fail "the image $image is missing, or Docker does not answer: the FIPS mode of the container host was not read"
  facts="$(fips_facts)" || fail "FIPS preflight: could not read the state of the container host"
  [[ "$facts" == *" "* && "$facts" != *$'\n'* ]] || fail "FIPS preflight: unexpected answer '$facts'"
  state="$(fips_state "${facts% *}" "${facts##* }")"
  case "$state" in
    "non-fips "*) pass "container host is not in FIPS mode: ${state#* }" ;;
    "fips "*) fail "container host in FIPS mode (${state#* }): this lab's Keycloak image is not assessed for it" ;;
    *) fail "FIPS mode of the container host not determined (${state#* }): refused, see the prerequisites in the lab guide" ;;
  esac
}

cmd_up() {
  require_secrets
  build_postgresql_image       # first: the check of the host runs in a container of this image
  require_non_fips_host
  compose up --detach --wait --wait-timeout 300
  compose ps
}

cmd_migrate() {
  require_secrets
  local jar
  jar="$(core_jar)"
  IDENTIVYR_PLATFORM_DB_URL="jdbc:postgresql://127.0.0.1:$PLATFORM_DB_PORT/identivyr" \
    IDENTIVYR_MIGRATION_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-migration")" \
    java -jar "$(native_path "$jar")" migrate
  jar="$(approval_jar)"
  IDENTIVYR_APPROVAL_DB_URL="jdbc:postgresql://127.0.0.1:$APPROVAL_DB_PORT/approval" \
    IDENTIVYR_APPROVAL_MIGRATION_SECRETS_DIR="$(native_path "$SECRETS_DIR/approval-migration")" \
    java -jar "$(native_path "$jar")" migrate
}

cmd_seed() {
  local py
  py="$(python_cmd)"
  local force=()
  [[ -f "$DATASET_DIR/manifest.json" ]] && force=(--force)
  "$py" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" generate --profile "$LAB_PROFILE" \
    --seed "$LAB_SEED" --output "$(native_path "$DATASET_DIR")" "${force[@]}"
  "$py" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" validate "$(native_path "$DATASET_DIR")"
}

container_id() {
  compose ps --quiet "$1"
}

http_get() {
  # Prints the body; fails on a non-2xx status.
  curl --silent --show-error --fail --max-time 10 "$1"
}

# psql inside the platform-db container as the superuser, through the Unix socket (the only way it can log in).
platform_sql() {
  compose exec -T -u postgres platform-db psql --no-psqlrc -v ON_ERROR_STOP=1 -qtA -d identivyr -c "$1"
}

# The same in the Approval Authority's database server.
approval_sql() {
  compose exec -T -u postgres approval-db psql --no-psqlrc -v ON_ERROR_STOP=1 -qtA -d approval -c "$1"
}

cmd_verify() {
  require_secrets

  # 1. All services are running and healthy.
  local svc health
  for svc in postgres keycloak platform-db approval-db executor-db; do
    [[ -n "$(container_id "$svc")" ]] || fail "$svc is not running"
    health="$(docker inspect --format '{{.State.Health.Status}}' "$(container_id "$svc")")"
    [[ "$health" == "healthy" ]] || fail "$svc health is '$health'"
    pass "$svc is healthy"
  done

  # 1b. The assessed state of the Keycloak image: the running JVM has not loaded the NSS soft token or
  # libsqlite3. Direct evidence for this moment, next to the FIPS preflight of `up`.
  # A process that ends while the list is read (the health check) is skipped: without the JVM's own line the check fails.
  local mapped
  mapped="$(MSYS_NO_PATHCONV=1 docker exec "$(container_id keycloak)" /bin/bash -c \
    'for m in /proc/[0-9]*/maps; do while read -r _ _ _ _ _ f; do case "$f" in
       *libjvm.so*) echo jvm ;; *libsqlite3*) echo sqlite ;; *libsoftokn3*) echo softokn ;; esac; done < "$m"; done 2>/dev/null; true' \
    | sort -u | tr '\n' ' ')" || fail "the libraries of the keycloak process could not be read"
  [[ "$mapped" == "jvm " ]] || fail "keycloak process libraries: expected the JVM without libsqlite3 and libsoftokn3, found '$mapped'"
  pass "the Keycloak JVM has not loaded libsqlite3 or the NSS soft token"

  # 2. Exposure: Keycloak, platform-db and approval-db on loopback only; the admin PostgreSQL publishes nothing.
  local kc_ports pg_ports platform_ports approval_ports
  kc_ports="$(docker port "$(container_id keycloak)")"
  pg_ports="$(docker port "$(container_id postgres)")"
  platform_ports="$(docker port "$(container_id platform-db)")"
  [[ -z "$pg_ports" ]] || fail "postgres publishes ports: $pg_ports"
  pass "admin postgres publishes no ports"
  [[ "$kc_ports" == "8080/tcp -> 127.0.0.1:$KEYCLOAK_PORT" ]] || fail "unexpected keycloak port mapping: $kc_ports"
  pass "keycloak publishes 8080 on 127.0.0.1:$KEYCLOAK_PORT only"
  [[ "$platform_ports" == "5432/tcp -> 127.0.0.1:$PLATFORM_DB_PORT" ]] || fail "unexpected platform-db port mapping: $platform_ports"
  pass "platform-db publishes 5432 on 127.0.0.1:$PLATFORM_DB_PORT only"
  approval_ports="$(docker port "$(container_id approval-db)")"
  [[ "$approval_ports" == "5432/tcp -> 127.0.0.1:$APPROVAL_DB_PORT" ]] || fail "unexpected approval-db port mapping: $approval_ports"
  pass "approval-db publishes 5432 on 127.0.0.1:$APPROVAL_DB_PORT only"
  local approval_networks
  approval_networks="$(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$(container_id approval-db)")"
  [[ "$approval_networks" == "${PROJECT}_approval-db " ]] || fail "approval-db is attached to: $approval_networks"
  pass "approval-db shares no network with the core's database, Keycloak or the admin postgres"
  local platform_networks
  platform_networks="$(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$(container_id platform-db)")"
  [[ "$platform_networks" == "${PROJECT}_platform-db " ]] || fail "platform-db is attached to: $platform_networks"
  pass "platform-db shares no network with Keycloak or the admin postgres"

  # 3. OIDC discovery: fixed issuer and the expected security-relevant metadata.
  local discovery
  discovery="$(http_get "$ISSUER/.well-known/openid-configuration")" || fail "discovery document not reachable"
  [[ "$discovery" == *"\"issuer\":\"$ISSUER\""* ]] || fail "discovery issuer differs from $ISSUER"
  pass "issuer is $ISSUER"
  [[ "$discovery" == *'"S256"'* ]] || fail "PKCE S256 not advertised"
  [[ "$discovery" == *'"acr_values_supported":'*'"mfa"'* ]] || fail "acr value 'mfa' not advertised"
  pass "discovery advertises PKCE S256 and acr 'mfa'"

  # 4. The master realm has no administrator: nothing to log in with.
  local master_response
  master_response="$(curl --silent --write-out ' %{http_code}' --max-time 10 \
    --data-urlencode grant_type=password --data-urlencode client_id=admin-cli \
    --data-urlencode username=admin --data-urlencode password=admin \
    "http://localhost:$KEYCLOAK_PORT/realms/master/protocol/openid-connect/token")"
  [[ "$master_response" == *'"error":"invalid_grant"'*' 40'[01] ]] \
    || fail "master realm password grant was not rejected: $master_response"
  pass "no default master-realm administrator (admin/admin rejected with invalid_grant)"

  # 5. Admin database isolation: Keycloak reaches its own database only.
  db_connect() { # service role database secret [sslmode] -> exit status of a trivial query over TCP with the role's password
    compose exec -T "$1" sh -c \
      'PGSSLMODE="$4" PGPASSWORD="$(tr -d "\r\n" < /run/secrets/$3)" psql --no-psqlrc -qtA -h 127.0.0.1 -U "$1" -d "$2" -c "select 1" >/dev/null 2>&1' \
      sh "$2" "$3" "$4" "${5:-prefer}"
  }
  db_connect postgres keycloak keycloak keycloak_db_password || fail "keycloak cannot reach its database"
  pass "keycloak -> keycloak allowed"
  ! db_connect postgres keycloak postgres keycloak_db_password || fail "keycloak can reach the postgres database"
  pass "keycloak -> postgres denied"
  [[ -z "$(compose exec -T -u postgres postgres psql --no-psqlrc -qtA -c "select 1 from pg_database where datname = 'identivyr'")" ]] \
    || fail "the retired identivyr database still exists on the admin postgres (run reset once)"
  pass "admin postgres serves Keycloak only (no identivyr database)"

  # 6. Platform database: client authentication and role separation (ADR-035).
  db_connect platform-db identivyr_app identivyr identivyr_app_db_password || fail "identivyr_app cannot reach identivyr"
  ! db_connect platform-db identivyr_app identivyr identivyr_app_db_password disable || fail "platform-db accepts a connection without TLS"
  pass "identivyr_app -> identivyr allowed, with TLS only"
  db_connect platform-db identivyr_migrator identivyr identivyr_migrator_db_password || fail "identivyr_migrator cannot reach identivyr"
  pass "identivyr_migrator -> identivyr allowed"
  ! db_connect platform-db identivyr_app postgres identivyr_app_db_password || fail "identivyr_app can reach the postgres database"
  pass "identivyr_app -> postgres denied"
  ! db_connect platform-db postgres identivyr platform_db_superuser_password || fail "the superuser can log in over TCP"
  pass "superuser login over TCP rejected (socket only)"
  [[ "$(platform_sql "select string_agg(rolname, ',' order by rolname) from pg_roles where rolname like 'identivyr%' and (rolsuper or rolcreaterole or rolcreatedb or rolbypassrls or rolreplication)")" == "" ]] \
    || fail "an application role has administrative attributes"
  pass "no application role is superuser or can create roles or databases"

  # 7. Schema: migrated, owned by the owner role, append-only for the runtime.
  [[ "$(platform_sql "select coalesce(max(version::int), 0) from identivyr.flyway_schema_history where success")" -ge 1 ]] \
    || fail "platform database is not migrated: run '$0 migrate'"
  pass "platform database migrated (version $(platform_sql "select max(version::int) from identivyr.flyway_schema_history where success"))"
  [[ "$(platform_sql "select string_agg(distinct pg_get_userbyid(relowner), ',') from pg_class where relnamespace = 'identivyr'::regnamespace")" == "identivyr_owner" ]] \
    || fail "schema objects are not all owned by identivyr_owner"
  pass "schema objects owned by identivyr_owner"
  [[ "$(platform_sql "select has_table_privilege('identivyr_app', 'identivyr.ledger_event', 'SELECT') and has_table_privilege('identivyr_app', 'identivyr.ledger_event', 'INSERT') and not has_table_privilege('identivyr_app', 'identivyr.ledger_event', 'UPDATE,DELETE,TRUNCATE')")" == "t" ]] \
    || fail "identivyr_app privileges on the ledger are not SELECT and INSERT only"
  pass "identivyr_app may read and append to the ledger, never update, delete or truncate"
  local observation_tables="observation_run observation_batch object_observation relationship_observation observation_coverage observation_problem source_object source_object_version source_relationship"
  local table
  for table in $observation_tables; do
    [[ "$(platform_sql "select not has_table_privilege('identivyr_app', 'identivyr.$table', 'DELETE,TRUNCATE')")" == "t" ]] \
      || fail "identivyr_app may delete from or truncate identivyr.$table"
  done
  [[ "$(platform_sql "select not has_table_privilege('identivyr_app', 'identivyr.' || t, 'UPDATE') from unnest(array['observation_batch','object_observation','relationship_observation','observation_coverage','observation_problem','source_object_version']) t" | sort -u)" == "t" ]] \
    || fail "identivyr_app may update an append-only observation table"
  pass "identivyr_app never deletes or truncates observations; observation logs and fact versions are append-only"

  # 7b. The Approval Authority's database (ADR-052): its own roles, no login of the core's, decisions append-only.
  db_connect approval-db approval_app approval approval_app_db_password || fail "approval_app cannot reach approval"
  db_connect approval-db approval_migrator approval approval_migrator_db_password || fail "approval_migrator cannot reach approval"
  ! db_connect approval-db approval_app approval approval_app_db_password disable || fail "approval-db accepts a connection without TLS"
  pass "approval_app and approval_migrator -> approval allowed, with TLS only"
  ! db_connect approval-db approval_app postgres approval_app_db_password || fail "approval_app can reach the postgres database"
  ! db_connect approval-db postgres approval approval_db_superuser_password || fail "the superuser can log in to approval-db over TCP"
  pass "approval_app -> postgres denied, superuser login over TCP rejected"
  [[ "$(approval_sql "select count(*) from pg_roles where rolname like 'identivyr%'")" == 0 ]] || fail "a role of the core exists in approval-db"
  [[ "$(approval_sql "select count(*) from pg_roles where rolname like 'approval%' and (rolsuper or rolcreaterole or rolcreatedb or rolbypassrls or rolreplication)")" == 0 ]] \
    || fail "an approval role has administrative attributes"
  pass "approval-db knows no role of the core, and none of its own is an administrator"
  [[ "$(approval_sql "select coalesce(max(version::int), 0) from approval.flyway_schema_history where success")" -ge 2 ]] \
    || fail "the Approval Authority's database is not migrated: run '$0 migrate'"
  [[ "$(approval_sql "select string_agg(distinct pg_get_userbyid(relowner), ',') from pg_class where relnamespace = 'approval'::regnamespace")" == approval_owner ]] \
    || fail "schema objects of approval-db are not all owned by approval_owner"
  [[ "$(approval_sql "select bool_and(not has_table_privilege('approval_app', c.oid, 'DELETE,TRUNCATE')) and not has_table_privilege('approval_app', 'approval.decision', 'UPDATE') and not has_table_privilege('approval_app', 'approval.ledger_event', 'UPDATE') from pg_class c where c.relnamespace = 'approval'::regnamespace and c.relkind = 'r'")" == t ]] \
    || fail "approval_app may delete, or change decisions or ledger events"
  pass "approval-db migrated; approval_app deletes nothing and never changes a decision or a ledger event"
  IDENTIVYR_APPROVAL_DB_URL="jdbc:postgresql://127.0.0.1:$APPROVAL_DB_PORT/approval" \
    IDENTIVYR_APPROVAL_SECRETS_DIR="$(native_path "$SECRETS_DIR/approval-runtime")" \
    java -jar "$(native_path "$(approval_jar)")" verify-ledger >/dev/null || fail "the Approval Authority's ledger is not intact"
  pass "the Approval Authority's ledger is intact"
  if ! command -v cygpath >/dev/null 2>&1; then
    [[ "$(stat -c %a "$APPROVAL_SIGNING_KEY" 2>/dev/null || stat -f %Lp "$APPROVAL_SIGNING_KEY")" == 600 ]] || fail "the signing key file is not 0600"
    pass "the signing key is readable by its owner only"
  fi

  # 8. Synthetic dataset.
  if [[ -f "$DATASET_DIR/manifest.json" ]]; then
    "$(python_cmd)" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" validate "$(native_path "$DATASET_DIR")" >/dev/null \
      || fail "synthetic dataset in $DATASET_DIR is not valid"
    pass "synthetic dataset valid ($(dataset_id))"
  else
    echo "note no synthetic dataset yet: run '$0 seed'"
  fi

  # 9. Secret hygiene (ST25): no secret value in container logs or container configuration.
  local name logs config
  logs="$(compose logs --no-color 2>&1)"
  config="$(docker inspect "$(container_id postgres)" "$(container_id keycloak)" "$(container_id platform-db)" "$(container_id approval-db)" "$(container_id executor-db)")"
  for name in "${SECRET_NAMES[@]}"; do
    if grep -qF -f "$SECRETS_DIR/$name" <<<"$logs"; then fail "secret '$name' appears in container logs"; fi
    if grep -qF -f "$SECRETS_DIR/$name" <<<"$config"; then fail "secret '$name' appears in docker inspect output"; fi
  done
  pass "no secret value in container logs or docker inspect output"

  echo "Lab verified (project $PROJECT)."
}

dataset_id() {
  "$(python_cmd)" -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["dataset_id"])' \
    "$(native_path "$DATASET_DIR/manifest.json")"
}

cmd_smoke() {
  require_secrets
  local jar log pid status
  jar="$(core_jar)"
  log="$(mktemp)"
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_CORE_PORT="$CORE_PORT" \
    IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" java -jar "$(native_path "$jar")" >"$log" 2>&1 &
  pid=$!
  local ready=""
  for _ in $(seq 1 60); do
    if curl --silent --fail --max-time 2 "http://127.0.0.1:$CORE_PORT/actuator/health/readiness" >/dev/null 2>&1; then
      ready=yes
      break
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  stop_core() { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
  if [[ -z "$ready" ]]; then
    stop_core
    tail -n 40 "$log" >&2
    rm -f "$log"
    fail "the core did not become ready"
  fi
  pass "core started, validated the schema and is ready (database included in readiness)"
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 "http://127.0.0.1:$CORE_PORT/api/v1/admin/audit-events")"
  [[ "$status" == "401" ]] || { stop_core; rm -f "$log"; fail "unauthenticated audit API request answered $status"; }
  pass "unauthenticated audit API request rejected (401)"
  stop_core
  local name
  for name in "${SECRET_NAMES[@]}"; do
    if grep -qF -f "$SECRETS_DIR/$name" "$log"; then rm -f "$log"; fail "secret '$name' appears in the core log"; fi
  done
  pass "no secret value in the core log"
  rm -f "$log"
  approval_smoke
}

# The Approval Authority against its database and the lab's Keycloak, on the origin registered in the realm.
approval_smoke() {
  local jar log pid ready="" answer location name
  jar="$(approval_jar)"
  ! curl --silent --max-time 2 --output /dev/null "http://127.0.0.1:${APPROVAL_ORIGIN##*:}/" || fail "port ${APPROVAL_ORIGIN##*:} is in use"
  log="$(mktemp)"
  IDENTIVYR_APPROVAL_SECRETS_DIR="$(native_path "$SECRETS_DIR/approval-runtime")" IDENTIVYR_APPROVAL_DB_PORT="$APPROVAL_DB_PORT" \
    IDENTIVYR_APPROVAL_SIGNING_KEY_FILE="$(native_path "$APPROVAL_SIGNING_KEY")" IDENTIVYR_APPROVAL_PUBLIC_ORIGIN="$APPROVAL_ORIGIN" \
    IDENTIVYR_APPROVAL_AUTHORITY_PORT="${APPROVAL_ORIGIN##*:}" IDENTIVYR_ADMIN_OIDC_ISSUER_URI="$ISSUER" \
    java -jar "$(native_path "$jar")" >"$log" 2>&1 &
  pid=$!
  stop_authority() { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
  for _ in $(seq 1 60); do
    if curl --silent --fail --max-time 2 "http://127.0.0.1:${APPROVAL_ORIGIN##*:}/actuator/health/readiness" >/dev/null 2>&1; then
      ready=yes
      break
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  if [[ -z "$ready" ]]; then
    stop_authority
    tail -n 40 "$log" >&2
    rm -f "$log"
    fail "the Approval Authority did not become ready"
  fi
  pass "Approval Authority started with its signing key, validated its schema and is ready"
  answer="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 "http://localhost:${APPROVAL_ORIGIN##*:}/approval")"
  [[ "$answer" != 2* && "$answer" != 3* ]] || { stop_authority; rm -f "$log"; fail "the approval pages answer $answer on the console's host name"; }
  pass "the approval pages do not answer on another host name ($answer)"
  # Two steps, as a browser: the page starts the sign-in, the sign-in redirects to Keycloak.
  location="$APPROVAL_ORIGIN/approval"
  for _ in 1 2; do
    location="$(curl --silent --output /dev/null --write-out '%{redirect_url}' --max-time 10 \
      --resolve "approval.localhost:${APPROVAL_ORIGIN##*:}:127.0.0.1" "$location")" || true
  done
  [[ "$location" == "$ISSUER/protocol/openid-connect/auth?"*"acr_values=mfa"* ]] \
    || { stop_authority; rm -f "$log"; fail "sign-in does not lead to Keycloak with a second factor"; }
  answer="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 10 "$location")"
  [[ "$answer" == 200 ]] || { stop_authority; rm -f "$log"; fail "Keycloak refuses the authority's sign-in request ($answer): an older realm needs '$0 renew-keycloak'"; }
  pass "sign-in leads to Keycloak, which knows the authority's client and redirect URI"
  stop_authority
  for name in "${SECRET_NAMES[@]}"; do
    if grep -qF -f "$SECRETS_DIR/$name" "$log"; then rm -f "$log"; fail "secret '$name' appears in the authority's log"; fi
  done
  if grep -qF "$(sed -n 2p "$APPROVAL_SIGNING_KEY")" "$log"; then rm -f "$log"; fail "the signing key appears in the authority's log"; fi
  pass "no secret value in the authority's log"
  rm -f "$log"
}

# --- M1.1: service identities, HR export, discovery -------------------------------------------------

lab_keytool() {
  # keytool with store passwords read from files (-storepass:file), never on the command line.
  local out
  out="$(MSYS_NO_PATHCONV=1 keytool "$@" </dev/null 2>&1)" || { echo "$out" >&2; fail "keytool $1 failed"; }
}

issue_service_certificate() { # name identity serverAuth|clientAuth password-file
  local name="$1" identity="$2" eku="$3" password="$4" dir="$SERVICE_PKI_DIR"
  local store san="uri:$2"
  store="$(native_path "$dir/$name.p12")"
  # M1.3: host.docker.internal is the name the in-network read-plane containers use for the core; the
  # read plane verifies the core's host name and its pinned URI identity (ADR-038, ADR-040 §5).
  [[ "$eku" == serverAuth ]] && san+=",dns:localhost,ip:127.0.0.1,dns:host.docker.internal"
  lab_keytool -genkeypair -alias service -keyalg EC -groupname secp256r1 -dname "CN=$name,O=IDENTIVYR lab" \
    -validity 30 -keystore "$store" -storetype PKCS12 -storepass:file "$(native_path "$password")"
  lab_keytool -certreq -alias service -keystore "$store" -storepass:file "$(native_path "$password")" \
    -file "$(native_path "$dir/$name.csr")"
  lab_keytool -gencert -rfc -alias ca -keystore "$(native_path "$dir/ca.p12")" \
    -storepass:file "$(native_path "$dir/ca_password")" -infile "$(native_path "$dir/$name.csr")" \
    -outfile "$(native_path "$dir/$name.pem")" -startdate -1d -validity 30 \
    -ext bc:c=ca:false -ext ku:c=digitalSignature -ext "eku=$eku" -ext "san=$san"
  lab_keytool -importcert -noprompt -alias ca -file "$(native_path "$dir/ca.pem")" -keystore "$store" \
    -storepass:file "$(native_path "$password")"
  lab_keytool -importcert -alias service -file "$(native_path "$dir/$name.pem")" -keystore "$store" \
    -storepass:file "$(native_path "$password")"
  rm -f "$dir/$name.csr"
}

create_truststore() { # name password-file: the service CA only
  lab_keytool -importcert -noprompt -alias service-ca -file "$(native_path "$SERVICE_PKI_DIR/ca.pem")" \
    -keystore "$(native_path "$SERVICE_PKI_DIR/$1.p12")" -storetype PKCS12 -storepass:file "$(native_path "$2")"
}

cmd_service_pki() {
  local stores=(ca.p12 core.p12 core-truststore.p12 read-plane.p12 read-plane-truststore.p12) complete=yes name
  for name in "${stores[@]}"; do [[ -s "$SERVICE_PKI_DIR/$name" ]] || complete=""; done
  for name in "${SERVICE_SECRET_NAMES[@]}"; do [[ -s "$SECRETS_DIR/$name" ]] || complete=""; done
  if [[ -n "$complete" ]]; then
    echo "Service PKI in $SERVICE_PKI_DIR kept (lab certificates are valid for 30 days; delete the directory to reissue)."
    return
  fi
  [[ ! -e "$SERVICE_PKI_DIR" ]] || fail "$SERVICE_PKI_DIR is incomplete: delete it, then run '$0 service-pki' again"
  command -v keytool >/dev/null 2>&1 || fail "keytool (Java 25) is required"
  mkdir -p "$SERVICE_PKI_DIR" "$READ_PLANE_SECRETS_DIR" "$SECRETS_DIR/core-runtime"
  chmod 700 "$SERVICE_PKI_DIR" "$READ_PLANE_SECRETS_DIR" "$SECRETS_DIR/core-runtime"
  (
    umask 077
    for name in "${SERVICE_SECRET_NAMES[@]}"; do
      random_secret > "$SECRETS_DIR/$name"
      chmod 600 "$SECRETS_DIR/$name"
    done
  )
  # A lab CA for service identities only (not the admin plane's, not any real CA): 90 days.
  lab_keytool -genkeypair -alias ca -keyalg EC -groupname secp256r1 -dname "CN=IDENTIVYR lab service CA,O=IDENTIVYR lab" \
    -validity 90 -startdate -1d -ext bc:c=ca:true,pathlen:0 -ext ku:c=keyCertSign,cRLSign \
    -keystore "$(native_path "$SERVICE_PKI_DIR/ca.p12")" -storetype PKCS12 -storepass:file "$(native_path "$SERVICE_PKI_DIR/ca_password")"
  lab_keytool -exportcert -rfc -alias ca -keystore "$(native_path "$SERVICE_PKI_DIR/ca.p12")" \
    -storepass:file "$(native_path "$SERVICE_PKI_DIR/ca_password")" -file "$(native_path "$SERVICE_PKI_DIR/ca.pem")"
  issue_service_certificate core "$CORE_IDENTITY" serverAuth "$SECRETS_DIR/core-runtime/identivyr_ingest_keystore_password"
  issue_service_certificate read-plane "$READ_PLANE_IDENTITY" clientAuth "$READ_PLANE_SECRETS_DIR/service_keystore_password"
  create_truststore core-truststore "$SECRETS_DIR/core-runtime/identivyr_ingest_truststore_password"
  create_truststore read-plane-truststore "$READ_PLANE_SECRETS_DIR/service_truststore_password"
  chmod 600 "$SERVICE_PKI_DIR"/*.p12
  echo "Service PKI created in $SERVICE_PKI_DIR: core $CORE_IDENTITY (server), read plane $READ_PLANE_IDENTITY (client)."
}

cmd_hr_export() {
  [[ -f "$DATASET_DIR/manifest.json" ]] || fail "no synthetic dataset: run '$0 seed' first"
  local force=()
  [[ -f "$HR_EXPORT_DIR/employees.csv" || -f "$HR_EXPORT_DIR/org_units.csv" ]] && force=(--force)
  "$(python_cmd)" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" export-hr "$(native_path "$DATASET_DIR")" \
    --output "$(native_path "$HR_EXPORT_DIR")" "${force[@]}"
}

# The core's authorization policy for the HR connector instance (M1.2, ADR-039): what it may submit,
# whatever the connector itself declares.
hr_connector_policy() {
  cat <<EOF
          - id: hr-csv-1
            source: hr
            connector-type: hr-csv
            modes: [FULL]
            grants:
              - partitions: [source]
                object-types: [hr.org-unit, hr.employee]
                relationship-types: [hr.member-of, hr.reports-to, hr.part-of, hr.headed-by]
            consistency: [BRACKETED]
            capabilities: [FULL_DISCOVERY, CHANGE_BRACKETING]
EOF
}

write_discovery_configuration() {
  mkdir -p "$READ_PLANE_WORK_DIR"
  # The core's ingest clients: deployment configuration, no secrets.
  cat > "$READ_PLANE_WORK_DIR/core-ingest.yml" <<EOF
identivyr:
  observation-ingest:
    clients:
      - identity: "$READ_PLANE_IDENTITY"
        connector-instances:
$(hr_connector_policy)
EOF
  # The read plane's configuration: no secrets (store passwords are files in its secrets directory).
  cat > "$READ_PLANE_WORK_DIR/read-plane.properties" <<EOF
connector.instance=hr-csv-1
connector.type=hr-csv
connector.source=hr
connector.setting.directory=$(mixed_path "$HR_EXPORT_DIR")
core.endpoint=https://127.0.0.1:$INGEST_PORT
core.identity=$CORE_IDENTITY
tls.keystore=$(mixed_path "$SERVICE_PKI_DIR/read-plane.p12")
tls.truststore=$(mixed_path "$SERVICE_PKI_DIR/read-plane-truststore.p12")
delivery.batch-size=200
EOF
}

run_read_plane_discovery() {
  IDENTIVYR_READ_PLANE_CONFIG="$(native_path "$READ_PLANE_WORK_DIR/read-plane.properties")" \
    IDENTIVYR_READ_PLANE_SECRETS_DIR="$(native_path "$READ_PLANE_SECRETS_DIR")" \
    java -jar "$(native_path "$(read_plane_jar)")" discover
}

hr_sql() {
  platform_sql "$1"
}

# --- M1.4b: the current-state projection, as the core evaluates it -----------------------------------
# projection-report: one read-only snapshot, the runtime database role and the core's own configuration
# (the same files as the running core), no listener; its report is kept under .lab-data and checked by
# projection_check.py, which also asserts that no claim exceeds its evidence (see the script).
PROJECTION_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/projection"

projection_verify() { # label source checks...
  local label="$1" report
  shift
  mkdir -p "$PROJECTION_WORK_DIR"
  report="$PROJECTION_WORK_DIR/$label.json"
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" \
    IDENTIVYR_PROJECTION_REPORT="$(native_path "$report")" \
    java -jar "$(native_path "$(core_jar)")" projection-report \
    "--spring.config.additional-location=file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml")" >&2 \
    || { echo "projection-report failed ($label)" >&2; return 1; }
  "$(python_cmd)" "$(native_path "$HERE/projection_check.py")" "$(native_path "$report")" "$@" >&2
}

projection_field() { # label source field: a field of a source state in a kept report
  "$(python_cmd)" -c 'import json,sys
r=json.load(open(sys.argv[1], encoding="utf-8"))
s=[d["source"] for d in r["sources"] if d["source"]["source"] == sys.argv[2]][0]
for p in sys.argv[3].split("."): s=s[p]
print(s)' "$(native_path "$PROJECTION_WORK_DIR/$1.json")" "$2" "$3"
}

cmd_discover() {
  require_secrets
  cmd_service_pki
  cmd_hr_export
  write_discovery_configuration
  local jar log pid rp_out
  jar="$(core_jar)"
  read_plane_jar >/dev/null
  log="$(mktemp)"
  rp_out="$(mktemp)"
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_CORE_PORT="$CORE_PORT" \
    IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" IDENTIVYR_INGEST_ENABLED=true IDENTIVYR_INGEST_PORT="$INGEST_PORT" \
    IDENTIVYR_INGEST_KEYSTORE="$(native_path "$SERVICE_PKI_DIR/core.p12")" \
    IDENTIVYR_INGEST_TRUSTSTORE="$(native_path "$SERVICE_PKI_DIR/core-truststore.p12")" \
    java -jar "$(native_path "$jar")" "--spring.config.additional-location=file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml")" \
    >"$log" 2>&1 &
  pid=$!
  stop_core() { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
  abort() { stop_core; tail -n 40 "$log" >&2; cat "$rp_out" >&2; rm -f "$log" "$rp_out"; fail "$1"; }
  local ready=""
  for _ in $(seq 1 60); do
    if curl --silent --fail --max-time 2 "http://127.0.0.1:$CORE_PORT/actuator/health/readiness" >/dev/null 2>&1; then
      ready=yes
      break
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  [[ -n "$ready" ]] || abort "the core did not become ready"
  pass "core ready with its observation-ingest listener on 127.0.0.1:$INGEST_PORT (mutual TLS)"

  # Exposure: no TLS client without a certificate; no ingest API on the admin port.
  if curl --silent --insecure --max-time 5 --output /dev/null -X PUT \
      "https://127.0.0.1:$INGEST_PORT/service/v1/observation-runs/00000000-0000-0000-0000-000000000000" 2>/dev/null; then
    abort "the ingest listener answered a client without a certificate"
  fi
  pass "ingest listener refuses a TLS client without a certificate"
  local status
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 -X PUT \
    "http://127.0.0.1:$CORE_PORT/service/v1/observation-runs/00000000-0000-0000-0000-000000000000")"
  [[ "$status" == "401" || "$status" == "403" ]] || abort "the admin port answered the ingest API with $status"
  pass "the admin port does not serve the ingest API ($status)"

  local employees units runs_before
  employees=$(( $(wc -l < "$HR_EXPORT_DIR/employees.csv") - 1 ))
  units=$(( $(wc -l < "$HR_EXPORT_DIR/org_units.csv") - 1 ))
  runs_before="$(hr_sql "select count(*) from identivyr.observation_run where source_system = 'hr' and status = 'PUBLISHED'")"

  # First discovery: everything is new.
  run_read_plane_discovery >"$rp_out" 2>&1 || abort "read plane discovery failed (exit $?)"
  sed 's/^/     /' "$rp_out"
  local run1 versions1
  run1="$(hr_sql "select run_id from identivyr.observation_run where source_system = 'hr' order by received_at desc limit 1")"
  [[ "$(hr_sql "select status || ' ' || outcome || ' ' || consistency || ' ' || delivered_by from identivyr.observation_run where run_id = '$run1'")" \
      == "PUBLISHED COMPLETE BRACKETED $READ_PLANE_IDENTITY" ]] || abort "run $run1 is not a published, complete, bracketed run of the read plane"
  pass "run $run1 published: COMPLETE, BRACKETED, delivered by $READ_PLANE_IDENTITY"
  [[ "$(hr_sql "select count(*) from identivyr.source_object where source_system = 'hr' and object_type = 'hr.employee' and presence = 'OBSERVED' and last_run_id = '$run1'")" == "$employees" ]] \
    || abort "published employees differ from the $employees in the export"
  [[ "$(hr_sql "select count(*) from identivyr.source_object where source_system = 'hr' and object_type = 'hr.org-unit' and presence = 'OBSERVED' and last_run_id = '$run1'")" == "$units" ]] \
    || abort "published org units differ from the $units in the export"
  pass "published $employees employees and $units org units, each with provenance (run, observation, file and line)"
  [[ "$(hr_sql "select count(*) from identivyr.source_relationship where source_system = 'hr' and relationship_type = 'hr.member-of' and last_run_id = '$run1'")" == "$employees" ]] \
    || abort "published memberships differ from the employees"
  pass "published org-unit membership and manager relationships"
  versions1="$(hr_sql "select count(*) from identivyr.source_object_version v join identivyr.source_object o using (object_id) where o.source_system = 'hr'")"

  # Second discovery of the unchanged export: a new run, no new fact versions, nothing marked absent.
  run_read_plane_discovery >"$rp_out" 2>&1 || abort "second read plane discovery failed (exit $?)"
  local run2
  run2="$(hr_sql "select run_id from identivyr.observation_run where source_system = 'hr' order by received_at desc limit 1")"
  [[ "$run2" != "$run1" && "$(hr_sql "select status from identivyr.observation_run where run_id = '$run2'")" == "PUBLISHED" ]] \
    || abort "the second run was not published"
  [[ "$(hr_sql "select count(*) from identivyr.source_object_version v join identivyr.source_object o using (object_id) where o.source_system = 'hr'")" == "$versions1" ]] \
    || abort "the unchanged export produced new fact versions"
  [[ "$(hr_sql "select count(*) from identivyr.source_object where source_system = 'hr' and (presence <> 'OBSERVED' or last_run_id <> '$run2')")" == "0" ]] \
    || abort "objects were not all observed again by run $run2"
  [[ "$(hr_sql "select count(*) from identivyr.observation_run where source_system = 'hr' and status = 'PUBLISHED'")" == "$((runs_before + 2))" ]] \
    || abort "unexpected number of published runs"
  pass "second run $run2 published; unchanged facts added no version ($versions1 versions in all)"
  projection_verify hr-discovered hr "source health == SUCCEEDING" "source identityConfidence == NOT_APPLICABLE" \
    "source freshness.state == FRESH" "source latestPublished.runId == $run2" "limitation export-file-not-the-live-system" \
    "objects type=hr.employee applicability=CONTEMPORARY count == $employees" \
    "objects type=hr.org-unit applicability=CONTEMPORARY count == $units" \
    "objects applicability!=CONTEMPORARY count == 0" \
    "relationships type=hr.member-of applicability=CONTEMPORARY count == $employees" \
    "coverage latestResult!=COMPLETE_ELIGIBLE count == 0" \
    || abort "the projection of the HR source does not match the lab's expectations"
  pass "projection: hr SUCCEEDING and FRESH (whole-source coverage); $employees employees, $units org units, $employees memberships CONTEMPORARY"

  stop_core
  local name
  for name in "${SECRET_NAMES[@]}" "${SERVICE_SECRET_NAMES[@]}"; do
    if grep -qF -f "$SECRETS_DIR/$name" "$log" "$rp_out"; then rm -f "$log" "$rp_out"; fail "secret '$name' appears in a log"; fi
  done
  if grep -qF "$(sed -n 2p "$HR_EXPORT_DIR/employees.csv" | cut -d, -f2)" "$log"; then
    rm -f "$log" "$rp_out"; fail "an employee name appears in the core log"
  fi
  pass "no secret value and no observed content in the core or read plane log"
  rm -f "$log" "$rp_out"
  echo "M1.1 discovery verified: HR export -> read plane -> mTLS -> core -> versioned observations (project $PROJECT)."
}

# --- M1.2: Kubernetes discovery against the Kind lab cluster (infra/kubernetes-lab) ----------------

KUBERNETES_LAB="$REPOSITORY/infra/kubernetes-lab/kubernetes-lab.sh"
KUBERNETES_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/kubernetes"
K8S_SOURCE=k8s-lab
K8S_INSTANCE=k8s-lab-1
K8S_CLUSTER_OBJECTS="k8s.cluster-role, k8s.cluster-role-binding, k8s.policy-rule, k8s.binding-subject"
K8S_NAMESPACE_OBJECTS="k8s.namespace, k8s.service-account, k8s.role, k8s.role-binding, k8s.policy-rule, k8s.binding-subject"
K8S_CLUSTER_RELATIONSHIPS="k8s.has-rule, k8s.has-subject, k8s.binds-role, k8s.subject-service-account"
K8S_NAMESPACE_RELATIONSHIPS="k8s.in-namespace, k8s.has-rule, k8s.has-subject, k8s.binds-role, k8s.subject-service-account"

k8s_setting() { # name: from the connector settings the Kubernetes lab wrote (no secrets)
  sed -n "s/^$1=//p" "$KUBERNETES_WORK_DIR/connector.properties"
}

# The core's policy for the Kubernetes instance: the covered namespaces and the cluster partition, named
# exactly; point-in-time per entry; the cluster identity pinned to this lab cluster's kube-system UID.
kubernetes_connector_policy() {
  local partitions="" ns
  for ns in $(k8s_setting namespaces | tr ',' ' '); do partitions+="${partitions:+, }\"namespace:$ns\""; done
  cat <<EOF
          - id: $K8S_INSTANCE
            source: $K8S_SOURCE
            connector-type: kubernetes
            modes: [FULL]
            grants:
              - partitions: [cluster]
                object-types: [$K8S_CLUSTER_OBJECTS]
                relationship-types: [$K8S_CLUSTER_RELATIONSHIPS]
              - partitions: [$partitions]
                object-types: [$K8S_NAMESPACE_OBJECTS]
                relationship-types: [$K8S_NAMESPACE_RELATIONSHIPS]
            consistency: [POINT_IN_TIME]
            capabilities: [FULL_DISCOVERY, PAGINATION, POINT_IN_TIME_READ]
            source-identity: "$(k8s_setting cluster-uid)"
EOF
}

write_kubernetes_configuration() { # namespaces for the read plane (default: all covered)
  mkdir -p "$READ_PLANE_WORK_DIR"
  cat > "$READ_PLANE_WORK_DIR/core-ingest.yml" <<EOF
identivyr:
  observation-ingest:
    clients:
      - identity: "$READ_PLANE_IDENTITY"
        connector-instances:
$(hr_connector_policy)
$(kubernetes_connector_policy)
EOF
  write_kubernetes_read_plane "${1:-$(k8s_setting namespaces)}"
}

write_kubernetes_read_plane() { # namespaces
  # The read plane's configuration: no secrets (the token is the file kubernetes_token in its credential
  # directory; the store passwords are files there too).
  cat > "$READ_PLANE_WORK_DIR/read-plane.properties" <<EOF
connector.instance=$K8S_INSTANCE
connector.type=kubernetes
connector.source=$K8S_SOURCE
connector.setting.api-server=$(k8s_setting api-server)
connector.setting.ca-file=$(k8s_setting ca-file)
connector.setting.namespaces=$1
connector.setting.cluster-uid=$(k8s_setting cluster-uid)
connector.setting.page-size=5
core.endpoint=https://127.0.0.1:$INGEST_PORT
core.identity=$CORE_IDENTITY
tls.keystore=$(mixed_path "$SERVICE_PKI_DIR/read-plane.p12")
tls.truststore=$(mixed_path "$SERVICE_PKI_DIR/read-plane-truststore.p12")
delivery.batch-size=200
EOF
}

CORE_PID=""
CORE_LOG=""
AUTHORITY_PID=""
# A second configuration file of the core, for the labs that need one.
CORE_CONFIGURATION=""
# A step that fails between start_core and stop_core must not leave its core on the port: the next lab
# would refuse to start. The exit status is kept.
trap 'status=$?; if [[ -n "$CORE_PID" ]]; then echo "note stopping the core left by the failed step" >&2; (stop_core) || true; fi; if [[ -n "$AUTHORITY_PID" ]]; then kill "$AUTHORITY_PID" 2>/dev/null || true; fi; exit "$status"' EXIT
INGEST_ADDRESS=127.0.0.1

# The core log's line count, and its lines after a count: a refusal is checked only in what one step logged.
core_log_mark() { if [[ -f "$CORE_LOG" ]]; then wc -l <"$CORE_LOG" | tr -d ' '; else echo 0; fi; }
# Whether the core has logged a line since the mark. The text is read whole before the search: grep -q leaves at the
# first match, and the command that still writes to it then fails the pipe, as if there were no match.
core_logged_since() { # mark extended-regular-expression
  local text
  text="$(tail -n +"$(( $1 + 1 ))" "$CORE_LOG")" || fail "the core's log cannot be read"
  grep -Eq -- "$2" <<<"$text"
}

core_answers() {
  curl --silent --fail --max-time 2 "http://127.0.0.1:$CORE_PORT/actuator/health/readiness" >/dev/null 2>&1
}

start_core() {
  # A core left running (by an interrupted run) would answer the readiness check with its own policy.
  ! core_answers || fail "a core already answers on port $CORE_PORT: stop it first"
  CORE_LOG="$(mktemp)"
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_CORE_PORT="$CORE_PORT" \
    IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" IDENTIVYR_INGEST_ENABLED=true IDENTIVYR_INGEST_PORT="$INGEST_PORT" \
    IDENTIVYR_INGEST_ADDRESS="$INGEST_ADDRESS" IDENTIVYR_INGEST_LAB_NETWORK_BIND="$([[ "$INGEST_ADDRESS" == 127.0.0.1 ]] && echo false || echo true)" \
    IDENTIVYR_INGEST_KEYSTORE="$(native_path "$SERVICE_PKI_DIR/core.p12")" \
    IDENTIVYR_INGEST_TRUSTSTORE="$(native_path "$SERVICE_PKI_DIR/core-truststore.p12")" \
    java -jar "$(native_path "$(core_jar)")" "--spring.config.additional-location=file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml")${CORE_CONFIGURATION:+,file:$(mixed_path "$CORE_CONFIGURATION")}" \
    >"$CORE_LOG" 2>&1 &
  CORE_PID=$!
  local _
  for _ in $(seq 1 60); do
    curl --silent --fail --max-time 2 "http://127.0.0.1:$CORE_PORT/actuator/health/readiness" >/dev/null 2>&1 && return 0
    kill -0 "$CORE_PID" 2>/dev/null || break
    sleep 1
  done
  stop_core
  tail -n 40 "$CORE_LOG" >&2
  fail "the core did not become ready"
}

stop_core() {
  if [[ -n "$CORE_PID" ]]; then
    local winpid="" _
    [[ -r "/proc/$CORE_PID/winpid" ]] && winpid="$(cat "/proc/$CORE_PID/winpid")"
    kill "$CORE_PID" 2>/dev/null || true
    for _ in $(seq 1 20); do core_answers || break; sleep 0.5; done
    # Git Bash: a signal may not reach a native java.exe; end that process (and only it) by its Windows id.
    if core_answers && [[ -n "$winpid" ]]; then
      taskkill //PID "$winpid" //F >/dev/null 2>&1 || true
    fi
    wait "$CORE_PID" 2>/dev/null || true
    CORE_PID=""
    for _ in $(seq 1 20); do core_answers || break; sleep 0.5; done
    ! core_answers || fail "the core did not stop"
  fi
}

k8s_latest_run() {
  platform_sql "select run_id from identivyr.observation_run where source_system = '$K8S_SOURCE' order by received_at desc limit 1"
}

# One discovery with a freshly minted token; prints the read plane's output, returns its exit status.
k8s_discover_once() { # output-file
  "$KUBERNETES_LAB" token >/dev/null
  local status=0
  run_read_plane_discovery >"$1" 2>&1 || status=$?
  sed 's/^/     /' "$1"
  return "$status"
}

k8s_store_dump() { # file: the platform's current state of the source, for the comparison
  platform_sql "select json_build_object(
      'objects', coalesce((select json_agg(json_build_object('type', o.object_type, 'id', o.native_id, 'presence', o.presence,
                                                              'last_run', o.last_run_id, 'facts', v.facts))
                           from identivyr.source_object o
                           join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
                           where o.source_system = '$K8S_SOURCE'), '[]'::json),
      'relationships', coalesce((select json_agg(json_build_object('type', relationship_type, 'from', from_native_id,
                                                                    'to', to_native_id, 'presence', presence, 'last_run', last_run_id))
                                 from identivyr.source_relationship where source_system = '$K8S_SOURCE'), '[]'::json))" > "$1"
}

cmd_kubernetes_discover() {
  require_secrets
  cmd_service_pki
  read_plane_jar >/dev/null
  "$KUBERNETES_LAB" fixtures
  "$KUBERNETES_LAB" identity
  "$KUBERNETES_LAB" denials
  "$KUBERNETES_LAB" token >/dev/null
  write_kubernetes_configuration
  local rp_out dump namespaces cluster_uid count
  rp_out="$(mktemp)"
  dump="$KUBERNETES_WORK_DIR/store.json"
  namespaces="$(k8s_setting namespaces)"
  count="$(tr ',' '\n' <<<"$namespaces" | grep -c .)"
  cluster_uid="$(k8s_setting cluster-uid)"
  start_core
  abort() { stop_core; tail -n 40 "$CORE_LOG" >&2; rm -f "$rp_out"; fail "$1"; }
  pass "core ready; its policy for $K8S_INSTANCE grants the cluster partition and $namespaces, pinned to cluster $cluster_uid"

  # Run 1: everything is new.
  k8s_discover_once "$rp_out" || abort "Kubernetes discovery failed (exit $?)"
  local run1 entries
  run1="$(k8s_latest_run)"
  [[ "$(platform_sql "select status || ' ' || outcome || ' ' || coalesce(source_identity, '-') || ' ' || (boundary_digest is not null)
                      from identivyr.observation_run where run_id = '$run1'")" == "PUBLISHED COMPLETE $cluster_uid true" ]] \
    || abort "run $run1 is not a published, complete run of cluster $cluster_uid with a boundary"
  pass "run $run1 published: COMPLETE, cluster identity $cluster_uid recorded, boundary digest recorded"
  entries=$((8 + 11 * count))
  [[ "$(platform_sql "select count(*) || ' ' || count(*) filter (where status = 'COMPLETE')
                      || ' ' || count(*) filter (where consistency = 'POINT_IN_TIME')
                      || ' ' || count(*) filter (where consistency = 'FUZZY' and observed_type in
                         ('k8s.in-namespace', 'k8s.binds-role', 'k8s.subject-service-account'))
                      from identivyr.observation_coverage where run_id = '$run1'")" \
      == "$entries $entries $((6 + 8 * count)) $((2 + 3 * count))" ]] \
    || abort "coverage of run $run1 is not $entries complete entries, point-in-time per list and fuzzy for joins"
  pass "coverage: $entries entries (cluster + $count namespaces), all complete; single-list entries point-in-time, joins fuzzy"
  k8s_store_dump "$dump"
  "$(python_cmd)" "$(native_path "$REPOSITORY/infra/kubernetes-lab/compare.py")" \
    "$(native_path "$KUBERNETES_WORK_DIR/evaluation/evaluation.json")" "$(native_path "$dump")" | sed 's/^/     /'
  [[ "${PIPESTATUS[0]}" == "0" ]] || abort "the published observations differ from the evaluation manifest"
  pass "published observations match the independent evaluation manifest"
  local versions1
  versions1="$(platform_sql "select count(*) from identivyr.source_object_version v join identivyr.source_object o using (object_id) where o.source_system = '$K8S_SOURCE'")"

  # Run 2: unchanged cluster, new token. A new run, no new fact version, nothing marked absent.
  k8s_discover_once "$rp_out" || abort "second Kubernetes discovery failed (exit $?)"
  local run2
  run2="$(k8s_latest_run)"
  [[ "$run2" != "$run1" ]] || abort "the second run was not recorded"
  [[ "$(platform_sql "select count(*) from identivyr.source_object_version v join identivyr.source_object o using (object_id) where o.source_system = '$K8S_SOURCE'")" == "$versions1" ]] \
    || abort "the unchanged cluster produced new fact versions"
  [[ "$(platform_sql "select count(*) from identivyr.source_object where source_system = '$K8S_SOURCE' and (presence <> 'OBSERVED' or last_run_id <> '$run2')")" == "0" ]] \
    || abort "objects were not all observed again by run $run2"
  pass "second run $run2: unchanged facts added no version ($versions1 versions); every object observed again"

  # Run 3: a service account deleted and recreated under the same name is a new object; the old one is
  # "not observed in a complete run" (its entry is point-in-time); fuzzy links to it are not retired.
  local first_ns first_sa uids old_uid new_uid run3
  first_ns="${namespaces%%,*}"
  first_sa="$(platform_sql "select v.facts->>'name' from identivyr.source_object o join identivyr.source_object_version v
                           on v.object_id = o.object_id and v.version = o.current_version
                           where o.source_system = '$K8S_SOURCE' and o.object_type = 'k8s.service-account'
                           and v.facts->>'namespace' = '$first_ns' and v.facts->>'name' <> 'default' order by 1 limit 1")"
  uids="$("$KUBERNETES_LAB" recreate "$first_ns" "$first_sa")"
  old_uid="${uids% *}"
  new_uid="${uids#* }"
  k8s_discover_once "$rp_out" || abort "third Kubernetes discovery failed (exit $?)"
  run3="$(k8s_latest_run)"
  [[ "$(platform_sql "select presence || ' ' || presence_run_id from identivyr.source_object where source_system = '$K8S_SOURCE'
                      and object_type = 'k8s.service-account' and native_id = '$old_uid'")" == "NOT_OBSERVED_IN_COMPLETE_RUN $run3" ]] \
    || abort "the deleted service account $first_ns/$first_sa ($old_uid) was not marked not observed by run $run3"
  [[ "$(platform_sql "select presence || ' ' || first_run_id from identivyr.source_object where source_system = '$K8S_SOURCE'
                      and object_type = 'k8s.service-account' and native_id = '$new_uid'")" == "OBSERVED $run3" ]] \
    || abort "the recreated service account $first_ns/$first_sa ($new_uid) is not a new object of run $run3"
  [[ "$(platform_sql "select count(*) from identivyr.source_relationship where source_system = '$K8S_SOURCE'
                      and relationship_type = 'k8s.in-namespace' and from_native_id = '$old_uid'
                      and presence = 'OBSERVED' and last_run_id <> '$run3'")" == "1" ]] \
    || abort "the fuzzy link of the deleted service account was retired or refreshed"
  pass "recreated $first_ns/$first_sa: new UID $new_uid is a new object; old UID $old_uid not observed in complete run $run3"
  pass "its fuzzy namespace link was neither refreshed nor retired (a fuzzy gap is not evidence)"
  # R03: the history stays, but the applicability view never presents it as current.
  [[ "$(platform_sql "select count(*) from identivyr.source_relationship_applicability where source_system = '$K8S_SOURCE'
                      and '$old_uid' in (from_native_id, to_native_id) and applicability <> 'ENDPOINT_NOT_OBSERVED'")" == "0" ]] \
    || abort "a relationship of the deleted service account $old_uid is not reported ENDPOINT_NOT_OBSERVED"
  [[ "$(platform_sql "select applicability || ' ' || newly_resolved from identivyr.source_relationship_applicability
                      where source_system = '$K8S_SOURCE' and relationship_type = 'k8s.in-namespace' and from_native_id = '$new_uid'")" \
     == "OBSERVED_IN_LATEST_COVERING_RUN true" ]] \
    || abort "the namespace link of the recreated service account $new_uid is not a newly resolved, current relationship"
  pass "applicability: every link of the old UID is ENDPOINT_NOT_OBSERVED; the new UID's namespace link is newly resolved and current"
  # M1.4b: the projection replaces the V4 view for consumers; the same history, and no claim beyond it.
  projection_verify k8s-recreated "$K8S_SOURCE" "source health == SUCCEEDING" "source identityConfidence == CONFIRMED" \
    "source latestPublished.runId == $run3" "limitation list-snapshot-per-entry" "limitation joins-across-lists-are-fuzzy" \
    "objects nativeId=$old_uid applicability=NOT_OBSERVED_IN_COMPLETE_RUN evidence.negativeObservationRun=$run3 count == 1" \
    "objects nativeId=$new_uid applicability=CONTEMPORARY count == 1" \
    "relationships from.nativeId=$old_uid applicability=UNKNOWN count >= 1" \
    "relationships from.nativeId=$old_uid applicability!=UNKNOWN count == 0" \
    "relationships type=k8s.in-namespace from.nativeId=$new_uid applicability=UNCERTAIN findings~entry-fuzzy count == 1" \
    || abort "the projection after the recreation does not match the lab's expectations"
  pass "projection: old UID NOT_OBSERVED_IN_COMPLETE_RUN (run $run3), its links UNKNOWN; new UID CONTEMPORARY;"
  pass "  the new UID's fuzzy namespace link UNCERTAIN (entry-fuzzy: a FUZZY join is never promoted)"

  # Run 4: a narrower boundary (one namespace fewer) is another boundary: nothing is concluded about the
  # namespace it no longer covers, nor about anything else.
  local narrow dropped absent_before run4
  narrow="${namespaces%,*}"
  dropped="${namespaces##*,}"
  absent_before="$(platform_sql "select count(*) from identivyr.source_object where source_system = '$K8S_SOURCE' and presence <> 'OBSERVED'")"
  write_kubernetes_read_plane "$narrow"
  k8s_discover_once "$rp_out" || abort "narrowed Kubernetes discovery failed (exit $?)"
  run4="$(k8s_latest_run)"
  [[ "$(platform_sql "select status || ' ' || outcome from identivyr.observation_run where run_id = '$run4'")" == "PUBLISHED COMPLETE" ]] \
    || abort "the narrowed run $run4 was not published"
  [[ "$(platform_sql "select count(*) from identivyr.source_object where source_system = '$K8S_SOURCE' and presence <> 'OBSERVED'")" == "$absent_before" ]] \
    || abort "the narrowed run marked objects outside its boundary, or of a non-equivalent boundary, as not observed"
  [[ "$(platform_sql "select count(*) from identivyr.source_object o join identivyr.source_object_version v
                      on v.object_id = o.object_id and v.version = o.current_version
                      where o.source_system = '$K8S_SOURCE' and v.facts->>'namespace' = '$dropped' and o.last_run_id = '$run4'")" == "0" ]] \
    || abort "the narrowed run observed objects of $dropped"
  pass "narrowed run $run4 (without $dropped) published; no object was marked not observed by it"
  projection_verify k8s-narrowed "$K8S_SOURCE" "source latestPublished.runId == $run4" \
    "coverage partition=namespace:$dropped requestedByLatestAttempt=false count >= 1" \
    "objects partition=namespace:$dropped applicability=CONTEMPORARY count == 0" \
    "objects partition=namespace:$dropped applicability=NOT_OBSERVED_IN_COMPLETE_RUN count == 0" \
    "objects partition=namespace:$dropped findings~not-requested-by-latest-attempt count >= 1" \
    || abort "the projection after the narrowed run does not match the lab's expectations"
  pass "projection: $dropped, not requested by run $run4, neither absent nor contemporary (not-requested-by-latest-attempt)"

  # An unauthorized partition: the core refuses the run before anything is read or stored.
  local runs_before status
  runs_before="$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$K8S_SOURCE'")"
  write_kubernetes_read_plane "$namespaces,idv-outside"
  status=0
  k8s_discover_once "$rp_out" || status=$?
  [[ "$status" == "5" ]] && grep -q 'boundary-not-authorized' "$CORE_LOG" \
    || abort "a run requesting namespace idv-outside was not refused by the core (exit $status)"
  [[ "$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$K8S_SOURCE'")" == "$runs_before" ]] \
    || abort "the refused run was recorded"
  pass "a run requesting the unauthorized partition namespace:idv-outside was refused by the core (boundary-not-authorized); nothing recorded"
  projection_verify k8s-refused "$K8S_SOURCE" "source latestAttempt.runId == $run4" \
    "source epoch == $(projection_field k8s-narrowed "$K8S_SOURCE" epoch)" \
    || abort "the refused run changed the projection"
  pass "projection: unchanged by the refused run (same latest attempt, same epoch)"

  stop_core
  # Hygiene: no token, store password or canary value in any log; no canary value in the database.
  local name canary
  for name in "${SECRET_NAMES[@]}" "${SERVICE_SECRET_NAMES[@]}" read-plane/kubernetes_token; do
    if grep -qF -f "$SECRETS_DIR/$name" "$CORE_LOG" "$rp_out"; then rm -f "$CORE_LOG" "$rp_out"; fail "secret '$name' appears in a log"; fi
  done
  canary="$("$(python_cmd)" -c 'import json,sys; print(json.load(open(sys.argv[1]))["never_observed"]["values"][0])' \
    "$(native_path "$KUBERNETES_WORK_DIR/evaluation/evaluation.json")")"
  if grep -qF "$canary" "$CORE_LOG" "$rp_out"; then rm -f "$CORE_LOG" "$rp_out"; fail "the canary Secret's value appears in a log"; fi
  [[ "$(platform_sql "select count(*) from identivyr.object_observation where facts::text like '%$canary%'")" == "0" ]] \
    || fail "the canary Secret's value was stored"
  pass "no token, store password or canary value in the core or read plane log; canary value stored nowhere"
  rm -f "$CORE_LOG" "$rp_out" "$READ_PLANE_SECRETS_DIR/kubernetes_token"
  pass "discovery token removed from the read plane's credential directory"
  echo "M1.2 discovery verified: Kind cluster -> read plane (short-lived token) -> mTLS -> core policy -> observations (project $PROJECT)."
}

# M4-B (ADR-053): applies the migrations of the executor's own database and checks its isolation.
cmd_executor_db() {
  require_secrets
  local jar role
  jar="$(ls "$REPOSITORY"/backend/apps/executor-app/target/executor-app-*-exec.jar 2>/dev/null | head -n 1 || true)"
  [[ -n "$jar" ]] || fail "executor jar not found: build it with (cd backend && ./mvnw -pl apps/executor-app -am package -DskipTests)"
  IDENTIVYR_EXECUTOR_DB_URL="jdbc:postgresql://127.0.0.1:$EXECUTOR_DB_PORT/identivyr_executor" \
    IDENTIVYR_EXECUTOR_MIGRATION_SECRETS_DIR="$(native_path "$SECRETS_DIR/executor-migration")" \
    java -jar "$(native_path "$jar")" migrate
  executor_sql() { compose exec -T -u postgres executor-db psql --no-psqlrc -v ON_ERROR_STOP=1 -qtA -d identivyr_executor -c "$1"; }
  executor_login() { # role database secret [sslmode]
    compose exec -T executor-db sh -c \
      'PGSSLMODE="$4" PGPASSWORD="$(tr -d "\r\n" < /run/secrets/$3)" psql --no-psqlrc -qtA -h 127.0.0.1 -U "$1" -d "$2" -c "select 1" >/dev/null 2>&1' \
      sh "$1" "$2" "$3" "${4:-prefer}"
  }
  [[ "$(docker port "$(container_id executor-db)")" == "5432/tcp -> 127.0.0.1:$EXECUTOR_DB_PORT" ]] || fail "unexpected executor-db port mapping"
  [[ "$(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$(container_id executor-db)")" == "${PROJECT}_executor-db " ]] \
    || fail "executor-db shares a network with another service"
  pass "executor-db publishes 5432 on 127.0.0.1:$EXECUTOR_DB_PORT only and shares no network"
  executor_login identivyr_executor identivyr_executor executor_db_password || fail "the executor cannot reach its ledger"
  ! executor_login identivyr_executor identivyr_executor executor_db_password disable || fail "executor-db accepts a connection without TLS"
  ! executor_login identivyr_executor postgres executor_db_password || fail "the executor can reach the postgres database"
  ! executor_login postgres identivyr_executor executor_db_superuser_password || fail "the superuser can log in over TCP"
  pass "the executor reaches its own database only, with TLS only; the superuser cannot log in over TCP"
  [[ "$(executor_sql "select bool_and(not has_table_privilege('identivyr_executor', c.oid, 'DELETE,TRUNCATE') and pg_get_userbyid(c.relowner) = 'executor_owner') from pg_class c where c.relnamespace = 'executor'::regnamespace and c.relkind = 'r'")" == t ]] \
    || fail "the executor owns ledger tables, or may delete from them"
  [[ "$(executor_sql "select not has_table_privilege('identivyr_executor', 'executor.attempt_history', 'INSERT,UPDATE') and not has_table_privilege('identivyr_executor', 'executor.operation', 'UPDATE')")" == t ]] \
    || fail "the executor may rewrite its history"
  pass "the executor owns no table and never deletes from its ledger or writes its history"
}

# M4-B (ADR-053): the executor's identity and its denials, then the executor itself against the real cluster, with a
# stand-in for the Approval Authority and a throwaway ledger database (ExecutorLabCheck). Needs a prepared cluster.
cmd_kubernetes_executor() {
  "$KUBERNETES_LAB" executor-identity
  "$KUBERNETES_LAB" executor-denials
  "$KUBERNETES_LAB" executor-token
  (cd "$REPOSITORY/backend" && IDV_EXECUTOR_LAB="$(native_path "$REPOSITORY/infra/kubernetes-lab/.secrets")" \
    IDV_KUBECTL="${IDV_KUBECTL:-$(command -v kubectl)}" ./mvnw -B -ntp -q -pl apps/executor-app -am verify \
    -Dtest=none -Dsurefire.failIfNoSpecifiedTests=false -Dit.test=ExecutorLabCheck -Dfailsafe.failIfNoSpecifiedTests=false)
  pass "executor against the real cluster (ExecutorLabCheck)"
}

cmd_kubernetes_lifecycle() {
  cmd_bootstrap
  cmd_up
  cmd_migrate
  cmd_seed
  "$KUBERNETES_LAB" bootstrap
  cmd_kubernetes_discover
  cmd_kubernetes_executor
  cmd_executor_db
  "$KUBERNETES_LAB" verifier-identity
  "$KUBERNETES_LAB" verifier-denials
  "$KUBERNETES_LAB" status
  "$KUBERNETES_LAB" teardown
  cmd_teardown
  echo "Kubernetes lab lifecycle completed (project $PROJECT)."
}

# --- M1.3a: PostgreSQL discovery against the PostgreSQL lab target (infra/postgresql-lab) ---------------
#
# The read plane runs in a container on the target's own Docker network (ADR-040 §5): read-only root file
# system, no capability, no new privileges, non-root, bounded memory, CPU and processes; only this target's
# credential (the discovery identity's client certificate) and the read plane's own PostgreSQL service
# identity are mounted. It reaches the core's ingest listener through host.docker.internal: on Docker
# Desktop that name is the host's loopback, where the core listens; in CI (IDV_LAB_INGEST_BIND=gateway)
# the core listens on the lab network's gateway address instead, and the name points there.

POSTGRESQL_LAB="$REPOSITORY/infra/postgresql-lab/postgresql-lab.sh"
RP_LOGS=""
POSTGRESQL_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/postgresql"
PG_SOURCE=finance-db
PG_INSTANCE=finance-db-1
PG_READ_PLANE_IDENTITY="spiffe://identivyr.lab/read-plane/postgresql"
PG_READ_PLANE_SECRETS_DIR="$SECRETS_DIR/read-plane-postgresql"
PG_READ_PLANE_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/read-plane-postgresql"
PG_CLUSTER_OBJECTS="pg.role, pg.membership, pg.database, pg.acl-entry"
PG_CLUSTER_RELATIONSHIPS="pg.member, pg.granted-role, pg.granted-by, pg.owned-by, pg.acl-on, pg.acl-grantee, pg.acl-grantor"
PG_DATABASE_OBJECTS="pg.schema, pg.default-acl, pg.acl-entry"
PG_DATABASE_RELATIONSHIPS="pg.owned-by, pg.acl-on, pg.acl-grantee, pg.acl-grantor, pg.default-for-role"
PG_SCHEMA_OBJECTS="pg.relation, pg.policy, pg.acl-entry"
PG_SCHEMA_RELATIONSHIPS="pg.owned-by, pg.acl-on, pg.acl-grantee, pg.acl-grantor, pg.policy-on, pg.policy-role"

# The credential directory is staged into the container's private tmpfs, owner-only (0700, files 0600),
# before the read plane starts. The PostgreSQL driver, like libpq, refuses a private key that others may
# read, and Docker Desktop's bind mounts show every file as 0777; on Linux the mount is already 0600. The
# copy lives in memory only and disappears with the container.
STAGE_CREDENTIALS='umask 077 && mkdir /tmp/credentials && cp /run/secrets/identivyr-read-plane/* /tmp/credentials/'

# The PostgreSQL image of the four databases is built from infra/postgresql-image (the pinned official image, with
# gosu and the packages corrected): from the build cache after the first time. scan-images.sh gates it.
build_postgresql_image() {
  local image
  image="$(sed -n 's/^POSTGRESQL_IMAGE=//p' "$REPOSITORY/infra/admin-plane/built-images.env")"
  [[ "$image" =~ ^identivyr-[a-z0-9-]+:[a-z0-9.-]+$ ]] || fail "built-images.env names no PostgreSQL image"
  [[ "$(grep -cE "^ +image: ${image//./\\.}$" "$HERE/compose.yaml")" == 4 ]] || fail "compose.yaml does not use $image for every database"
  # In a container that cannot reach the package mirrors from a build, tools/validation/cloud.sh builds the
  # same Dockerfile beforehand and sets this.
  if [[ "${IDV_LAB_PREBUILT_IMAGES:-}" == 1 ]]; then
    docker image inspect "$image" >/dev/null 2>&1 || fail "IDV_LAB_PREBUILT_IMAGES is set, but $image does not exist"
    return
  fi
  docker build -q -t "$image" "$(native_path "$REPOSITORY/infra/postgresql-image")" >/dev/null \
    || fail "could not build the PostgreSQL image $image"
}

read_plane_image() {
  sed -n 's/^READ_PLANE_JRE_IMAGE=//p' "$REPOSITORY/infra/admin-plane/built-images.env"
}

# The read plane's runtime image is built from infra/read-plane (the pinned JRE base, packages upgraded):
# from the build cache after the first time. scan-images.sh builds and gates the same Dockerfile.
build_read_plane_image() {
  local image
  image="$(read_plane_image)"
  [[ "$image" =~ ^identivyr-[a-z0-9-]+:[a-z0-9.-]+$ ]] || fail "built-images.env names no read-plane image"
  # In a container that cannot reach the package mirrors from a build, tools/validation/cloud.sh builds the
  # same Dockerfile beforehand and sets this.
  if [[ "${IDV_LAB_PREBUILT_IMAGES:-}" == 1 ]]; then
    docker image inspect "$image" >/dev/null 2>&1 || fail "IDV_LAB_PREBUILT_IMAGES is set, but $image does not exist"
    return
  fi
  docker build -q -t "$image" "$(native_path "$REPOSITORY/infra/read-plane")" >/dev/null \
    || fail "could not build the read plane's runtime image $image"
}

pg_setting() { # name: from the connector settings the PostgreSQL lab wrote (no secrets)
  sed -n "s/^$1=//p" "$POSTGRESQL_WORK_DIR/connector.properties"
}

# The read-plane containers reach the core as host.docker.internal, and the read plane verifies the core's
# host name (PKIX endpoint identification) as well as its pinned identity: a core certificate issued
# before M1.3 lacks that name and is reissued from the same service CA. (English locale: keytool
# -printcert fails to format its output in some locales.)
container_core_certificate() {
  cmd_service_pki
  if ! MSYS_NO_PATHCONV=1 keytool -J-Duser.language=en -J-Duser.country=US -printcert -file "$(native_path "$SERVICE_PKI_DIR/core.pem")" 2>/dev/null \
      | grep 'DNSName: host.docker.internal' >/dev/null; then
    rm -f "$SERVICE_PKI_DIR/core.p12"
    issue_service_certificate core "$CORE_IDENTITY" serverAuth "$SECRETS_DIR/core-runtime/identivyr_ingest_keystore_password"
    chmod 600 "$SERVICE_PKI_DIR/core.p12"
    pass "core certificate reissued from the service CA with the DNS name host.docker.internal"
  fi
}

# A read-plane container's service identity: its own client certificate from the service CA, its own
# store passwords, its own credential directory (shared with no other target).
read_plane_service_identity() { # name identity secrets-dir
  local name="$1" identity="$2" dir="$3" file
  container_core_certificate
  if [[ -s "$SERVICE_PKI_DIR/$name.p12" && -s "$SERVICE_PKI_DIR/$name-truststore.p12" ]]; then
    return
  fi
  mkdir -p "$dir"
  chmod 700 "$dir"
  rm -f "$SERVICE_PKI_DIR/$name.p12" "$SERVICE_PKI_DIR/$name-truststore.p12"
  (
    umask 077
    for file in service_keystore_password service_truststore_password; do
      random_secret > "$dir/$file"
      chmod 600 "$dir/$file"
    done
  )
  issue_service_certificate "$name" "$identity" clientAuth "$dir/service_keystore_password"
  create_truststore "$name-truststore" "$dir/service_truststore_password"
  chmod 600 "$SERVICE_PKI_DIR/$name"*.p12
  pass "read plane service identity $identity issued (client certificate from the service CA)"
}

pg_service_identity() {
  read_plane_service_identity read-plane-postgresql "$PG_READ_PLANE_IDENTITY" "$PG_READ_PLANE_SECRETS_DIR"
}

# The core's policy for the PostgreSQL instance: the cluster partition, the covered databases and schemas,
# named exactly; point-in-time per entry; the source identity pinned to this lab cluster and these
# databases' lifetimes.
postgresql_connector_policy() {
  local databases="" schemas="" x
  for x in $(pg_setting databases | tr ',' ' '); do databases+="${databases:+, }\"database:$x\""; done
  for x in $(pg_setting schemas | tr ',' ' '); do schemas+="${schemas:+, }\"schema:$x\""; done
  cat <<EOF
          - id: $PG_INSTANCE
            source: $PG_SOURCE
            connector-type: postgresql
            modes: [FULL]
            grants:
              - partitions: [cluster]
                object-types: [$PG_CLUSTER_OBJECTS]
                relationship-types: [$PG_CLUSTER_RELATIONSHIPS]
              - partitions: [$databases]
                object-types: [$PG_DATABASE_OBJECTS]
                relationship-types: [$PG_DATABASE_RELATIONSHIPS]
              - partitions: [$schemas]
                object-types: [$PG_SCHEMA_OBJECTS]
                relationship-types: [$PG_SCHEMA_RELATIONSHIPS]
            consistency: [POINT_IN_TIME]
            capabilities: [FULL_DISCOVERY, POINT_IN_TIME_READ]
            source-identity: "${1:-$(pg_setting source-identity)}"
EOF
}

write_postgresql_configuration() { # [pinned source identity]
  mkdir -p "$READ_PLANE_WORK_DIR"
  cat > "$READ_PLANE_WORK_DIR/core-ingest.yml" <<EOF
identivyr:
  observation-ingest:
    clients:
      - identity: "$PG_READ_PLANE_IDENTITY"
        connector-instances:
$(postgresql_connector_policy "${1:-}")
EOF
}

write_postgresql_read_plane() { # schemas [host]
  # The read plane's configuration, with the container's paths: no secrets (the store passwords and the
  # target's client key are files in its credential directory, mounted read-only).
  mkdir -p "$PG_READ_PLANE_WORK_DIR"
  cat > "$PG_READ_PLANE_WORK_DIR/read-plane.properties" <<EOF
connector.instance=$PG_INSTANCE
connector.type=postgresql
connector.source=$PG_SOURCE
connector.setting.host=${2:-$(pg_setting host)}
connector.setting.user=idv_discovery
connector.setting.ca-file=/etc/identivyr/target-ca.pem
connector.setting.databases=$(pg_setting databases)
connector.setting.schemas=$1
connector.setting.system-identifier=$(pg_setting system-identifier)
core.endpoint=https://host.docker.internal:$INGEST_PORT
core.identity=$CORE_IDENTITY
tls.keystore=/etc/identivyr/service.p12
tls.truststore=/etc/identivyr/service-truststore.p12
delivery.batch-size=200
EOF
}

# Where the core's ingest listener binds, and the address host.docker.internal resolves to in the
# read-plane container. Local runs: loopback and Docker Desktop's host gateway. CI (Linux, no Docker
# Desktop): the lab network's gateway address, which only that network's containers and the host reach.
ingest_bind() { # target network
  if [[ "${IDV_LAB_INGEST_BIND:-loopback}" == gateway ]]; then
    docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$1"
  else
    echo 127.0.0.1
  fi
}

ingest_host_mapping() { # target network
  if [[ "${IDV_LAB_INGEST_BIND:-loopback}" == gateway ]]; then ingest_bind "$1"; else echo host-gateway; fi
}

# One discovery by a read-plane container on a target's network; returns its exit status.
read_plane_container_once() { # output-file network service-name properties target-ca secrets-dir
  local status=0 mount=() network="$2" name="$3"
  mount+=(--mount "type=bind,source=$(native_path "$(read_plane_jar)"),target=/opt/identivyr/read-plane.jar,readonly")
  mount+=(--mount "type=bind,source=$(native_path "$4"),target=/etc/identivyr/read-plane.properties,readonly")
  mount+=(--mount "type=bind,source=$(native_path "$SERVICE_PKI_DIR/$name.p12"),target=/etc/identivyr/service.p12,readonly")
  mount+=(--mount "type=bind,source=$(native_path "$SERVICE_PKI_DIR/$name-truststore.p12"),target=/etc/identivyr/service-truststore.p12,readonly")
  mount+=(--mount "type=bind,source=$(native_path "$5"),target=/etc/identivyr/target-ca.pem,readonly")
  mount+=(--mount "type=bind,source=$(native_path "$6"),target=/run/secrets/identivyr-read-plane,readonly")
  MSYS_NO_PATHCONV=1 docker run --rm --network "$network" --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    --memory 384m --memory-swap 384m --cpus 1 --pids-limit 256 \
    --add-host "host.docker.internal:$(ingest_host_mapping "$network")" "${mount[@]}" \
    -e IDENTIVYR_READ_PLANE_CONFIG=/etc/identivyr/read-plane.properties -e IDENTIVYR_READ_PLANE_SECRETS_DIR=/tmp/credentials \
    --entrypoint sh "$(read_plane_image)" -c "$STAGE_CREDENTIALS"' && exec java -XX:-UsePerfData -XX:MaxRAMPercentage=60 -jar /opt/identivyr/read-plane.jar discover' \
    >"$1" 2>&1 || status=$?
  sed 's/^/     /' "$1"
  cat "$1" >> "$RP_LOGS"
  return "$status"
}

pg_discover_once() { # output-file
  read_plane_container_once "$1" "$(pg_setting network)" read-plane-postgresql "$PG_READ_PLANE_WORK_DIR/read-plane.properties" \
    "$(pg_setting ca-file)" "$PG_READ_PLANE_SECRETS_DIR"
}

pg_latest_run() {
  platform_sql "select run_id from identivyr.observation_run where source_system = '$PG_SOURCE' order by received_at desc limit 1"
}

pg_runs() {
  platform_sql "select count(*) from identivyr.observation_run where source_system = '$PG_SOURCE'"
}

store_dump() { # source file: the platform's current state of a source, for the comparison
  platform_sql "select json_build_object(
      'objects', coalesce((select json_agg(json_build_object('type', o.object_type, 'id', o.native_id, 'presence', o.presence,
                                                              'last_run', o.last_run_id, 'facts', v.facts))
                           from identivyr.source_object o
                           join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
                           where o.source_system = '$1'), '[]'::json),
      'relationships', coalesce((select json_agg(json_build_object('type', relationship_type, 'from', from_native_id,
                                                                    'to', to_native_id, 'presence', presence, 'last_run', last_run_id))
                                 from identivyr.source_relationship where source_system = '$1'), '[]'::json))" > "$2"
}

source_versions() { # source
  platform_sql "select count(*) from identivyr.source_object_version v join identivyr.source_object o using (object_id)
                where o.source_system = '$1'"
}

pg_store_dump() { # file
  store_dump "$PG_SOURCE" "$1"
}

pg_versions() {
  source_versions "$PG_SOURCE"
}

pg_not_observed() {
  platform_sql "select count(*) from identivyr.source_object where source_system = '$PG_SOURCE' and presence <> 'OBSERVED'"
}

cmd_postgresql_discover() {
  require_secrets
  pg_service_identity
  read_plane_jar >/dev/null
  build_read_plane_image
  "$POSTGRESQL_LAB" fixtures
  "$POSTGRESQL_LAB" identity
  "$POSTGRESQL_LAB" credential
  "$POSTGRESQL_LAB" denials
  local schemas identity rp_out dump entries databases_n schemas_n
  schemas="$(pg_setting schemas)"
  identity="$(pg_setting source-identity)"
  databases_n="$(tr ',' '\n' <<<"$(pg_setting databases)" | grep -c .)"
  schemas_n="$(tr ',' '\n' <<<"$schemas" | grep -c .)"
  entries=$((11 + 8 * databases_n + 9 * schemas_n))
  write_postgresql_configuration
  write_postgresql_read_plane "$schemas"
  rp_out="$(mktemp)"
  RP_LOGS="$(mktemp)"
  dump="$POSTGRESQL_WORK_DIR/store.json"
  INGEST_ADDRESS="$(ingest_bind "$(pg_setting network)")"
  start_core
  abort() { stop_core; tail -n 40 "$CORE_LOG" >&2; rm -f "$rp_out" "$RP_LOGS"; fail "$1"; }
  pass "core ready (ingest on $INGEST_ADDRESS:$INGEST_PORT); its policy for $PG_INSTANCE grants the cluster, $(pg_setting databases) and $schemas, pinned to $identity"

  # Run 1: everything is new.
  pg_discover_once "$rp_out" || abort "PostgreSQL discovery failed (exit $?)"
  local run1
  run1="$(pg_latest_run)"
  [[ "$(platform_sql "select status || ' ' || outcome || ' ' || coalesce(source_identity, '-') || ' ' || delivered_by || ' ' || (boundary_digest is not null)
                      from identivyr.observation_run where run_id = '$run1'")" == "PUBLISHED COMPLETE $identity $PG_READ_PLANE_IDENTITY true" ]] \
    || abort "run $run1 is not a published, complete run of $identity delivered by $PG_READ_PLANE_IDENTITY"
  pass "run $run1 published: COMPLETE, source identity $identity, delivered by $PG_READ_PLANE_IDENTITY (in-network container)"
  [[ "$(platform_sql "select count(*) || ' ' || count(*) filter (where status = 'COMPLETE' and consistency = 'POINT_IN_TIME')
                      from identivyr.observation_coverage where run_id = '$run1'")" == "$entries $entries" ]] \
    || abort "coverage of run $run1 is not $entries complete, point-in-time entries"
  pass "coverage: $entries entries (cluster, $databases_n databases, $schemas_n schemas), all complete and point-in-time (one snapshot per database)"
  pg_store_dump "$dump"
  "$(python_cmd)" "$(native_path "$REPOSITORY/infra/postgresql-lab/compare.py")" \
    "$(native_path "$POSTGRESQL_WORK_DIR/evaluation/evaluation.json")" "$(native_path "$dump")" | sed 's/^/     /'
  [[ "${PIPESTATUS[0]}" == "0" ]] || abort "the published observations differ from the evaluation manifest"
  pass "published observations match the independent evaluation manifest"
  local versions1
  versions1="$(pg_versions)"

  # Run 2: unchanged target. A new run, no new fact version, nothing marked absent.
  pg_discover_once "$rp_out" || abort "second PostgreSQL discovery failed (exit $?)"
  local run2
  run2="$(pg_latest_run)"
  [[ "$run2" != "$run1" && "$(pg_versions)" == "$versions1" ]] || abort "the unchanged target produced new fact versions"
  [[ "$(platform_sql "select count(*) from identivyr.source_object where source_system = '$PG_SOURCE' and (presence <> 'OBSERVED' or last_run_id <> '$run2')")" == "0" ]] \
    || abort "objects were not all observed again by run $run2"
  pass "second run $run2: unchanged facts added no version ($versions1 versions); every object observed again"
  local rotated
  if [[ "$(uname -s)" == Linux ]]; then # Elsewhere the container's address cannot be reached from the host.
    "$(python_cmd)" "$REPOSITORY/infra/postgresql-lab/rotation_sessions.py" "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$PROJECT-pg-target-1")" \
      || abort "the client certificate was not rotated, or the old one can still read"
  else
    "$POSTGRESQL_LAB" rotate || abort "the client certificate was not rotated"
  fi
  pg_discover_once "$rp_out" || abort "PostgreSQL discovery failed after the rotation (exit $?)"
  rotated="$(pg_latest_run)"
  [[ "$(pg_versions)" == "$versions1" ]] || abort "the rotation of the certificate added fact versions"
  "$POSTGRESQL_LAB" denials >/dev/null || abort "the target-side denials differ after the rotation"
  pass "run $rotated with the new certificate: the same facts; the same operations denied as before"
  projection_verify pg-discovered "$PG_SOURCE" "source health == SUCCEEDING" "source identityConfidence == CONFIRMED" \
    "limitation snapshot-per-database" "limitation cluster-partition-not-atomic-with-databases" \
    "objects applicability=CONTEMPORARY count >= 1" "objects applicability=UNKNOWN count == 0" \
    "objects applicability=NOT_OBSERVED_IN_COMPLETE_RUN count == 0" \
    "relationships snapshot=DIFFERENT_SCOPES_SAME_RUN applicability=UNCERTAIN findings~cross-consistency-scope count >= 1" \
    || abort "the projection of the PostgreSQL source does not match the lab's expectations"
  pass "projection: $PG_SOURCE SUCCEEDING, identity CONFIRMED; relationships across database snapshots UNCERTAIN (cross-consistency-scope)"

  # Run 3: a table dropped and recreated under the same name is a new object (new OID); the old one is not
  # observed in a complete run of its partition. Its links were read point-in-time too, so each link is
  # itself not observed in that complete run (a negative observation, stronger than a missing endpoint).
  local recreated table old new run3
  recreated="$("$POSTGRESQL_LAB" recreate-table)"
  read -r table old new <<<"$recreated"
  pg_discover_once "$rp_out" || abort "third PostgreSQL discovery failed (exit $?)"
  run3="$(pg_latest_run)"
  [[ "$(platform_sql "select presence || ' ' || presence_run_id from identivyr.source_object where source_system = '$PG_SOURCE'
                      and object_type = 'pg.relation' and native_id = '$old'")" == "NOT_OBSERVED_IN_COMPLETE_RUN $run3" ]] \
    || abort "the dropped table payments.$table ($old) was not marked not observed by run $run3"
  [[ "$(platform_sql "select presence || ' ' || first_run_id from identivyr.source_object where source_system = '$PG_SOURCE'
                      and object_type = 'pg.relation' and native_id = '$new'")" == "OBSERVED $run3" ]] \
    || abort "the recreated table payments.$table ($new) is not a new object of run $run3"
  [[ "$(platform_sql "select count(*) > 0 and count(*) filter (where applicability <> 'NOT_OBSERVED_IN_COMPLETE_RUN') = 0
                      from identivyr.source_relationship_applicability where source_system = '$PG_SOURCE'
                      and '$old' in (from_native_id, to_native_id)")" == "t" ]] \
    || abort "a relationship of the dropped table $old is not reported NOT_OBSERVED_IN_COMPLETE_RUN"
  pass "recreated payments.$table: OID $new is a new object; OID $old and each of its links not observed in complete run $run3"

  # Run 4: a database the identity can no longer connect to: its partitions fail, the run is PARTIAL, and
  # nothing of that database is concluded absent.
  local absent_before run4
  absent_before="$(pg_not_observed)"
  "$POSTGRESQL_LAB" access analytics off >/dev/null
  local status=0
  pg_discover_once "$rp_out" || status=$?
  "$POSTGRESQL_LAB" access analytics on >/dev/null
  run4="$(pg_latest_run)"
  [[ "$(platform_sql "select status || ' ' || outcome || ' ' || coalesce(source_identity, '-') from identivyr.observation_run where run_id = '$run4'")" \
      == "PUBLISHED PARTIAL $identity" ]] || abort "the run without access to analytics ($run4, exit $status) is not a published, partial run of $identity"
  [[ "$(platform_sql "select count(*) filter (where status = 'FAILED') || ' ' || count(*) filter (where status = 'FAILED' and partition not like '%analytics%')
                      from identivyr.observation_coverage where run_id = '$run4'")" == "17 0" ]] \
    || abort "run $run4 did not fail exactly the partitions of analytics"
  [[ "$(pg_not_observed)" == "$absent_before" ]] || abort "the partial run marked objects as not observed"
  pass "partial run $run4 (no CONNECT on analytics): its 17 entries FAILED, the rest complete; nothing marked not observed"
  projection_verify pg-partial "$PG_SOURCE" "source health == PARTIALLY_SUCCEEDING" "source latestPublished.runId == $run4" \
    "coverage latestResult=FAILED count == 17" \
    "objects coverage.latestResult=FAILED applicability=CONTEMPORARY count == 0" \
    "objects coverage.latestResult=FAILED applicability=NOT_OBSERVED_IN_COMPLETE_RUN count == 0" \
    "objects coverage.latestResult=FAILED applicability=UNCERTAIN findings~later-attempt-unsuccessful count >= 1" \
    || abort "the projection after the partial run does not match the lab's expectations"
  pass "projection: PARTIALLY_SUCCEEDING; analytics evidence from the earlier run UNCERTAIN (later-attempt-unsuccessful), never absent"

  # Run 5: a narrower boundary (one schema fewer) is another boundary: nothing is concluded about the
  # schema it no longer covers.
  local narrow run5
  narrow="$(tr ',' '\n' <<<"$schemas" | grep -v '^finance\.ledger$' | paste -sd, -)"
  absent_before="$(pg_not_observed)"
  write_postgresql_read_plane "$narrow"
  pg_discover_once "$rp_out" || abort "narrowed PostgreSQL discovery failed (exit $?)"
  run5="$(pg_latest_run)"
  [[ "$(platform_sql "select status || ' ' || outcome from identivyr.observation_run where run_id = '$run5'")" == "PUBLISHED COMPLETE" ]] \
    || abort "the narrowed run $run5 was not published"
  [[ "$(pg_not_observed)" == "$absent_before" ]] || abort "the narrowed run marked objects as not observed"
  pass "narrowed run $run5 (without schema finance.ledger) published; no object was marked not observed by it"

  # Refused: an unauthorized partition, before anything is read or stored.
  local runs_before
  runs_before="$(pg_runs)"
  write_postgresql_read_plane "$schemas,finance.restricted"
  status=0
  pg_discover_once "$rp_out" || status=$?
  [[ "$status" == "5" ]] && grep -q 'boundary-not-authorized' "$CORE_LOG" \
    || abort "a run requesting schema finance.restricted was not refused by the core (exit $status)"
  [[ "$(pg_runs)" == "$runs_before" ]] || abort "the refused run was recorded"
  pass "a run requesting the unauthorized partition schema:finance.restricted was refused by the core; nothing recorded"

  # Refused: the analytics database dropped and recreated (same name, new OID) is another database
  # lifetime: the source identity changes, and the core refuses to fold it into this inventory, both
  # against the pinned policy and, with the policy re-pinned, against the source's binding.
  local oids new_identity
  local recreate_mark
  recreate_mark="$(core_log_mark)"
  oids="$("$POSTGRESQL_LAB" recreate-database)"
  new_identity="$("$POSTGRESQL_LAB" facts | sed -n 's/^source-identity //p')"
  [[ "$new_identity" != "$identity" ]] || abort "recreating analytics did not change the source identity"
  write_postgresql_read_plane "$schemas"
  "$POSTGRESQL_LAB" identity >/dev/null
  status=0
  pg_discover_once "$rp_out" || status=$?
  [[ "$status" == "5" ]] && core_logged_since "$recreate_mark" 'rejected: 403 source-identity-mismatch' \
    && ! core_logged_since "$recreate_mark" 'run-in-progress' \
    || abort "a run of the recreated database was not refused against the pinned identity (exit $status)"
  # Refused at completion, that run is closed REJECTED (M1.4a, ADR-040 §7): the reported identity and the
  # expected one kept as evidence, nothing published, the source not blocked. The re-pinned policy below
  # is refused at run start (source binding) and opens nothing.
  [[ "$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$PG_SOURCE' and status = 'OPEN'")" == 0 \
     && "$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$PG_SOURCE' and status = 'REJECTED'
                         and close_reason = 'SOURCE_IDENTITY_MISMATCH' and claimed_source_identity = '$new_identity'
                         and expected_source_identity = '$identity' and source_identity is null")" == 1 ]] \
    || abort "the run refused at completion is not closed REJECTED (SOURCE_IDENTITY_MISMATCH) with its evidence"
  projection_verify pg-rejected "$PG_SOURCE" "source identityConfidence == CONFLICTS_WITH_CONFIGURATION" \
    "source latestAttempt.status == REJECTED" "source latestAttempt.closeReason == SOURCE_IDENTITY_MISMATCH" \
    "source latestAttempt.rejectionBasis == POLICY_PIN" "source latestPublished.runId == $run5" \
    "objects applicability=CONTEMPORARY count == 0" "objects findings~identity-in-question count >= 1" \
    || abort "the projection after the rejected run does not match the lab's expectations"
  stop_core
  cat "$CORE_LOG" >> "$RP_LOGS"
  rm -f "$CORE_LOG"
  write_postgresql_configuration "$new_identity"
  start_core
  status=0
  pg_discover_once "$rp_out" || status=$?
  [[ "$status" == "5" ]] && grep -q 'rejected: 403 source-identity-changed' "$CORE_LOG" && ! grep -q 'run-in-progress' "$CORE_LOG" \
    || abort "a run of the recreated database was not refused by the source binding (exit $status)"
  [[ "$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$PG_SOURCE' and status = 'PUBLISHED'
                      and source_identity is distinct from '$identity'")" == "0" ]] \
    || abort "a run with another source identity was published"
  pass "recreated analytics (OID ${oids% *} -> ${oids#* }): identity $new_identity refused (pinned policy: source-identity-mismatch;"
  pass "  re-pinned policy: source-identity-changed); the inventory stays bound to $identity"
  projection_verify pg-repinned "$PG_SOURCE" "source identityConfidence == CONFLICTS_WITH_CONFIGURATION" \
    "source identityFindings has configured-identity-differs-from-binding" "source boundIdentity == $identity" \
    "source latestAttempt.status == REJECTED" "objects applicability=CONTEMPORARY count == 0" \
    || abort "the projection after the re-pinned refusal does not match the lab's expectations"
  pass "projection: identity CONFLICTS_WITH_CONFIGURATION (the rejection's own basis), the re-pin differing from the binding;"
  pass "  no object CONTEMPORARY; the refused start under the re-pinned policy is not a run and changed nothing"

  # Refused, last: the target's certificate does not carry the name used (TLS identity verification).
  local wrong_mark
  wrong_mark="$(core_log_mark)"
  write_postgresql_read_plane "$schemas" idv-pg-wrongname
  status=0
  pg_discover_once "$rp_out" || status=$?
  # The read plane refuses the target's certificate for that name (health DOWN, pgjdbc's host name check);
  # the run fails without a source identity, and the core refuses it: at its start under the re-pinned
  # policy (source binding, source-identity-changed), or, with the policy pinned to the bound identity, at
  # its completion (source-identity-mismatch). Nothing is published.
  [[ "$status" == "5" ]] && grep -q 'health DOWN' "$rp_out" && grep -q 'Server name validation failed' "$rp_out" \
    && core_logged_since "$wrong_mark" 'rejected: 403 source-identity-(mismatch|changed)' \
    || abort "discovery through a name the certificate does not carry did not fail TLS (exit $status)"
  [[ "$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$PG_SOURCE' and status = 'PUBLISHED' and run_id <> all (array['$run1','$run2','$rotated','$run3','$run4','$run5']::uuid[])")" == "0" ]] \
    || abort "a run through the wrong name was published"
  pass "discovery through idv-pg-wrongname (not in the target's certificate) failed TLS verification; nothing published"

  stop_core
  cat "$CORE_LOG" >> "$RP_LOGS"
  rm -f "$CORE_LOG" "$rp_out"
  # Hygiene, over every core and read-plane log of this command: no store password, private key or canary
  # value; no canary value in the database.
  local name canary
  for name in "${SECRET_NAMES[@]}" "${SERVICE_SECRET_NAMES[@]}" read-plane-postgresql/service_keystore_password read-plane-postgresql/service_truststore_password; do
    if grep -qF -f "$SECRETS_DIR/$name" "$RP_LOGS"; then rm -f "$RP_LOGS"; fail "secret '$name' appears in a log"; fi
  done
  if grep -q 'PRIVATE KEY' "$RP_LOGS"; then rm -f "$RP_LOGS"; fail "a private key appears in a log"; fi
  for canary in $("$(python_cmd)" -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["never_observed"]["values"]))' \
      "$(native_path "$POSTGRESQL_WORK_DIR/evaluation/evaluation.json")"); do
    if grep -qF "$canary" "$RP_LOGS"; then rm -f "$RP_LOGS"; fail "a canary value appears in a log"; fi
    [[ "$(platform_sql "select count(*) from identivyr.object_observation where facts::text like '%$canary%'")" == "0" ]] \
      || fail "a canary value was stored"
  done
  pass "no store password, private key or canary value (row, function body, policy expression) in a log; none stored"
  rm -f "$RP_LOGS"
  echo "M1.3a discovery verified: PostgreSQL target -> in-network read plane (client certificate) -> mTLS -> core policy -> observations (project $PROJECT)."
}

cmd_postgresql_lifecycle() {
  cmd_bootstrap
  cmd_up
  cmd_migrate
  cmd_seed
  "$POSTGRESQL_LAB" bootstrap
  cmd_postgresql_discover
  "$POSTGRESQL_LAB" status
  "$POSTGRESQL_LAB" teardown
  cmd_teardown
  echo "PostgreSQL lab lifecycle completed (project $PROJECT)."
}

# --- M1.3b: Active Directory discovery against the Samba AD lab target (infra/active-directory-lab) -----
#
# Same container model as M1.3a (ADR-040 §5): one read-plane container on the DC's own network, with only
# this target's credential (the discovery identity's password) and the read plane's own Active Directory
# service identity mounted.

AD_LAB="$REPOSITORY/infra/active-directory-lab/ad-lab.sh"
AD_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/active-directory"
AD_SOURCE=corp-ad
AD_INSTANCE=corp-ad-dc1
AD_READ_PLANE_IDENTITY="spiffe://identivyr.lab/read-plane/active-directory"
AD_READ_PLANE_SECRETS_DIR="$SECRETS_DIR/read-plane-active-directory"
AD_READ_PLANE_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/read-plane-active-directory"
AD_OBJECTS="ad.user, ad.computer, ad.group, ad.organizational-unit"
AD_RELATIONSHIPS="ad.member-of, ad.primary-group"
# Small windows on purpose: the lab's largest group (every user) is then read in several range requests.
AD_MEMBER_RANGE=40
AD_PAGE_SIZE=50

ad_setting() { # name: from the connector settings the Active Directory lab wrote (no secrets)
  sed -n "s/^$1=//p" "$AD_WORK_DIR/connector.properties"
}

ad_service_identity() {
  read_plane_service_identity read-plane-active-directory "$AD_READ_PLANE_IDENTITY" "$AD_READ_PLANE_SECRETS_DIR"
}

# The core's policy for the domain: the covered subtree, named exactly; bracketed (or fuzzy, which claims
# nothing) per entry; the source identity pinned to this lab domain's SID.
active_directory_connector_policy() { # [pinned source identity]
  cat <<EOF
          - id: $AD_INSTANCE
            source: $AD_SOURCE
            connector-type: active-directory
            modes: [FULL]
            grants:
              - partitions: ["subtree:$(ad_setting base-dns)"]
                object-types: [$AD_OBJECTS]
                relationship-types: [$AD_RELATIONSHIPS]
            consistency: [BRACKETED]
            capabilities: [FULL_DISCOVERY, PAGINATION, CHANGE_BRACKETING]
            source-identity: "${1:-$(ad_setting source-identity)}"
EOF
}

write_active_directory_configuration() { # [pinned source identity]
  mkdir -p "$READ_PLANE_WORK_DIR"
  cat > "$READ_PLANE_WORK_DIR/core-ingest.yml" <<EOF
identivyr:
  observation-ingest:
    clients:
      - identity: "$AD_READ_PLANE_IDENTITY"
        connector-instances:
$(active_directory_connector_policy "${1:-}")
EOF
}

write_active_directory_read_plane() { # base-dns [host]
  mkdir -p "$AD_READ_PLANE_WORK_DIR"
  cat > "$AD_READ_PLANE_WORK_DIR/read-plane.properties" <<EOF
connector.instance=$AD_INSTANCE
connector.type=active-directory
connector.source=$AD_SOURCE
connector.setting.host=${2:-$(ad_setting host)}
connector.setting.user=$(ad_setting user)
connector.setting.ca-file=/etc/identivyr/target-ca.pem
connector.setting.base-dns=$1
connector.setting.domain-sid=$(ad_setting domain-sid)
connector.setting.member-range=$AD_MEMBER_RANGE
connector.setting.page-size=$AD_PAGE_SIZE
core.endpoint=https://host.docker.internal:$INGEST_PORT
core.identity=$CORE_IDENTITY
tls.keystore=/etc/identivyr/service.p12
tls.truststore=/etc/identivyr/service-truststore.p12
delivery.batch-size=200
EOF
}

ad_discover_once() { # output-file
  read_plane_container_once "$1" "$(ad_setting network)" read-plane-active-directory "$AD_READ_PLANE_WORK_DIR/read-plane.properties" \
    "$(ad_setting ca-file)" "$AD_READ_PLANE_SECRETS_DIR"
}

source_latest_run() { # source
  platform_sql "select run_id from identivyr.observation_run where source_system = '$1' order by received_at desc limit 1"
}

source_runs() { # source
  platform_sql "select count(*) from identivyr.observation_run where source_system = '$1'"
}

source_not_observed() { # source
  platform_sql "select count(*) from identivyr.source_object where source_system = '$1' and presence <> 'OBSERVED'"
}

ad_object_presence() { # sam: the presence of the object with that sAMAccountName
  platform_sql "select o.presence from identivyr.source_object o
                join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
                where o.source_system = '$AD_SOURCE' and v.facts ->> 'sam_account_name' = '$1'"
}

ad_object_id() { # sam
  platform_sql "select o.native_id from identivyr.source_object o
                join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
                where o.source_system = '$AD_SOURCE' and v.facts ->> 'sam_account_name' = '$1'"
}

ad_compare() { # label [--absent sam...]
  local label="$1" dump="$AD_WORK_DIR/store.json"
  shift
  store_dump "$AD_SOURCE" "$dump"
  "$(python_cmd)" "$(native_path "$REPOSITORY/infra/active-directory-lab/compare.py")" \
    "$(native_path "$AD_WORK_DIR/evaluation/evaluation.json")" "$(native_path "$dump")" "$@" | sed 's/^/     /'
  [[ "${PIPESTATUS[0]}" == 0 ]] || abort "$label: the published observations differ from the evaluation manifest"
}

ad_coverage() { # run: "status consistency" of its coverage entries, distinct
  platform_sql "select string_agg(distinct status || ' ' || consistency, ', ') from identivyr.observation_coverage where run_id = '$1'"
}

cmd_active_directory_discover() {
  require_secrets
  ad_service_identity
  read_plane_jar >/dev/null
  build_read_plane_image
  "$AD_LAB" fixtures
  "$AD_LAB" identity
  "$AD_LAB" credential
  "$AD_LAB" denials
  local base identity rp_out
  base="$(ad_setting base-dns)"
  identity="$(ad_setting source-identity)"
  write_active_directory_configuration
  write_active_directory_read_plane "$base"
  rp_out="$(mktemp)"
  RP_LOGS="$(mktemp)"
  INGEST_ADDRESS="$(ingest_bind "$(ad_setting network)")"
  start_core
  abort() { stop_core; tail -n 40 "$CORE_LOG" >&2; rm -f "$rp_out" "$RP_LOGS"; fail "$1"; }
  pass "core ready (ingest on $INGEST_ADDRESS:$INGEST_PORT); its policy for $AD_INSTANCE grants subtree:$base, pinned to domain $identity"

  # Run 1: everything is new.
  ad_discover_once "$rp_out" || abort "Active Directory discovery failed (exit $?)"
  local run1 version
  run1="$(source_latest_run "$AD_SOURCE")"
  [[ "$(platform_sql "select status || ' ' || outcome || ' ' || consistency || ' ' || coalesce(source_identity, '-') || ' ' || delivered_by
                      from identivyr.observation_run where run_id = '$run1'")" == "PUBLISHED COMPLETE BRACKETED $identity $AD_READ_PLANE_IDENTITY" ]] \
    || abort "run $run1 is not a published, complete, bracketed run of $identity delivered by $AD_READ_PLANE_IDENTITY"
  [[ "$(platform_sql "select count(*) from identivyr.observation_coverage where run_id = '$run1'")" == 6 ]] \
    && [[ "$(ad_coverage "$run1")" == "COMPLETE BRACKETED" ]] || abort "the coverage of run $run1 is not 6 complete, bracketed entries"
  version="$(platform_sql "select source_version from identivyr.observation_run where run_id = '$run1'")"
  [[ "$version" =~ ^invocation=[0-9a-f-]{36}\;usn=([0-9]+)-([0-9]+)$ && "${BASH_REMATCH[1]}" == "${BASH_REMATCH[2]}" ]] \
    || abort "run $run1 does not record an unmoved bracket on one DC invocation ($version)"
  pass "run $run1 published: COMPLETE and BRACKETED ($version), domain $identity, delivered by $AD_READ_PLANE_IDENTITY (in-network container)"
  ad_compare "run 1"
  pass "published observations match the independent evaluation manifest"

  # Run 2: unchanged directory, no new version.
  local versions run2
  versions="$(source_versions "$AD_SOURCE")"
  ad_discover_once "$rp_out" || abort "second Active Directory discovery failed (exit $?)"
  run2="$(source_latest_run "$AD_SOURCE")"
  [[ "$(source_versions "$AD_SOURCE")" == "$versions" ]] || abort "an unchanged directory added versions"
  [[ "$(platform_sql "select count(*) from identivyr.source_object where source_system = '$AD_SOURCE' and last_run_id <> '$run2' and presence = 'OBSERVED'")" == 0 ]] \
    || abort "objects not observed again by run $run2"
  pass "second run $run2: unchanged directory added no version ($versions versions); every object observed again"

  # The password is a fact of the directory, not one that is read: the rotation adds no version.
  local rotated
  "$AD_LAB" rotate || abort "the password was not rotated"
  ad_discover_once "$rp_out" || abort "Active Directory discovery failed after the rotation (exit $?)"
  rotated="$(source_latest_run "$AD_SOURCE")"
  [[ "$(source_versions "$AD_SOURCE")" == "$versions" ]] || abort "the rotation of the password added versions"
  "$AD_LAB" denials >/dev/null || abort "the target-side denials differ after the rotation"
  pass "run $rotated with the new password: the same facts; the same operations denied as before"

  # Incremental discovery: what a USN query of the read identity would see after a deletion (evidence for
  # ADR-040 §4: deferred). The user, its tombstone and the membership values its deletion removed are all
  # invisible: the tombstone is not readable without privilege, and the groups' uSNChanged does not move
  # when a member is deleted (the removed link is recorded only in the link value metadata), while a
  # direct removal of a member does move it.
  local victim usn changes victim_dn
  victim="$("$(python_cmd)" -c 'import json,sys; m=json.load(open(sys.argv[1]))["members"]; print(sorted(m["grp-all-staff"])[2])' \
    "$(native_path "$AD_WORK_DIR/evaluation/evaluation.json")")"
  usn="$("$AD_LAB" usn)"
  victim_dn="$("$AD_LAB" delete-user "$victim")"
  changes="$("$AD_LAB" reader-changes "$((usn + 1))")"
  grep -q '^deleted 0$' <<<"$changes" || abort "the read identity saw a deleted object"
  [[ "${changes,,}" != *"changed ${victim_dn,,}"* ]] || abort "the deleted user appeared among the changes"
  [[ "${changes,,}" != *"changed cn=grp-all-staff,"* ]] \
    || abort "grp-all-staff appeared among the changes: the membership removal is visible to a USN query (revisit ADR-040 §4)"
  pass "incremental evidence: after deleting $victim, a USN query of the read identity returns $(grep -c '^changed ' <<<"$changes" || true) changed object(s): no tombstone, and no group it belonged to (their uSNChanged did not move): deletions are invisible to it"

  # Run 3: the deletion, concluded from a complete, bracketed run only.
  local run3
  ad_discover_once "$rp_out" || abort "third Active Directory discovery failed (exit $?)"
  run3="$(source_latest_run "$AD_SOURCE")"
  [[ "$(ad_object_presence "$victim")" == NOT_OBSERVED_IN_COMPLETE_RUN ]] || abort "the deleted user $victim is not NOT_OBSERVED_IN_COMPLETE_RUN"
  [[ "$(platform_sql "select count(*) filter (where presence = 'OBSERVED') || ' ' || count(*) from identivyr.source_relationship
                      where source_system = '$AD_SOURCE' and from_native_id = '$(ad_object_id "$victim")'")" =~ ^0\ [1-9] ]] \
    || abort "a relationship of the deleted user $victim is still observed"
  ad_compare "run 3" --absent "$victim"
  pass "run $run3 (complete, bracketed): $victim and its memberships not observed in a complete run (absence, not proof of deletion)"
  projection_verify ad-deleted "$AD_SOURCE" "source health == SUCCEEDING" "source identityConfidence == CONFIRMED" \
    "limitation bracketed-is-not-atomic" "limitation incremental-deletions-invisible" \
    "objects nativeId=$(ad_object_id "$victim") applicability=NOT_OBSERVED_IN_COMPLETE_RUN evidence.negativeObservationRun=$run3 count == 1" \
    "relationships from.nativeId=$(ad_object_id "$victim") applicability=CONTEMPORARY count == 0" \
    "objects applicability=CONTEMPORARY count >= 1" \
    || abort "the projection after the deletion does not match the lab's expectations"
  pass "projection: $victim NOT_OBSERVED_IN_COMPLETE_RUN (negative-observation-not-proof-of-deletion), its links not current"

  # Run 4: concurrent change during the scan makes it fuzzy: published, but nothing is concluded from it.
  local victim2 run4 absent_before
  victim2="$("$(python_cmd)" -c 'import json,sys; m=json.load(open(sys.argv[1]))["members"]; print(sorted(m["grp-all-staff"])[3])' \
    "$(native_path "$AD_WORK_DIR/evaluation/evaluation.json")")"
  "$AD_LAB" delete-user "$victim2" >/dev/null
  absent_before="$(source_not_observed "$AD_SOURCE")"
  "$AD_LAB" churn 15
  ad_discover_once "$rp_out" || abort "fourth Active Directory discovery failed (exit $?)"
  run4="$(source_latest_run "$AD_SOURCE")"
  [[ "$(ad_coverage "$run4")" == "COMPLETE FUZZY" ]] || abort "run $run4 under concurrent change is not fuzzy ($(ad_coverage "$run4"))"
  ! grep -q 'usn=\([0-9]*\)-\1$' <<<"$(platform_sql "select source_version from identivyr.observation_run where run_id = '$run4'")" \
    || abort "run $run4 records an unmoved bracket"
  [[ "$(source_not_observed "$AD_SOURCE")" == "$absent_before" && "$(ad_object_presence "$victim2")" == OBSERVED ]] \
    || abort "the fuzzy run $run4 marked objects as not observed"
  [[ "$(platform_sql "select count(*) from identivyr.object_observation where run_id = '$run4' and not ('CONCURRENT_CHANGE_POSSIBLE' = any(uncertainties))")" == 0 ]] \
    || abort "an observation of the fuzzy run $run4 does not carry CONCURRENT_CHANGE_POSSIBLE"
  pass "run $run4 under concurrent change: FUZZY, every observation marked CONCURRENT_CHANGE_POSSIBLE; the user deleted before it ($victim2) not concluded absent"
  projection_verify ad-fuzzy "$AD_SOURCE" "source latestPublished.runId == $run4" \
    "objects applicability=CONTEMPORARY count == 0" "relationships applicability=CONTEMPORARY count == 0" \
    "objects applicability=UNCERTAIN findings~entry-fuzzy count >= 1" \
    "objects nativeId=$(ad_object_id "$victim2") presence=OBSERVED applicability=UNKNOWN count == 1" \
    || abort "the projection after the fuzzy run does not match the lab's expectations"
  pass "projection: nothing CONTEMPORARY after the fuzzy run; $victim2 (unseen by it) UNKNOWN, neither absent nor current"
  "$AD_LAB" churn-wait
  ad_discover_once "$rp_out" || abort "fifth Active Directory discovery failed (exit $?)"
  [[ "$(ad_object_presence "$victim2")" == NOT_OBSERVED_IN_COMPLETE_RUN ]] || abort "the quiet run after the fuzzy one did not conclude the absence of $victim2"
  ad_compare "run 5" --absent "$victim" "$victim2"
  pass "run $(source_latest_run "$AD_SOURCE") (quiet again, bracketed): $victim2 not observed in a complete run"
  projection_verify ad-quiet "$AD_SOURCE" \
    "objects nativeId=$(ad_object_id "$victim2") applicability=NOT_OBSERVED_IN_COMPLETE_RUN count == 1" \
    "objects applicability=CONTEMPORARY count >= 1" \
    || abort "the projection after the quiet run does not match the lab's expectations"

  # Refused: an unauthorized subtree, before anything is read or stored.
  local runs_before status
  runs_before="$(source_runs "$AD_SOURCE")"
  write_active_directory_read_plane "ou=outside,dc=lab,dc=identivyr,dc=test"
  status=0
  ad_discover_once "$rp_out" || status=$?
  [[ "$status" == "5" ]] && grep -q 'boundary-not-authorized' "$CORE_LOG" \
    || abort "a run requesting subtree ou=outside was not refused by the core (exit $status)"
  [[ "$(source_runs "$AD_SOURCE")" == "$runs_before" ]] || abort "the refused run was recorded"
  pass "a run requesting the unauthorized partition subtree:ou=outside,... was refused by the core; nothing recorded"

  # Another domain under the same name (re-provisioned: new domain SID) is another source instance.
  stop_core
  "$AD_LAB" reprovision
  "$AD_LAB" fixtures
  "$AD_LAB" identity
  "$AD_LAB" credential
  local new_identity
  new_identity="$(ad_setting source-identity)"
  [[ "$new_identity" != "$identity" ]] || abort "the re-provisioned domain kept its SID"
  write_active_directory_read_plane "$base"
  write_active_directory_configuration "$identity"
  # The network was created again too: beside other labs, it can have another subnet.
  INGEST_ADDRESS="$(ingest_bind "$(ad_setting network)")"
  start_core
  status=0
  ad_discover_once "$rp_out" || status=$?
  [[ "$status" == "5" ]] && grep -q 'rejected: 403 source-identity-mismatch' "$CORE_LOG" && ! grep -q 'run-in-progress' "$CORE_LOG" \
    || abort "a run of the re-provisioned domain was not refused by the pinned policy (exit $status)"
  # Refused at completion, that run is closed REJECTED (M1.4a, ADR-040 §7): the reported identity and the
  # expected one kept as evidence, nothing published, the source not blocked. The re-pinned policy below
  # is refused at run start (source binding) and opens nothing.
  [[ "$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$AD_SOURCE' and status = 'OPEN'")" == 0 \
     && "$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$AD_SOURCE' and status = 'REJECTED'
                         and close_reason = 'SOURCE_IDENTITY_MISMATCH' and claimed_source_identity = '$new_identity'
                         and expected_source_identity = '$identity' and source_identity is null")" == 1 ]] \
    || abort "the run refused at completion is not closed REJECTED (SOURCE_IDENTITY_MISMATCH) with its evidence"
  projection_verify ad-rejected "$AD_SOURCE" "source identityConfidence == CONFLICTS_WITH_CONFIGURATION" \
    "source latestAttempt.status == REJECTED" "source latestAttempt.rejectionBasis == POLICY_PIN" \
    "objects applicability=CONTEMPORARY count == 0" "objects findings~identity-in-question count >= 1" \
    || abort "the projection after the rejected run does not match the lab's expectations"
  cat "$CORE_LOG" >> "$RP_LOGS"
  stop_core
  write_active_directory_configuration "$new_identity"
  start_core
  status=0
  ad_discover_once "$rp_out" || status=$?
  [[ "$status" == "5" ]] && grep -q 'rejected: 403 source-identity-changed' "$CORE_LOG" && ! grep -q 'run-in-progress' "$CORE_LOG" \
    || abort "a run of the re-provisioned domain was not refused by the source binding (exit $status)"
  [[ "$(platform_sql "select count(distinct source_identity) from identivyr.observation_run where source_system = '$AD_SOURCE' and status = 'PUBLISHED'")" == 1 ]] \
    || abort "runs of two domains were published for $AD_SOURCE"
  pass "re-provisioned domain ($identity -> $new_identity): refused (pinned policy: source-identity-mismatch;"
  pass "  re-pinned policy: source-identity-changed); the inventory stays bound to $identity"
  projection_verify ad-repinned "$AD_SOURCE" "source identityConfidence == CONFLICTS_WITH_CONFIGURATION" \
    "source identityFindings has configured-identity-differs-from-binding" "source boundIdentity == $identity" \
    "objects applicability=CONTEMPORARY count == 0" \
    || abort "the projection after the re-pinned refusal does not match the lab's expectations"
  pass "projection: identity CONFLICTS_WITH_CONFIGURATION, re-pin differs from the binding; no object CONTEMPORARY"

  # Refused, last: the DC's certificate does not carry the name used (LDAPS host-name verification). The
  # read plane refuses the connection (health DOWN, AUTHENTICATION); the run fails without a source
  # identity and the core refuses it (here at its start: the policy is re-pinned, the source binding refuses;
  # with the policy pinned to the bound identity, at its completion, closing it REJECTED with
  # SOURCE_IDENTITY_ABSENT since M1.4a). Nothing is published.
  local mark published_before
  published_before="$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$AD_SOURCE' and status = 'PUBLISHED'")"
  mark="$(core_log_mark)"
  write_active_directory_read_plane "$base" idv-ad-wrongname
  status=0
  ad_discover_once "$rp_out" || status=$?
  [[ "$status" == "5" ]] && grep -q 'health DOWN (AUTHENTICATION)' "$rp_out" \
    && core_logged_since "$mark" 'rejected: 403 source-identity-(mismatch|changed)' \
    || abort "discovery through a name the certificate does not carry did not fail (exit $status)"
  [[ "$(platform_sql "select count(*) from identivyr.observation_run where source_system = '$AD_SOURCE' and status = 'PUBLISHED'")" == "$published_before" ]] \
    || abort "a run through the wrong name was published"
  pass "discovery through idv-ad-wrongname (not in the DC's certificate) failed TLS verification (health DOWN, AUTHENTICATION);"
  pass "  the run, without a source identity, refused by the core; nothing published"
  cat "$CORE_LOG" >> "$RP_LOGS"
  stop_core

  # Hygiene: no secret in any log, none stored.
  local name
  for name in read-plane-active-directory/active_directory_password read-plane-active-directory/service_keystore_password \
      read-plane-active-directory/service_truststore_password; do
    if grep -qF -f "$SECRETS_DIR/$name" "$RP_LOGS"; then rm -f "$RP_LOGS"; fail "secret '$name' appears in a log"; fi
  done
  if grep -q 'PRIVATE KEY' "$RP_LOGS"; then rm -f "$RP_LOGS"; fail "a private key appears in a log"; fi
  [[ "$(platform_sql "select count(*) from identivyr.source_object_version v join identivyr.source_object o using (object_id)
                      where o.source_system = '$AD_SOURCE' and v.facts::text ~* '(unicodePwd|supplementalCredentials|ntPwdHistory|description)'")" == 0 ]] \
    || fail "a credential or free-text attribute was stored"
  rm -f "$RP_LOGS" "$rp_out"
  pass "no password or private key in a log; no credential or free-text attribute stored"
}

# A main class of its own in the core's jar, with the core's configuration and runtime database role.
ad_membership_report() { # file [directory of classes that go before those of the jar]
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" \
    IDENTIVYR_DIRECTORY_MEMBERSHIP_REPORT="$(native_path "$1")" \
    java ${2:+"-Dloader.path=$2"} -Dloader.main=io.identivyr.app.core.access.DirectoryMembershipReport -cp "$(native_path "$(core_jar)")" \
    org.springframework.boot.loader.launch.PropertiesLauncher "--identivyr.directory-membership-report.source=$AD_SOURCE" \
    "--spring.config.additional-location=file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml")" >&2
}

# M2-13, gate 2: each fault of infra/m2-validation/faults.py, on a directory that was read completely. What is found is written to the
# fault's directory; whether it had to be found is decided there.
ad_membership_faults() { # directory
  local d
  for d in "$1"/*/; do
    d="${d%/}"
    if [[ "$(cat "$d/part")" == connector ]]; then
      IDV_FAULTY_READ_PLANE="$d/read-plane.jar" ad_discover_once "$rp_out" || [[ $? == 3 ]] || abort "$(cat "$d/name"): discovery failed"
      ad_membership_report "$d/report.json" || abort "$(cat "$d/name"): directory-membership-report failed"
    else
      ad_membership_report "$d/report.json" "$d/classes" || abort "$(cat "$d/name"): directory-membership-report failed"
    fi
    "$(python_cmd)" "$(native_path "$REPOSITORY/infra/active-directory-lab/membership_compare.py")" "$(native_path "$AD_WORK_DIR/membership/complete-dump.json")" \
      "$(native_path "$d/report.json")" --out "$(native_path "$d/compared.json")" >"$d/said" || true
    pass "fault in the $(cat "$d/part"), $(cat "$d/name"): $(tail -n 1 "$d/said" | cut -c1-120)"
  done
}

ad_membership_check() { # label coverage comparator-options...
  local label="$1" coverage="$2" work="$AD_WORK_DIR/membership" status=0 keep=()
  shift 2
  [[ -z "${IDV_AD_MEMBERSHIP_OUT:-}" ]] || keep=(--state "$label" --out "$IDV_AD_MEMBERSHIP_OUT/$label-compared.json")
  mkdir -p "$work"
  ad_discover_once "$rp_out" || status=$?
  # 3: published, but not complete.
  [[ "$status" == 0 || "$status" == 3 && "$coverage" == *PARTIAL* ]] || abort "$label: Active Directory discovery failed (exit $status)"
  [[ "$(ad_coverage "$(source_latest_run "$AD_SOURCE")")" == "$coverage" ]] \
    || abort "$label: the coverage is $(ad_coverage "$(source_latest_run "$AD_SOURCE")"), expected $coverage"
  "$AD_LAB" membership dump > "$work/$label-dump.json" || abort "$label: no dump of the target"
  ad_membership_report "$work/$label-report.json" || abort "$label: directory-membership-report failed"
  "$(python_cmd)" "$(native_path "$REPOSITORY/infra/active-directory-lab/membership_compare.py")" \
    "$(native_path "$work/$label-dump.json")" "$(native_path "$work/$label-report.json")" "$@" "${keep[@]}" | sed 's/^/     /'
  [[ "${PIPESTATUS[0]}" == 0 ]] || abort "$label: the answers do not agree with the domain controller"
  ad_inverse_check "$work" "$label" m28-everyone
  ad_inverse_check "$work" "$label" m28-over-primary --all
  pass "memberships, $label"
}

ad_inverse_check() { # work-directory label group comparator-options: who is a member of the group, compared with the dump of the target (M2-9)
  local id status=0
  id="$("$(python_cmd)" "$(native_path "$REPOSITORY/infra/active-directory-lab/inverse_compare.py")" id "$(native_path "$1/$2-dump.json")" "$3" | tr -d '\r')"
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" \
    IDENTIVYR_INVERSE_ACCESS_REPORT="$(native_path "$1/$2-$3.json")" \
    java -Dloader.main=io.identivyr.app.core.access.InverseAccessReport -cp "$(native_path "$(core_jar)")" \
    org.springframework.boot.loader.launch.PropertiesLauncher "--identivyr.inverse-access-report.source=$AD_SOURCE" \
    --identivyr.inverse-access-report.action=member --identivyr.inverse-access-report.resource-type=ad.group \
    "--identivyr.inverse-access-report.resource-id=$id" \
    "--spring.config.additional-location=file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml")" >&2 || abort "$2: inverse-access-report failed"
  "$(python_cmd)" "$(native_path "$REPOSITORY/infra/active-directory-lab/inverse_compare.py")" compare "$(native_path "$1/$2-dump.json")" "$3" \
    "$(native_path "$1/$2-$3.json")" ${4:+"$4"} | sed 's/^/     /' || status=$?
  [[ "$status" == 0 ]] || abort "$2: the members of $3 do not agree with the domain controller"
}

ad_problem() { # code records: the latest run reports the problem, in so many records (one for a subtree, one for an object)
  local found
  found="$(platform_sql "select count(*) from identivyr.observation_problem where run_id = '$(source_latest_run "$AD_SOURCE")' and code = '$1'")"
  [[ "$found" == "$2" ]] || abort "the run reports $1 in $found record(s), expected $2"
  pass "  reported: $1"
}

cmd_active_directory_membership() {
  cmd_bootstrap
  cmd_up
  cmd_migrate
  cmd_seed
  "$AD_LAB" bootstrap
  ad_service_identity
  build_read_plane_image
  "$AD_LAB" fixtures
  "$AD_LAB" membership fixtures
  # shellcheck disable=SC2086  # three numbers
  [[ -z "${IDV_AD_GENERATED:-}" ]] || "$AD_LAB" membership generated $IDV_AD_GENERATED
  "$AD_LAB" identity
  "$AD_LAB" credential
  local rp_out
  write_active_directory_configuration
  write_active_directory_read_plane "$(ad_setting base-dns)"
  rp_out="$(mktemp)"
  RP_LOGS="$(mktemp)"
  INGEST_ADDRESS="$(ingest_bind "$(ad_setting network)")"
  start_core
  abort() { stop_core; tail -n 40 "$CORE_LOG" >&2; rm -f "$rp_out" "$RP_LOGS"; fail "$1"; }
  ad_membership_check complete "COMPLETE BRACKETED" --decided
  [[ -z "${IDV_AD_FAULTS:-}" || -z "$(ls "$IDV_AD_FAULTS")" ]] || ad_membership_faults "$IDV_AD_FAULTS"
  "$AD_LAB" membership outside || abort "the target could not be changed"
  ad_membership_check group-outside-the-subtree "COMPLETE BRACKETED"
  "$AD_LAB" membership foreign || abort "the target could not be changed"
  ad_membership_check foreign-member "COMPLETE BRACKETED" --open m28-foreign
  "$AD_LAB" membership no-foreign || abort "the target could not be changed"
  "$AD_LAB" churn 15 || abort "the target could not be changed"
  ad_membership_check concurrent-change "COMPLETE FUZZY" --no-denial
  "$AD_LAB" churn-wait || abort "the target could not be changed"
  "$AD_LAB" membership hidden || abort "the target could not be changed"
  ad_membership_check unreadable-member-list "COMPLETE BRACKETED, PARTIAL BRACKETED" --no-denial --hidden m28-hidden
  ad_problem active-directory.unreadable.members 1
  "$AD_LAB" membership shown || abort "the target could not be changed"
  ad_membership_check readable-again "COMPLETE BRACKETED"
  "$AD_LAB" membership closed || abort "the target could not be changed"
  ad_membership_check unlistable-container "PARTIAL BRACKETED" --no-denial
  ad_problem active-directory.unreadable.children 1
  ad_problem active-directory.unreadable.primary-group 2
  stop_core
  rm -f "$rp_out" "$RP_LOGS"
  "$AD_LAB" teardown
  cmd_teardown
  echo "Active Directory membership comparison completed (project $PROJECT). Samba, not Windows."
}

cmd_active_directory_lifecycle() {
  cmd_bootstrap
  cmd_up
  cmd_migrate
  cmd_seed
  "$AD_LAB" bootstrap
  cmd_active_directory_discover
  "$AD_LAB" status
  "$AD_LAB" teardown
  cmd_teardown
  echo "Active Directory lab lifecycle completed (project $PROJECT)."
}

# --- M1.4c: the identity derivation over HR and Active Directory -------------------------------------
# One core holds the HR and the Active Directory discoveries; identity-report evaluates the identity
# derivation in one read-only snapshot with the core's runtime role and configuration, plus the identity
# rules below (a trusted binding: laboratory only, approved for the synthetic laboratory, ADR-043 §4).
IDENTITY_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/identity"
OBSERVATION_TABLES="observation_run observation_batch object_observation relationship_observation observation_coverage
observation_problem source_object source_object_version source_relationship"

write_identity_configuration() { # ad-source
  mkdir -p "$IDENTITY_WORK_DIR"
  cat > "$IDENTITY_WORK_DIR/core-identity.yml" <<EOF
identivyr:
  identity:
    authoritative-source: hr
    laboratory: true
    rules:
      - id: ad-employee-identifier
        enabled: true
        trusted: true
        source: $1
        principal-type: ad.user
        attributes: [employee_id, employee_number]
        authoritative-source: hr
        approval: "Technical Coordinator, M1.4c implementation authorization: synthetic laboratory only"
        approval-scope: synthetic-laboratory
EOF
  # The candidate-only variant: the same rule as a candidate rule, outside the laboratory flag.
  cat > "$IDENTITY_WORK_DIR/core-identity-candidate.yml" <<EOF
identivyr:
  identity:
    authoritative-source: hr
    laboratory: false
    rules:
      - id: ad-employee-identifier-candidate
        enabled: true
        trusted: false
        source: $1
        principal-type: ad.user
        attributes: [employee_id, employee_number]
        authoritative-source: hr
EOF
  # The no-rule variant: the authoritative source configured, the rule declared but not enabled.
  cat > "$IDENTITY_WORK_DIR/core-identity-no-rule.yml" <<EOF
identivyr:
  identity:
    authoritative-source: hr
    laboratory: true
    rules:
      - id: ad-employee-identifier
        enabled: false
        trusted: true
        source: $1
        principal-type: ad.user
        attributes: [employee_id, employee_number]
        authoritative-source: hr
        approval: "Technical Coordinator, M1.4c implementation authorization: synthetic laboratory only"
        approval-scope: synthetic-laboratory
EOF
}

observation_state() { # a digest of every observation and inventory table, rows and contents
  local table all=""
  for table in $OBSERVATION_TABLES; do
    all+="$table:$(platform_sql "select count(*) || ':' || coalesce(md5(string_agg(t::text, '|' order by t::text)), '-')
                                from identivyr.$table t");"
  done
  printf '%s' "$all"
}

identity_dataset_export() { # file: the published state of HR and the directory, as the identity evaluation reads it
  # The M1.5 inventory consumer contract is measured over this dataset by the opt-in
  # IdentityInventoryContractIT (real store, projection, identity service and authenticated API): per source,
  # its latest published run (connector, source identity, coverage entries) and every observed object (with
  # its current facts) and relationship. Synthetic laboratory data only; no secret is stored in these tables.
  local sources="'hr', '$AD_SOURCE'"
  platform_sql "select json_build_object('format', 'idv-inventory-dataset/1', 'sources', json_agg(s order by s->>'source'))
    from (select json_build_object(
        'source', r.source_system, 'connectorInstance', r.connector_instance, 'connectorType', r.connector_type,
        'sourceIdentity', r.source_identity,
        'coverage', (select json_agg(json_build_object('partition', c.partition, 'kind', c.kind, 'type', c.observed_type,
                                                       'status', c.status, 'consistency', c.consistency)
                                     order by c.partition, c.kind, c.observed_type)
                     from identivyr.observation_coverage c where c.run_id = r.run_id),
        'objects', coalesce((select json_agg(json_build_object('partition', o.partition, 'type', o.object_type,
                                                                'nativeId', o.native_id, 'facts', v.facts)
                                             order by o.object_type, o.native_id)
                             from identivyr.source_object o
                             join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
                             where o.source_system = r.source_system and o.presence = 'OBSERVED'), '[]'::json),
        'relationships', coalesce((select json_agg(json_build_object('partition', x.partition, 'type', x.relationship_type,
                                                                      'fromType', x.from_type, 'from', x.from_native_id,
                                                                      'toType', x.to_type, 'to', x.to_native_id)
                                                   order by x.relationship_type, x.from_native_id, x.to_native_id)
                                   from identivyr.source_relationship x
                                   where x.source_system = r.source_system and x.presence = 'OBSERVED'), '[]'::json)) as s
      from identivyr.observation_run r
      where r.source_system in ($sources) and r.status = 'PUBLISHED'
        and r.received_at = (select max(received_at) from identivyr.observation_run l
                             where l.source_system = r.source_system and l.status = 'PUBLISHED')) d" > "$1"
}

identity_report() { # label [extra configuration file]
  local label="$1" config="file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml")" status=0
  [[ -n "${2:-}" ]] && config+=",file:$(mixed_path "$2")"
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" \
    IDENTIVYR_IDENTITY_REPORT="$(native_path "$IDENTITY_WORK_DIR/$label.json")" \
    java -jar "$(native_path "$(core_jar)")" identity-report "--spring.config.additional-location=$config" >&2 || status=$?
  return "$status"
}

projection_report() { # label
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" \
    IDENTIVYR_PROJECTION_REPORT="$(native_path "$IDENTITY_WORK_DIR/$1.json")" \
    java -jar "$(native_path "$(core_jar)")" projection-report \
    "--spring.config.additional-location=file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml")" >&2
}

identity_comparison() { # identity-label projection-label output-label [--adversarial]: the comparator's exit status
  "$(python_cmd)" "$(native_path "$REPOSITORY/infra/active-directory-lab/identity_evaluation.py")" \
    "$(native_path "$IDENTITY_WORK_DIR/$1.json")" "$(native_path "$IDENTITY_WORK_DIR/$2.json")" \
    "$(native_path "$AD_WORK_DIR/evaluation/evaluation.json")" "$(native_path "$DATASET_DIR")" --ad-source "$AD_SOURCE" \
    --hr-source hr --output "$(native_path "$IDENTITY_WORK_DIR/$3.json")" "${@:4}" | sed 's/^/     /'
  return "${PIPESTATUS[0]}"
}

identity_field() { # label python-expression over r (the report)
  "$(python_cmd)" -c 'import json,sys; r=json.load(open(sys.argv[1], encoding="utf-8")); print(eval(sys.argv[2]))' \
    "$(native_path "$IDENTITY_WORK_DIR/$1.json")" "$2"
}

cmd_identity_discover() {
  require_secrets
  cmd_service_pki
  cmd_hr_export
  ad_service_identity
  read_plane_jar >/dev/null
  build_read_plane_image
  "$AD_LAB" fixtures
  "$AD_LAB" identity
  "$AD_LAB" credential
  local base rp_out
  base="$(ad_setting base-dns)"
  write_discovery_configuration
  write_active_directory_read_plane "$base"
  # Both read planes deliver to one core: HR (the authoritative identity source) and the AD domain.
  cat > "$READ_PLANE_WORK_DIR/core-ingest.yml" <<EOF
identivyr:
  observation-ingest:
    clients:
      - identity: "$READ_PLANE_IDENTITY"
        connector-instances:
$(hr_connector_policy)
      - identity: "$AD_READ_PLANE_IDENTITY"
        connector-instances:
$(active_directory_connector_policy)
EOF
  write_identity_configuration "$AD_SOURCE"
  rp_out="$(mktemp)"
  RP_LOGS="$(mktemp)"
  # The HR read plane is a process of this machine and delivers to 127.0.0.1; the directory's is a container
  # and delivers to ingest_bind's address. Where the two differ (Linux), the core is started once for each.
  INGEST_ADDRESS=127.0.0.1
  start_core
  abort() { stop_core; tail -n 40 "$CORE_LOG" >&2; cat "$rp_out" >&2; rm -f "$rp_out" "$RP_LOGS"; fail "$1"; }
  pass "core ready (ingest on $INGEST_ADDRESS:$INGEST_PORT): HR and Active Directory clients"
  run_read_plane_discovery >"$rp_out" 2>&1 || abort "HR discovery failed (exit $?)"
  [[ "$(platform_sql "select status from identivyr.observation_run where run_id = '$(source_latest_run hr)'")" == PUBLISHED ]] \
    || abort "the HR run was not published"
  local directory_address
  directory_address="$(ingest_bind "$(ad_setting network)")"
  if [[ "$directory_address" != "$INGEST_ADDRESS" ]]; then
    stop_core
    INGEST_ADDRESS="$directory_address"
    start_core
    pass "core restarted (ingest on $INGEST_ADDRESS:$INGEST_PORT) for the directory's read plane"
  fi
  ad_discover_once "$rp_out" || abort "Active Directory discovery failed (exit $?)"
  [[ "$(platform_sql "select status || ' ' || outcome from identivyr.observation_run where run_id = '$(source_latest_run "$AD_SOURCE")'")" \
     == "PUBLISHED COMPLETE" ]] || abort "the Active Directory run was not published complete"
  ad_compare "identity fixtures"
  stop_core
  rm -f "$rp_out" "$RP_LOGS"
  pass "HR and Active Directory published; the directory, identity fixtures included, matches its evaluation manifest"

  # The identity derivation: read-only, reproducible, and never manufacturing identities without HR.
  local before
  before="$(observation_state)"
  identity_report baseline "$IDENTITY_WORK_DIR/core-identity.yml" || fail "identity-report failed"
  identity_report repeat "$IDENTITY_WORK_DIR/core-identity.yml" || fail "identity-report failed (repeat)"
  identity_report candidate-only "$IDENTITY_WORK_DIR/core-identity-candidate.yml" || fail "identity-report failed (candidate only)"
  identity_report no-rule "$IDENTITY_WORK_DIR/core-identity-no-rule.yml" || fail "identity-report failed (no rule enabled)"
  identity_report classification-only || fail "identity-report failed (classification only)"
  [[ "$(observation_state)" == "$before" ]] || fail "an identity evaluation changed the observation or inventory tables"
  pass "five identity evaluations changed no observation or inventory table"
  [[ "$(identity_field baseline 'r["semanticDigest"]')" == "$(identity_field repeat 'r["semanticDigest"]')" ]] \
    || fail "two evaluations of unchanged evidence differ semantically"
  pass "unchanged evidence, same semantic outcome ($(identity_field baseline 'r["semanticDigest"][:16]')...)"
  [[ "$(identity_field classification-only 'len(r["identities"])')" == 0 \
     && "$(identity_field classification-only 'r["authoritativeSource"]["configured"]')" == False ]] \
    || fail "the classification-only evaluation manufactured identities"
  pass "classification only: no identity manufactured without an authoritative source"
  local outcomes='__import__("collections").Counter(p["association"]["outcome"] for p in r["principals"] if p["ref"]["type"] == "ad.user")'
  [[ "$(identity_field candidate-only "$outcomes"'["CONFIRMED"]')" == 0 \
     && "$(identity_field candidate-only 'r["summary"]["definitiveCurrentAssociations"]')" == 0 \
     && "$(identity_field candidate-only "$outcomes"'["CANDIDATE"]')" -gt 0 \
     && "$(identity_field candidate-only 'len(r["identities"])')" == "$(identity_field baseline 'len(r["identities"])')" ]] \
    || fail "the candidate-only evaluation confirmed an association or produced no candidate"
  pass "candidate rule only: $(identity_field candidate-only "$outcomes"'["CANDIDATE"]') candidates, no confirmed or definitive association"
  [[ "$(identity_field no-rule "sum(v for k, v in $outcomes.items() if k != \"UNSUPPORTED\")")" == 0 \
     && "$(identity_field no-rule 'all("no-rule-enabled" in p["association"]["reasons"] for p in r["principals"] if p["ref"]["type"] == "ad.user")')" == True \
     && "$(identity_field no-rule 'sum(len(i["associations"]) for i in r["identities"])')" == 0 \
     && "$(identity_field no-rule 'len(r["identities"])')" == "$(identity_field baseline 'len(r["identities"])')" ]] \
    || fail "the evaluation with the rule declared but not enabled associated a principal"
  pass "rule declared, not enabled: every directory user UNSUPPORTED (no-rule-enabled), no association"
  projection_report projection || fail "projection-report failed"
  identity_comparison baseline projection ground-truth-comparison || fail "the identity evaluation has defects (see above)"
  pass "ground truth: the expected population reconciles; no false definitive association, no confirmed seeded ambiguity, every seeded case as expected"
  identity_dataset_export "$IDENTITY_WORK_DIR/inventory-dataset.json"
  [[ "$("$(python_cmd)" -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); print(sorted(s["source"] for s in d["sources"]))' \
        "$(native_path "$IDENTITY_WORK_DIR/inventory-dataset.json")")" == "['$AD_SOURCE', 'hr']" ]] \
    || fail "the inventory dataset export does not hold both sources"
  pass "published HR and directory state exported for the inventory contract measurement (inventory-dataset.json)"
}

cmd_identity_adversarial() {
  # The separate adversarial validation (C-61): after identity-discover, in the same lab.
  require_secrets
  [[ -s "$IDENTITY_WORK_DIR/ground-truth-comparison.json" ]] || fail "no baseline identity comparison: run identity-discover first"
  "$AD_LAB" adversarial
  local rp_out status=0
  rp_out="$(mktemp)"
  RP_LOGS="$(mktemp)"
  INGEST_ADDRESS="$(ingest_bind "$(ad_setting network)")"
  start_core
  abort() { stop_core; tail -n 40 "$CORE_LOG" >&2; cat "$rp_out" >&2; rm -f "$rp_out" "$RP_LOGS"; fail "$1"; }
  ad_discover_once "$rp_out" || abort "Active Directory discovery failed (exit $?)"
  [[ "$(platform_sql "select status || ' ' || outcome from identivyr.observation_run where run_id = '$(source_latest_run "$AD_SOURCE")'")" \
     == "PUBLISHED COMPLETE" ]] || abort "the Active Directory run was not published complete"
  stop_core
  rm -f "$rp_out" "$RP_LOGS"
  pass "adversarial account discovered (Active Directory published complete)"
  identity_report adversarial "$IDENTITY_WORK_DIR/core-identity.yml" || fail "identity-report failed (adversarial)"
  projection_report adversarial-projection || fail "projection-report failed (adversarial)"
  identity_comparison adversarial adversarial-projection adversarial-comparison --adversarial || status=$?
  [[ "$status" == 1 ]] || fail "the adversarial comparison exited $status: it must report the spoof (exit 1)"
  "$(python_cmd)" "$(native_path "$REPOSITORY/infra/active-directory-lab/identity_adversarial.py")" \
    "$(native_path "$IDENTITY_WORK_DIR/adversarial-comparison.json")" "$(native_path "$AD_WORK_DIR/evaluation/evaluation.json")" \
    | sed 's/^/     /'
  [[ "${PIPESTATUS[0]}" == 0 ]] || fail "the adversarial validation did not report exactly the expected findings"
  pass "adversarial: the unique spoof is confirmed under the trust model, and the comparison reports it as a false definitive association"
}

cmd_identity_lifecycle() {
  cmd_bootstrap
  cmd_up
  cmd_migrate
  cmd_seed
  "$AD_LAB" bootstrap
  cmd_identity_discover
  cmd_identity_adversarial
  "$AD_LAB" status
  "$AD_LAB" teardown
  cmd_teardown
  echo "Identity lab lifecycle completed (project $PROJECT)."
}

# --- M3-B: the governance findings over HR, Active Directory and Kubernetes ---------------------------
GOVERNANCE_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/governance"
GOVERNANCE_SCENARIO_DIR="$GOVERNANCE_WORK_DIR/scenario"

governance_evaluate() { # label [declarations file] [core argument...]: the command's exit status
  local label="$1" declarations="${2:-$GOVERNANCE_SCENARIO_DIR/declarations.json}" status=0
  local config="file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml"),file:$(mixed_path "$IDENTITY_WORK_DIR/core-identity.yml")"
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" \
    IDENTIVYR_GOVERNANCE_DECLARATIONS="$(native_path "$declarations")" \
    java -jar "$(native_path "$(core_jar)")" governance-evaluate "--spring.config.additional-location=$config" "${@:3}" \
    >"$GOVERNANCE_WORK_DIR/$label.log" 2>&1 || status=$?
  sed 's/^/     /' "$GOVERNANCE_WORK_DIR/$label.log"
  return "$status"
}

governance_check() { # label [governance_check.py option...]
  platform_sql "select json_build_object(
      'evaluation', (select json_build_object('sequence', evaluation_sequence, 'document', document::json)
                     from identivyr.governance_evaluation order by evaluation_sequence desc limit 1),
      'findings', coalesce((select json_agg(json_build_object('rule', f.rule, 'source', f.object_source, 'type', f.object_type, 'object', f.object_id,
          'namespace', v.facts->>'namespace',
          'name', case when f.rule = 'G05' then f.object_id else coalesce(v.facts->>'sam_account_name', v.facts->>'name') end,
          'open', f.open, 'change', f.change, 'sequence', f.evaluation_sequence, 'key', f.finding_key,
          'proof_run', coalesce(f.document::json #>> '{coverage,0,runId}', f.document::json #>> '{evidence,0,observed,runId}')))
        from identivyr.governance_finding f
        left join identivyr.source_object o on o.source_system = f.object_source and o.object_type = f.object_type and o.native_id = f.object_id
        left join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version), '[]'::json))" \
    > "$GOVERNANCE_WORK_DIR/$1.json"
  "$(python_cmd)" "$(native_path "$HERE/governance_check.py")" "$(native_path "$GOVERNANCE_WORK_DIR/evaluation/evaluation.json")" \
    "$(native_path "$GOVERNANCE_WORK_DIR/$1.json")" "$@" | sed 's/^/     /'
  return "${PIPESTATUS[0]}"
}

governance_api() { # label: the API of a core of its own shows the state that governance_check has just read
  stop_core
  IDENTIVYR_CORE_SECRETS_DIR="$(native_path "$SECRETS_DIR/core-runtime")" IDENTIVYR_CORE_PORT="$CORE_PORT" \
    IDENTIVYR_PLATFORM_DB_PORT="$PLATFORM_DB_PORT" \
    "$(python_cmd)" "$(native_path "$HERE/governance_api.py")" "$CORE_PORT" "$(native_path "$GOVERNANCE_WORK_DIR/$1.json")" \
    "$(native_path "$GOVERNANCE_WORK_DIR/api-$1")" -- java -jar "$(native_path "$(core_jar)")" \
    "--spring.config.additional-location=file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml")" | sed 's/^/     /'
  return "${PIPESTATUS[0]}"
}

governance_periodic() { # hr-properties: three cycles of periodic.py (M3-D), with one real change after each of the first two
  local work="$GOVERNANCE_WORK_DIR/periodic" plan="$GOVERNANCE_WORK_DIR/periodic.json" status=0 pid done
  rm -rf "$work"
  # The directory's discovery ends with an error in every cycle: its evidence gets older, and nothing else happens.
  "$(python_cmd)" - "$plan" "$work" "$(native_path "$1")" "$(native_path "$READ_PLANE_WORK_DIR/read-plane.properties")" \
    "$(native_path "$READ_PLANE_SECRETS_DIR")" "$(native_path "$(read_plane_jar)")" "$(native_path "$(core_jar)")" \
    "$(native_path "$SECRETS_DIR/core-runtime")" "$PLATFORM_DB_PORT" "$(native_path "$GOVERNANCE_SCENARIO_DIR/declarations.json")" \
    "file:$(mixed_path "$READ_PLANE_WORK_DIR/core-ingest.yml"),file:$(mixed_path "$IDENTITY_WORK_DIR/core-identity.yml")" \
    "$AD_SOURCE" "$K8S_SOURCE" <<'EOF'
import json, sys
plan, work, hr, k8s, secrets, read_plane, core, core_secrets, port, declarations, config, ad_source, k8s_source = sys.argv[1:]
def discover(properties):
    return ["env", f"IDENTIVYR_READ_PLANE_CONFIG={properties}", f"IDENTIVYR_READ_PLANE_SECRETS_DIR={secrets}", "java", "-jar", read_plane, "discover"]
json.dump({"schema": "idv-periodic/1", "interval_seconds": 60, "settle_seconds": 30, "timeout_seconds": 300, "work": work,
           "sources": [{"name": "hr", "discover": discover(hr)}, {"name": ad_source, "discover": ["false"]},
                       {"name": k8s_source, "discover": discover(k8s)}],
           "evaluate": ["env", f"IDENTIVYR_CORE_SECRETS_DIR={core_secrets}", f"IDENTIVYR_PLATFORM_DB_PORT={port}",
                        f"IDENTIVYR_GOVERNANCE_DECLARATIONS={declarations}", "java", "-jar", core, "governance-evaluate",
                        f"--spring.config.additional-location={config}"]}, open(plan, "w"))
EOF
  "$(python_cmd)" "$(native_path "$HERE/periodic.py")" "$plan" --cycles 3 >/dev/null &
  pid=$!
  until grep -q cycle-started "$work/journal.jsonl" 2>/dev/null; do kill -0 "$pid" 2>/dev/null || return 1; sleep 0.2; done
  "$(python_cmd)" "$(native_path "$HERE/periodic.py")" "$plan" --cycles 1 >/dev/null || status=$?
  [[ "$status" == 1 ]] && grep -q another-cycle-is-running "$work/journal.jsonl" || { kill "$pid"; return 1; }
  for done in 1 2; do
    until [[ "$(grep -c '"event": "evaluation"' "$work/journal.jsonl")" == "$done" ]]; do kill -0 "$pid" 2>/dev/null || return 1; sleep 0.5; done
    "$KUBERNETES_LAB" apply-bindings "$([[ "$done" == 1 ]] && echo "$GOVERNANCE_SCENARIO_DIR/drift.json" || echo "$GOVERNANCE_SCENARIO_DIR/correction.json")" \
      || { kill "$pid"; return 1; }
  done
  status=0
  wait "$pid" || status=$?
  sed 's/^/     /' "$work/journal.jsonl"
  return "$status"
}

scenario_value() { # file python-expression over d
  "$(python_cmd)" -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); print(eval(sys.argv[2]))' "$(native_path "$1")" "$2"
}

run_status() { # source: status and outcome of its last run
  platform_sql "select status || ' ' || outcome from identivyr.observation_run where run_id = '$(source_latest_run "$1")'"
}

cmd_governance_discover() {
  require_secrets
  cmd_service_pki
  cmd_hr_export
  ad_service_identity
  read_plane_jar >/dev/null
  build_read_plane_image
  "$AD_LAB" fixtures
  "$AD_LAB" identity
  "$AD_LAB" credential
  "$KUBERNETES_LAB" fixtures
  "$KUBERNETES_LAB" identity
  "$KUBERNETES_LAB" token >/dev/null
  mkdir -p "$GOVERNANCE_WORK_DIR"
  "$(python_cmd)" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" export-governance-lab "$(native_path "$DATASET_DIR")" \
    --output "$(native_path "$GOVERNANCE_SCENARIO_DIR")" --evaluation "$(native_path "$GOVERNANCE_WORK_DIR/evaluation")" \
    --directory-source "$AD_SOURCE" --cluster-source "$K8S_SOURCE" --force
  write_active_directory_read_plane "$(ad_setting base-dns)"
  write_identity_configuration "$AD_SOURCE"
  write_discovery_configuration
  cat > "$READ_PLANE_WORK_DIR/core-ingest.yml" <<EOF
identivyr:
  observation-ingest:
    clients:
      - identity: "$READ_PLANE_IDENTITY"
        connector-instances:
$(hr_connector_policy)
$(kubernetes_connector_policy)
      - identity: "$AD_READ_PLANE_IDENTITY"
        connector-instances:
$(active_directory_connector_policy)
EOF
  local rp_out drift="$GOVERNANCE_SCENARIO_DIR/drift.json" status=0 before
  rp_out="$(mktemp)"
  RP_LOGS="$(mktemp)"
  abort() { stop_core; tail -n 40 "$CORE_LOG" >&2; cat "$rp_out" >&2; rm -f "$rp_out" "$RP_LOGS"; fail "$1"; }
  # The HR and Kubernetes read planes are processes of this machine and deliver to 127.0.0.1; the directory's is a
  # container and delivers to ingest_bind's address. Where the two differ (Linux), the core is started again.
  core_on() { # address
    [[ -z "$CORE_PID" || "$INGEST_ADDRESS" != "$1" ]] || return 0
    stop_core
    INGEST_ADDRESS="$1"
    start_core
  }
  discover_directory() {
    core_on "$(ingest_bind "$(ad_setting network)")"
    ad_discover_once "$rp_out" || abort "Active Directory discovery failed (exit $?)"
    [[ "$(run_status "$AD_SOURCE")" == "PUBLISHED COMPLETE" ]] || abort "the Active Directory run was not published complete"
  }
  discover_cluster() {
    core_on 127.0.0.1
    k8s_discover_once "$rp_out" || abort "Kubernetes discovery failed (exit $?)"
    [[ "$(run_status "$K8S_SOURCE")" == "PUBLISHED COMPLETE" ]] || abort "the Kubernetes run was not published complete"
  }

  # The cluster changes after its RoleBindings were approved; then everything is discovered.
  "$KUBERNETES_LAB" apply-bindings "$drift"
  core_on 127.0.0.1
  run_read_plane_discovery >"$rp_out" 2>&1 || abort "HR discovery failed (exit $?)"
  [[ "$(run_status hr)" == "PUBLISHED COMPLETE" ]] || abort "the HR run was not published complete"
  cp "$READ_PLANE_WORK_DIR/read-plane.properties" "$GOVERNANCE_WORK_DIR/hr.properties"
  write_kubernetes_read_plane "$(k8s_setting namespaces)"
  discover_directory
  discover_cluster
  pass "HR, Active Directory and Kubernetes published complete in one core"

  before="$(observation_state)"
  governance_evaluate first || abort "governance-evaluate failed (exit $?)"
  [[ "$(observation_state)" == "$before" ]] || abort "the evaluation changed the observation or inventory tables"
  governance_check first || abort "the findings differ from the ground truth"
  pass "every evaluable violation found, no false positive; observations unchanged"

  # What is not recorded: a second evaluation at the same time, and declarations with a repeated key.
  platform_sql "select pg_advisory_lock(x'494456474F56524E'::bit(64)::bigint), pg_sleep(60)" >/dev/null 2>&1 &
  local holder=$!
  for _ in $(seq 1 20); do
    [[ "$(platform_sql "select count(*) from pg_locks where locktype = 'advisory' and granted and classid = x'49445647'::int")" == 1 ]] && break
    sleep 0.5
  done
  governance_evaluate concurrent || status=$?
  [[ "$status" == 3 ]] && grep -q another-evaluation-is-running "$GOVERNANCE_WORK_DIR/concurrent.log" \
    || abort "an evaluation proceeded while another was running (exit $status)"
  platform_sql "select pg_terminate_backend(pid) from pg_locks where locktype = 'advisory' and classid = x'49445647'::int" >/dev/null
  wait "$holder" 2>/dev/null || true
  sed 's/"version":1/"version":1,"version":2/' "$GOVERNANCE_SCENARIO_DIR/declarations.json" > "$GOVERNANCE_WORK_DIR/repeated-key.json"
  status=0
  governance_evaluate repeated-key "$GOVERNANCE_WORK_DIR/repeated-key.json" || status=$?
  [[ "$status" == 3 ]] || abort "declarations with a repeated key were not refused (exit $status)"
  [[ "$(platform_sql "select count(*) from identivyr.governance_evaluation")" == 1 ]] || abort "a refused evaluation was recorded"
  pass "refused with nothing recorded: a concurrent evaluation, and declarations with a repeated key"

  # Three corrections in the targets. The next cluster discovery fails, and the directory is not read again.
  local namespace changed leaver hotfix binding account
  hotfix="$(scenario_value "$drift" '[i["metadata"]["namespace"] for i in d["items"] if i["metadata"]["name"] == "idv-hotfix"][0]')"
  changed="$(scenario_value "$GOVERNANCE_SCENARIO_DIR/correction.json" '"{namespace}/{name}".format(**d["items"][0]["metadata"])')"
  leaver="$(scenario_value "$GOVERNANCE_WORK_DIR/evaluation/evaluation.json" '[v["name"] for v in d["violations"] if v["rule"] == "G01"][0]')"
  binding="G03/k8s.role-binding/$changed"
  hotfix="G03/k8s.role-binding/$hotfix/idv-hotfix"
  account="G01/ad.user//$leaver"
  "$KUBERNETES_LAB" apply-bindings "$GOVERNANCE_SCENARIO_DIR/correction.json"
  namespace="${hotfix#G03/k8s.role-binding/}"
  "$KUBERNETES_LAB" delete-binding "${namespace%/idv-hotfix}" idv-hotfix
  "$AD_LAB" delete-user "$leaver" >/dev/null
  core_on 127.0.0.1
  printf 'not-a-token' > "$READ_PLANE_SECRETS_DIR/kubernetes_token"
  status=0
  run_read_plane_discovery >"$rp_out" 2>&1 || status=$?
  # Without a token the read plane cannot even say which cluster it saw, so the core refuses the run.
  [[ "$status" != 0 && "$(run_status "$K8S_SOURCE")" =~ ^(FAILED|REJECTED) ]] || abort "the discovery with a refused token did not fail (exit $status)"
  governance_evaluate failed-discovery || abort "governance-evaluate failed (exit $?)"
  governance_check failed-discovery --not-verifiable "$K8S_SOURCE" || abort "a failed discovery confirmed or closed a finding"
  pass "failed discovery: no finding of the cluster confirmed or closed, although two were corrected"

  discover_directory
  discover_cluster
  governance_evaluate corrected || abort "governance-evaluate failed (exit $?)"
  governance_check corrected --closed "$binding=CLOSED_COMPLIANT" --closed "$hotfix=CLOSED_ABSENT" --closed "$account=CLOSED_ABSENT" \
    || abort "the corrections did not close exactly their findings"
  pass "closed by the discoveries that show it: a RoleBinding as approved again, one deleted, one leaver's account deleted"

  # Evidence that is too old, with nothing else changed: one minute is the shortest threshold the core accepts.
  sleep 65
  governance_evaluate old-evidence "" "--identivyr.projection.freshness.sources.$K8S_SOURCE=1m" || abort "governance-evaluate failed (exit $?)"
  governance_check old-evidence --not-verifiable "$K8S_SOURCE" --closed "$binding=CLOSED_COMPLIANT" --closed "$hotfix=CLOSED_ABSENT" \
    --closed "$account=CLOSED_ABSENT" || abort "old evidence confirmed or closed a finding"
  pass "old evidence: no finding of the cluster confirmed or closed"
  governance_api old-evidence || abort "the API does not show the recorded findings"
  pass "the API shows every finding with its state and detail: open, not verifiable, closed"

  "$KUBERNETES_LAB" apply-bindings "$drift"
  discover_cluster
  governance_evaluate returned || abort "governance-evaluate failed (exit $?)"
  governance_check returned --closed "$account=CLOSED_ABSENT" || abort "the violations that came back were not reported"
  [[ "$(platform_sql "select string_agg(n || ' ' || o, ',' order by n) from (select count(distinct finding_key) as n, count(*) as o
        from identivyr.governance_finding_event where rule = 'G03' and change = 'OPENED' and object_id in (select o.native_id
          from identivyr.source_object o join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
          where o.source_system = '$K8S_SOURCE' and o.object_type = 'k8s.role-binding' and v.facts->>'namespace' || '/' || (v.facts->>'name') = '$changed')) x")" \
     == "1 2" ]] || abort "the finding of $changed did not come back with the same key and a new opening"
  pass "came back: same key and a new opening for the changed RoleBinding; the RoleBinding created again is another object"
  governance_api returned || abort "the API does not show the recorded findings"
  pass "the API shows the findings that came back as reopened"

  # G04 on evidence that decides nothing about memberships. First what a connector before 0.2.0 delivered: the same runs,
  # with an older version written over theirs (the store refuses that; only here its triggers are off for one statement).
  local group member
  group="$(scenario_value "$GOVERNANCE_SCENARIO_DIR/declarations.json" 'd["privilegedGroups"][0]["name"]')"
  member="$(scenario_value "$GOVERNANCE_WORK_DIR/evaluation/evaluation.json" '[v["name"] for v in d["violations"] if v["rule"] == "G04" and v["type"] == "ad.user"][0]')"
  platform_sql "set session_replication_role = replica;
    update identivyr.observation_run set connector_version = '0.1.0' where source_system = '$AD_SOURCE'" >/dev/null
  governance_evaluate old-connector || abort "governance-evaluate failed (exit $?)"
  governance_check old-connector --not-verifiable "G04/$AD_SOURCE" --closed "$account=CLOSED_ABSENT" \
    || abort "memberships read by a connector before 0.2.0 confirmed or closed a finding"
  pass "read by a connector before 0.2.0: no membership finding confirmed or closed, and the control says that it is blind"

  # Then a member list that the discovery identity may not read, while its unadmitted member is still in the group.
  "$AD_LAB" membership hide "$group" || abort "the target could not be changed"
  core_on "$(ingest_bind "$(ad_setting network)")"
  status=0
  ad_discover_once "$rp_out" || status=$?
  [[ "$status" == 3 && "$(ad_coverage "$(source_latest_run "$AD_SOURCE")")" == "COMPLETE BRACKETED, PARTIAL BRACKETED" ]] \
    || abort "the discovery with a hidden member list was not partial (exit $status)"
  governance_evaluate hidden-members || abort "governance-evaluate failed (exit $?)"
  # The run is not complete as a whole, so it cannot say again that the deleted account is gone: that one is not evaluable.
  governance_check hidden-members --not-verifiable "G04/$AD_SOURCE" --closed "$account=CLOSED_ABSENT" --unproven-absence "$account" \
    || abort "a hidden member list confirmed or closed a finding"
  pass "hidden member list: no membership finding confirmed or closed, and the control says that it is blind"

  "$AD_LAB" membership show "$group" || abort "the target could not be changed"
  "$AD_LAB" membership remove "$group" "$member" || abort "the target could not be changed"
  discover_directory
  governance_evaluate member-removed || abort "governance-evaluate failed (exit $?)"
  governance_check member-removed --closed "$account=CLOSED_ABSENT" --closed "G04/ad.user//$member=CLOSED_COMPLIANT" \
    || abort "the removed member did not close exactly its finding"
  pass "a complete discovery with this connector decides again: one member removed and closed, the nested one confirmed"
  governance_api member-removed || abort "the API does not show the recorded findings"

  # Without an operator: the RoleBinding is as approved in the first cycle, differs in the second, is restored in the third.
  "$KUBERNETES_LAB" apply-bindings "$GOVERNANCE_SCENARIO_DIR/correction.json"
  "$KUBERNETES_LAB" token >/dev/null
  core_on 127.0.0.1
  governance_periodic "$GOVERNANCE_WORK_DIR/hr.properties" || { cat "$GOVERNANCE_WORK_DIR"/periodic/*.log >&2; abort "the periodic cycles did not complete"; }
  governance_check periodic --closed "$account=CLOSED_ABSENT" --closed "G04/ad.user//$member=CLOSED_COMPLIANT" \
    --closed "$binding=CLOSED_COMPLIANT" || abort "the periodic cycles left other findings than the last state of the targets"
  [[ "$(platform_sql "select string_agg(change, ',' order by evaluation_sequence) from identivyr.governance_finding_event
        where evaluation_sequence > 8 and finding_key = (select finding_key from identivyr.governance_finding f
          join identivyr.source_object o on o.source_system = f.object_source and o.object_type = f.object_type and o.native_id = f.object_id
          join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
          where f.rule = 'G03' and v.facts->>'namespace' || '/' || (v.facts->>'name') = '$changed')")" == "CLOSED_COMPLIANT,OPENED,CLOSED_COMPLIANT" ]] \
    || abort "the finding of $changed was not closed, opened and closed by the three cycles"
  pass "three periodic cycles: a finding closed, opened and closed again by itself; one source always failing closed nothing; a second start was skipped"

  stop_core
  [[ "$(platform_sql "select count(*) from identivyr.governance_evaluation e join identivyr.ledger_event l on l.event_id = e.ledger_event_id
                      where l.event_type = 'governance.evaluation_recorded' and l.payload::json->>'content_digest' = e.content_digest
                      and l.payload::json->>'declarations_digest' = e.declarations_digest")" == 11 ]] \
    || fail "an evaluation has no matching ledger event"
  pass "eleven evaluations, each with its ledger event"
  local name
  for name in "${SECRET_NAMES[@]}" "${SERVICE_SECRET_NAMES[@]}"; do
    ! grep -qF -f "$SECRETS_DIR/$name" "$CORE_LOG" "$RP_LOGS" "$GOVERNANCE_WORK_DIR"/*.log "$GOVERNANCE_WORK_DIR"/periodic/* || fail "secret '$name' appears in a log"
  done
  rm -f "$rp_out" "$RP_LOGS" "$CORE_LOG" "$READ_PLANE_SECRETS_DIR/kubernetes_token"
  echo "M3-B governance verified: HR, Active Directory and Kubernetes -> projection -> correlation -> rules -> history (project $PROJECT)."
}

cmd_governance_lifecycle() {
  cmd_bootstrap
  cmd_up
  cmd_migrate
  cmd_seed
  "$AD_LAB" bootstrap
  "$KUBERNETES_LAB" bootstrap
  cmd_governance_discover
  "$KUBERNETES_LAB" teardown
  "$AD_LAB" teardown
  cmd_teardown
  echo "Governance lab lifecycle completed (project $PROJECT)."
}

# M4-C (ADR-054). Each service has a certificate of its own from the service CA; the core's client certificate is not the
# one of its listener.
REMEDIATION_WORK_DIR="$REPOSITORY/.lab-data/$PROJECT/remediation"
REMEDIATION_SECRETS_DIR="$SECRETS_DIR/remediation"
AUTHORITY_IDENTITY="spiffe://identivyr.lab/approval-authority"
EXECUTOR_IDENTITY="spiffe://identivyr.lab/executor/kubernetes"
VERIFIER_IDENTITY="spiffe://identivyr.lab/access-verifier"
AUTHORITY_CHANNEL_PORT="${IDV_LAB_AUTHORITY_CHANNEL_PORT:-18444}"

service_identity() { # name identity serverAuth|clientAuth keystore-password-file truststore-password-file
  [[ ! -s "$SERVICE_PKI_DIR/$1.p12" || ! -s "$SERVICE_PKI_DIR/$1-truststore.p12" || ! -s "$4" || ! -s "$5" ]] || return 0
  rm -f "$SERVICE_PKI_DIR/$1.p12" "$SERVICE_PKI_DIR/$1-truststore.p12"
  mkdir -p "$(dirname "$4")"
  chmod 700 "$(dirname "$4")"
  local file
  for file in "$4" "$5"; do
    (umask 077; random_secret > "$file")
    chmod 600 "$file"
  done
  issue_service_certificate "$1" "$2" "$3" "$4"
  create_truststore "$1-truststore" "$5"
  chmod 600 "$SERVICE_PKI_DIR/$1"*.p12
  pass "service identity $2 issued ($3)"
}

app_jar() { # module
  local jar
  jar="$(ls "$REPOSITORY/backend/apps/$1/target/$1"-*-exec.jar 2>/dev/null | head -n 1 || true)"
  [[ -n "$jar" ]] || fail "$1 jar not found: build it with (cd backend && ./mvnw -pl apps/$1 -am package -DskipTests)"
  printf '%s' "$jar"
}

realm_account() { # username: the identifier that the authority reads in this account's tokens
  local id
  id="$(compose exec -T -u postgres postgres psql --no-psqlrc -v ON_ERROR_STOP=1 -qtA -d keycloak -c \
    "SELECT u.id FROM user_entity u JOIN realm r ON r.id = u.realm_id WHERE r.name = 'identivyr-admin' AND u.username = '$1'")"
  [[ "$id" =~ ^[0-9a-f-]{36}$ ]] || fail "the realm has no account $1"
  printf '%s' "$id"
}

write_remediation_configuration() { # namespaces
  local uid administrator approver
  administrator="$(realm_account idv-admin)"
  approver="$(realm_account idv-approver)"
  uid="$(k8s_setting cluster-uid)"
  mkdir -p "$REMEDIATION_WORK_DIR"
  cat > "$REMEDIATION_WORK_DIR/core.yml" <<EOF
identivyr:
  remediation:
    enabled: true
    authority:
      endpoint: https://127.0.0.1:$AUTHORITY_CHANNEL_PORT
      identity: $AUTHORITY_IDENTITY
      keystore: $(mixed_path "$SERVICE_PKI_DIR/core-client.p12")
      truststore: $(mixed_path "$SERVICE_PKI_DIR/core-client-truststore.p12")
    verifier: $VERIFIER_IDENTITY
    poll-interval: 1s
    sources:
      - source: $K8S_SOURCE
        executor: $EXECUTOR_IDENTITY
        access-review: true
EOF
  cat > "$REMEDIATION_WORK_DIR/authority.yml" <<EOF
identivyr:
  authority:
    targets:
      - source: $K8S_SOURCE
        cluster-uid: $uid
        executor: $EXECUTOR_IDENTITY
    protected-namespaces: [identivyr-system, $(cut -d, -f2 <<<"$1")]
    # Whose account each one is. An account that is not here cannot approve.
    people:
      - [$administrator]
      - [$approver]
EOF
  openssl pkey -in "$(native_path "$APPROVAL_SIGNING_KEY")" -pubout -out "$(native_path "$REMEDIATION_WORK_DIR/approval-1.pem")"
  cat > "$REMEDIATION_WORK_DIR/executor.properties" <<EOF
executor.identity=$EXECUTOR_IDENTITY
executor.halt-file=$(mixed_path "$REMEDIATION_WORK_DIR/halt")
ledger.url=jdbc:postgresql://127.0.0.1:$EXECUTOR_DB_PORT/identivyr_executor
authority.endpoint=https://127.0.0.1:$AUTHORITY_CHANNEL_PORT
authority.identity=$AUTHORITY_IDENTITY
authority.key.approval-1=$(mixed_path "$REMEDIATION_WORK_DIR/approval-1.pem")
tls.keystore=$(mixed_path "$SERVICE_PKI_DIR/executor.p12")
tls.truststore=$(mixed_path "$SERVICE_PKI_DIR/executor-truststore.p12")
kubernetes.api-server=$(k8s_setting api-server)
kubernetes.ca-file=$(k8s_setting ca-file)
kubernetes.namespaces=$1
EOF
  cat > "$REMEDIATION_WORK_DIR/verifier.properties" <<EOF
core.endpoint=https://127.0.0.1:$INGEST_PORT
core.identity=$CORE_IDENTITY
tls.keystore=$(mixed_path "$SERVICE_PKI_DIR/access-verifier.p12")
tls.truststore=$(mixed_path "$SERVICE_PKI_DIR/access-verifier-truststore.p12")
cluster.$K8S_SOURCE.uid=$uid
cluster.$K8S_SOURCE.api-server=$(k8s_setting api-server)
cluster.$K8S_SOURCE.ca-file=$(k8s_setting ca-file)
EOF
}

start_authority() {
  AUTHORITY_LOG="$(mktemp)"
  ! curl --silent --max-time 2 --output /dev/null "http://127.0.0.1:${APPROVAL_ORIGIN##*:}/" || fail "port ${APPROVAL_ORIGIN##*:} is in use"
  IDENTIVYR_APPROVAL_SECRETS_DIR="$(native_path "$SECRETS_DIR/approval-runtime")" IDENTIVYR_APPROVAL_DB_PORT="$APPROVAL_DB_PORT" \
    IDENTIVYR_APPROVAL_SIGNING_KEY_FILE="$(native_path "$APPROVAL_SIGNING_KEY")" IDENTIVYR_APPROVAL_PUBLIC_ORIGIN="$APPROVAL_ORIGIN" \
    IDENTIVYR_APPROVAL_AUTHORITY_PORT="${APPROVAL_ORIGIN##*:}" IDENTIVYR_ADMIN_OIDC_ISSUER_URI="$ISSUER" \
    IDENTIVYR_APPROVAL_CHANNEL_ENABLED=true IDENTIVYR_APPROVAL_CHANNEL_PORT="$AUTHORITY_CHANNEL_PORT" \
    IDENTIVYR_APPROVAL_CHANNEL_KEYSTORE="$(native_path "$SERVICE_PKI_DIR/approval-authority.p12")" \
    IDENTIVYR_APPROVAL_CHANNEL_TRUSTSTORE="$(native_path "$SERVICE_PKI_DIR/approval-authority-truststore.p12")" \
    java -jar "$(native_path "$(approval_jar)")" "--spring.config.additional-location=file:$(mixed_path "$REMEDIATION_WORK_DIR/authority.yml")" \
    >"$AUTHORITY_LOG" 2>&1 &
  AUTHORITY_PID=$!
  local _
  for _ in $(seq 1 60); do
    curl --silent --fail --max-time 2 "http://127.0.0.1:${APPROVAL_ORIGIN##*:}/actuator/health/readiness" >/dev/null 2>&1 && return 0
    kill -0 "$AUTHORITY_PID" 2>/dev/null || break
    sleep 1
  done
  tail -n 40 "$AUTHORITY_LOG" >&2
  fail "the Approval Authority did not become ready"
}

stop_authority_service() {
  kill "$AUTHORITY_PID" 2>/dev/null || true
  wait "$AUTHORITY_PID" 2>/dev/null || true
  AUTHORITY_PID=""
}

remediation_lab() { # remediation_lab.py arguments
  IDV_ISSUER="$ISSUER" IDV_CORE="http://127.0.0.1:$CORE_PORT" IDV_APPROVAL_ORIGIN="$APPROVAL_ORIGIN" \
    IDV_SECRETS="$(native_path "$SECRETS_DIR")" "$(python_cmd)" "$(native_path "$HERE/remediation_lab.py")" "$@" | sed 's/^/     /'
  return "${PIPESTATUS[0]}"
}

executor_pass() {
  "$KUBERNETES_LAB" executor-token >/dev/null
  cp "$REPOSITORY/infra/kubernetes-lab/.secrets/executor/kubernetes_token" "$SECRETS_DIR/executor-runtime/kubernetes_token"
  IDENTIVYR_EXECUTOR_CONFIG="$(native_path "$REMEDIATION_WORK_DIR/executor.properties")" \
    IDENTIVYR_EXECUTOR_SECRETS_DIR="$(native_path "$SECRETS_DIR/executor-runtime")" \
    java -jar "$(native_path "$(app_jar executor-app)")" execute 2>&1 | tee -a "$REMEDIATION_WORK_DIR/executor.log" | sed 's/^/     /'
  return "${PIPESTATUS[0]}"
}

verifier_pass() {
  "$KUBERNETES_LAB" verifier-token >/dev/null
  cp "$REPOSITORY/infra/kubernetes-lab/.secrets/verifier/kubernetes_token" "$REMEDIATION_SECRETS_DIR/verifier/kubernetes_token_$K8S_SOURCE"
  IDENTIVYR_VERIFIER_CONFIG="$(native_path "$REMEDIATION_WORK_DIR/verifier.properties")" \
    IDENTIVYR_VERIFIER_SECRETS_DIR="$(native_path "$REMEDIATION_SECRETS_DIR/verifier")" \
    java -jar "$(native_path "$(app_jar access-verifier-app)")" 2>&1 | tee -a "$REMEDIATION_WORK_DIR/verifier.log" | sed 's/^/     /'
  return "${PIPESTATUS[0]}"
}

remediation_findings() { # the open findings of the scenario: name of the binding -> key
  platform_sql "select coalesce(json_object_agg(v.facts->>'name', f.finding_key), '{}'::json)
                from identivyr.governance_finding f
                join identivyr.source_object o on o.source_system = f.object_source and o.object_type = f.object_type and o.native_id = f.object_id
                join identivyr.source_object_version v on v.object_id = o.object_id and v.version = o.current_version
                where f.open and f.rule = 'G03' and v.facts->>'name' like 'idv-rem-%'"
}

cmd_remediation_discover() {
  require_secrets
  cmd_service_pki
  read_plane_jar >/dev/null
  local jar namespace namespaces name file operations="$REMEDIATION_WORK_DIR/operations.json" findings="$REMEDIATION_WORK_DIR/findings.json"
  for jar in executor-app access-verifier-app; do app_jar "$jar" >/dev/null; done
  local core="$SECRETS_DIR/core-runtime" authority="$SECRETS_DIR/approval-runtime" executor="$SECRETS_DIR/executor-runtime" verifier="$REMEDIATION_SECRETS_DIR/verifier"
  service_identity core-client "$CORE_IDENTITY" clientAuth "$core"/identivyr_authority_client_{keystore,truststore}_password
  service_identity approval-authority "$AUTHORITY_IDENTITY" serverAuth "$authority"/approval_channel_{keystore,truststore}_password
  service_identity executor "$EXECUTOR_IDENTITY" clientAuth "$executor"/service_{keystore,truststore}_password
  service_identity access-verifier "$VERIFIER_IDENTITY" clientAuth "$verifier"/service_{keystore,truststore}_password
  cmd_hr_export
  "$KUBERNETES_LAB" fixtures
  "$KUBERNETES_LAB" identity
  "$KUBERNETES_LAB" token >/dev/null
  "$KUBERNETES_LAB" executor-identity
  "$KUBERNETES_LAB" verifier-identity
  "$KUBERNETES_LAB" verifier-denials
  cmd_executor_db

  mkdir -p "$GOVERNANCE_WORK_DIR" "$REMEDIATION_WORK_DIR"
  rm -f "$REMEDIATION_WORK_DIR"/*.log
  "$(python_cmd)" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" export-governance-lab "$(native_path "$DATASET_DIR")" \
    --output "$(native_path "$GOVERNANCE_SCENARIO_DIR")" --evaluation "$(native_path "$GOVERNANCE_WORK_DIR/evaluation")" \
    --directory-source "$AD_SOURCE" --cluster-source "$K8S_SOURCE" --force
  # No directory in this lab, so no rule that correlates its accounts: governance refuses a rule for an unknown source.
  mkdir -p "$IDENTITY_WORK_DIR"
  printf 'identivyr:\n  identity:\n    authoritative-source: hr\n    laboratory: true\n' > "$IDENTITY_WORK_DIR/core-identity.yml"
  write_discovery_configuration
  cp "$READ_PLANE_WORK_DIR/read-plane.properties" "$REMEDIATION_WORK_DIR/hr.properties"
  write_kubernetes_configuration
  namespaces="$(k8s_setting namespaces)"
  write_remediation_configuration "$namespaces"
  remediation_lab scenario "$(native_path "$GOVERNANCE_SCENARIO_DIR/declarations.json")" "$K8S_SOURCE" "$namespaces" "$(native_path "$REMEDIATION_WORK_DIR")"
  namespace="${namespaces%%,*}"
  "$KUBERNETES_LAB" apply-remediation "$REMEDIATION_WORK_DIR/bindings.json"

  local rp_out
  rp_out="$(mktemp)"
  start_authority
  CORE_CONFIGURATION="$REMEDIATION_WORK_DIR/core.yml"
  start_core
  abort() { stop_core; tail -n 40 "$CORE_LOG" >&2; tail -n 20 "$AUTHORITY_LOG" >&2; rm -f "$rp_out"; fail "$1"; }
  pass "core and Approval Authority ready, each with its own certificate"
  discover_cluster() {
    k8s_discover_once "$rp_out" || abort "Kubernetes discovery failed (exit $?)"
    [[ "$(run_status "$K8S_SOURCE")" == "PUBLISHED COMPLETE" ]] || abort "the Kubernetes run was not published complete"
  }
  cp "$READ_PLANE_WORK_DIR/read-plane.properties" "$REMEDIATION_WORK_DIR/kubernetes.properties"
  cp "$REMEDIATION_WORK_DIR/hr.properties" "$READ_PLANE_WORK_DIR/read-plane.properties"
  run_read_plane_discovery >"$rp_out" 2>&1 || abort "HR discovery failed (exit $?)"
  cp "$REMEDIATION_WORK_DIR/kubernetes.properties" "$READ_PLANE_WORK_DIR/read-plane.properties"
  discover_cluster
  governance_evaluate remediation-before "$REMEDIATION_WORK_DIR/declarations.json" || abort "governance-evaluate failed (exit $?)"
  remediation_findings > "$findings"

  # Two people decide on what the core wrote. Nothing is executed before.
  remediation_lab propose "$(native_path "$findings")" "$(native_path "$operations")" || abort "the deletions could not be proposed"
  executor_pass || abort "the executor failed with nothing to do (exit $?)"
  for name in idv-rem-only idv-rem-second idv-rem-again idv-rem-any idv-rem-part; do
    "$KUBERNETES_LAB" binding-exists "$namespace" "$name" || abort "$name was deleted without an approval"
  done
  pass "proposed, and nothing deleted: a proposal gives the executor nothing to do"
  remediation_lab approve "$(native_path "$operations")" || abort "the operations could not be approved"
  executor_pass || abort "the executor failed (exit $?)"
  for name in idv-rem-only idv-rem-second idv-rem-again idv-rem-any idv-rem-part; do
    ! "$KUBERNETES_LAB" binding-exists "$namespace" "$name" || abort "$name is still there"
  done
  "$KUBERNETES_LAB" binding-exists "$namespace" idv-rem-kept || abort "the rejected deletion was executed"
  "$KUBERNETES_LAB" binding-exists "$(cut -d, -f2 <<<"$namespaces")" idv-rem-protected || abort "a protected binding was deleted"
  pass "approved by two people, then deleted by the executor; the rejected and the protected binding are still there"

  # An outcome is not a result. The core is started again in the middle, and goes on from there.
  remediation_lab check "$(native_path "$operations")" verifying || abort "the outcomes were not taken over"
  stop_core
  start_core
  "$KUBERNETES_LAB" recreate-binding "$REMEDIATION_WORK_DIR/bindings.json" idv-rem-again
  sleep 11  # what is asked or observed within the clock margin (10 s) does not count
  verifier_pass || abort "the access verifier failed (exit $?)"
  discover_cluster
  remediation_lab check "$(native_path "$operations")" closed || abort "the conclusions are not the expected ones"
  pass "verified at the cluster and by a new discovery, with the core started again in between"

  # The finding is closed by governance only, on the new discovery; the binding created again is a new finding.
  governance_evaluate remediation-after "$REMEDIATION_WORK_DIR/declarations.json" || abort "governance-evaluate failed (exit $?)"
  remediation_findings > "$REMEDIATION_WORK_DIR/after.json"
  "$(python_cmd)" -c 'import json,sys
before, after = (json.load(open(p)) for p in sys.argv[1:3])
same = {n for n in after if after[n] == before.get(n)}
sys.exit(set(after) - same != {"idv-rem-again"} or same != {"idv-rem-kept", "idv-rem-protected"})' \
    "$(native_path "$findings")" "$(native_path "$REMEDIATION_WORK_DIR/after.json")" || abort "the findings after the remediation: $(cat "$REMEDIATION_WORK_DIR/after.json")"
  pass "the findings of the deleted bindings are closed; the binding created again is a new finding; what was not deleted stays open"

  # FR-097: which of the changes came from this path. One more is made outside it, on the binding whose deletion was rejected.
  remediation_lab changes "$(native_path "$operations")" corrected || abort "the changes are not told apart"
  "$KUBERNETES_LAB" delete-binding "$namespace" idv-rem-kept >/dev/null
  discover_cluster
  governance_evaluate remediation-by-hand "$REMEDIATION_WORK_DIR/declarations.json" || abort "governance-evaluate failed (exit $?)"
  remediation_lab changes "$(native_path "$operations")" by-hand || abort "a deletion by hand is not told apart"
  pass "the changes made by the executor are told apart from the creation and the deletion that others made at the cluster"

  # Both ledgers are intact, and the authority knows a position of the core's.
  [[ "$(platform_sql "select count(*) from identivyr.remediation_event e where not exists (select 1 from identivyr.ledger_event l where l.event_id = e.ledger_event_id)")" == 0 ]] \
    || abort "a state of a remediation is not in the ledger"
  local sequence hash
  read -r sequence hash <<<"$(approval_sql "select sequence || ' ' || encode(hash, 'hex') from approval.core_checkpoint order by sequence desc limit 1")"
  [[ "$(platform_sql "select encode(hash, 'hex') from identivyr.ledger_event where sequence = ${sequence:-0}")" == "$hash" && -n "$hash" ]] \
    || abort "the authority's checkpoint does not match the core's ledger"
  pass "every state is in the core's ledger; the authority holds position $sequence of it, with the same hash"
  stop_core
  stop_authority_service

  for file in "$CORE_LOG" "$AUTHORITY_LOG" "$REMEDIATION_WORK_DIR/executor.log" "$REMEDIATION_WORK_DIR/verifier.log"; do
    for name in "${SECRET_NAMES[@]}" "${SERVICE_SECRET_NAMES[@]}" core-runtime/identivyr_authority_client_{keystore,truststore}_password \
        approval-runtime/approval_channel_{keystore,truststore}_password executor-runtime/{service_keystore_password,service_truststore_password,kubernetes_token} \
        remediation/verifier/{service_keystore_password,service_truststore_password,"kubernetes_token_$K8S_SOURCE"} read-plane/kubernetes_token; do
      if grep -qF -f "$SECRETS_DIR/$name" "$file"; then fail "secret '$name' appears in $file"; fi
    done
  done
  pass "no secret or token in the logs of the four services"
  rm -f "$CORE_LOG" "$AUTHORITY_LOG" "$rp_out" "$READ_PLANE_SECRETS_DIR/kubernetes_token" "$executor/kubernetes_token" "$verifier/kubernetes_token_$K8S_SOURCE"
  echo "M4-C verified: finding -> proposal -> two people -> deletion -> verification at the cluster (project $PROJECT)."
}

cmd_remediation_lifecycle() {
  cmd_bootstrap
  cmd_up
  cmd_migrate
  cmd_seed
  "$KUBERNETES_LAB" bootstrap
  cmd_remediation_discover
  "$KUBERNETES_LAB" teardown
  cmd_teardown
  echo "Remediation lab lifecycle completed (project $PROJECT)."
}

cmd_status() {
  compose ps
}

cmd_down() {
  compose down
}

remove_dataset() {
  # What the people of the remediation lab chose at the first sign-in goes with the realm that knew it.
  rm -f "$SECRETS_DIR/people.json"
  # Deletes the generated dataset only: the directory must hold a generated dataset (manifest), or be empty.
  if [[ -d "$DATASET_DIR" ]]; then
    if [[ -f "$DATASET_DIR/manifest.json" || -z "$(ls -A "$DATASET_DIR")" ]]; then
      rm -f "$DATASET_DIR/organization.json" "$DATASET_DIR/ground-truth.json" "$DATASET_DIR/manifest.json"
      rmdir "$DATASET_DIR" 2>/dev/null || fail "$DATASET_DIR holds other files; not removed"
    else
      fail "$DATASET_DIR holds files that are not a generated dataset; not removed"
    fi
  fi
  # The HR export (read-only files) and the discovery configuration: these files only.
  if [[ -d "$HR_EXPORT_DIR" ]]; then
    chmod u+w "$HR_EXPORT_DIR"/*.csv 2>/dev/null || true
    rm -f "$HR_EXPORT_DIR/org_units.csv" "$HR_EXPORT_DIR/employees.csv"
    rmdir "$HR_EXPORT_DIR" 2>/dev/null || fail "$HR_EXPORT_DIR holds other files; not removed"
  fi
  if [[ -d "$READ_PLANE_WORK_DIR" ]]; then
    rm -f "$READ_PLANE_WORK_DIR/core-ingest.yml" "$READ_PLANE_WORK_DIR/read-plane.properties"
    rmdir "$READ_PLANE_WORK_DIR" 2>/dev/null || fail "$READ_PLANE_WORK_DIR holds other files; not removed"
  fi
}

print_scope() {
  echo "Scope of '$1':"
  echo "  Compose project : $PROJECT (containers, networks and these volumes):"
  docker volume ls --quiet --filter "label=com.docker.compose.project=$PROJECT" | sed 's/^/                    /'
  echo "  Dataset         : $DATASET_DIR"
  echo "  HR export       : $HR_EXPORT_DIR and $READ_PLANE_WORK_DIR (two files each)"
  echo "  Not touched     : .secrets/, any other Compose project, container, volume or network"
}

cmd_reset() {
  require_secrets
  print_scope reset
  compose down --volumes --remove-orphans
  remove_dataset
  cmd_up
  cmd_migrate
  cmd_seed
}

# Keycloak imports the realm only into an empty database. Can be repeated if it was interrupted.
cmd_renew_keycloak() {
  require_secrets
  local volume="${PROJECT}_pg-data" unread known sessions waiting
  unread="the authority's database cannot be read, so nobody knows whether a correction waits for an approval: run '$0 up' first"
  # People get new identifiers: whoever asked for a correction would no longer be recognized as the one who may not approve it.
  known="$(approval_sql "select to_regclass('approval.operation') is not null")" || fail "$unread"
  if [[ "$known" != f ]]; then
    # While it runs, a request could still be confirmed between this check and the deletion.
    sessions="$(approval_sql "select count(*) from pg_stat_activity where usename = 'approval_app'")" || fail "$unread"
    [[ "$sessions" == 0 ]] || fail "the Approval Authority is running: stop it first"
    waiting="$(approval_sql "select count(*) from approval.operation where state = 'PENDING_APPROVAL' and expires_at > now()")" || fail "$unread"
    [[ "$waiting" == 0 ]] || fail "$waiting correction(s) wait for an approval: withdraw or reject them first"
  fi
  echo "Scope of 'renew-keycloak': the volume $volume, with every account, password and TOTP device of this lab."
  echo "  Not touched: the databases of the platform, of the Approval Authority and of the executor; .secrets/; the dataset."
  compose rm --stop --force keycloak postgres
  if docker volume inspect "$volume" >/dev/null 2>&1; then
    docker volume rm "$volume" >/dev/null
  fi
  cmd_up
  echo "Realm imported again. Both people start from the temporary passwords in .secrets/ and enrol a new TOTP device."
  echo "Their identifiers are new: before starting the authority, add them under 'people' in its configuration, to the same person, next to the old ones."
}

cmd_teardown() {
  print_scope teardown
  compose down --volumes --remove-orphans
  remove_dataset
  echo "Lab data removed. Secrets are kept in $SECRETS_DIR (delete the directory to remove them)."
}

cmd_lifecycle() {
  cmd_bootstrap
  cmd_up
  cmd_migrate
  cmd_seed
  local first
  first="$(dataset_id)"
  cmd_verify
  cmd_smoke
  cmd_discover
  cmd_reset
  [[ "$(dataset_id)" == "$first" ]] || fail "the dataset after reset differs from the one before ($first)"
  pass "reset reproduced the same dataset ($first)"
  [[ "$(platform_sql "select last_sequence from identivyr.ledger_head")" == "0" ]] || fail "the ledger is not empty after reset"
  pass "reset started from an empty ledger"
  [[ "$(platform_sql "select count(*) from identivyr.observation_run")" == "0" ]] || fail "observations remain after reset"
  pass "reset started from an empty observation store"
  cmd_verify
  "$(python_cmd)" "$(native_path "$HERE/interrupted_restore.py")" || fail "a restore that is interrupted does not leave the database whole"
  cmd_teardown
  [[ -z "$(docker volume ls --quiet --filter "label=com.docker.compose.project=$PROJECT")" ]] || fail "volumes of $PROJECT remain after teardown"
  pass "teardown removed every volume of $PROJECT"
  echo "Lab lifecycle completed (project $PROJECT)."
}

case "${1:-}" in
  bootstrap) cmd_bootstrap ;;
  up) cmd_up ;;
  migrate) cmd_migrate ;;
  seed) cmd_seed ;;
  verify) cmd_verify ;;
  smoke) cmd_smoke ;;
  service-pki) cmd_service_pki ;;
  hr-export) cmd_hr_export ;;
  discover) cmd_discover ;;
  kubernetes-discover) cmd_kubernetes_discover ;;
  executor-db) cmd_executor_db ;;
  kubernetes-executor) cmd_kubernetes_executor ;;
  kubernetes-lifecycle) cmd_kubernetes_lifecycle ;;
  postgresql-discover) cmd_postgresql_discover ;;
  postgresql-lifecycle) cmd_postgresql_lifecycle ;;
  active-directory-discover) cmd_active_directory_discover ;;
  active-directory-lifecycle) cmd_active_directory_lifecycle ;;
  active-directory-membership) cmd_active_directory_membership ;;
  identity-discover) cmd_identity_discover ;;
  identity-adversarial) cmd_identity_adversarial ;;
  identity-lifecycle) cmd_identity_lifecycle ;;
  governance-discover) cmd_governance_discover ;;
  governance-lifecycle) cmd_governance_lifecycle ;;
  remediation-discover) cmd_remediation_discover ;;
  remediation-lifecycle) cmd_remediation_lifecycle ;;
  status) cmd_status ;;
  down) cmd_down ;;
  reset) cmd_reset ;;
  renew-keycloak) cmd_renew_keycloak ;;
  teardown) cmd_teardown ;;
  lifecycle) cmd_lifecycle ;;
  *)
    sed -n '2,118p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac

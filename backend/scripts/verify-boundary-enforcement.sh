#!/usr/bin/env bash
# Proves that the build rejects forbidden dependencies (M0 acceptance criterion).
#
# For each probe, copies the backend into a temporary directory, injects one forbidden dependency,
# runs the Maven validate phase and expects it to FAIL because of the matching enforcer rule. The
# working tree is never modified.
#
#   1. core-app -> executor-app: illegal module dependency (ADR-032).
#   2. executor-app -> OAuth 2.0 resource server: token authentication stack outside the core (ADR-034).
#   3. read-plane-app -> HikariCP, and -> Spring JDBC: persistence stack outside the core (ADR-035; the
#      read plane may hold the PostgreSQL JDBC driver alone, for target discovery: ADR-040 §2).
#   4. executor-app -> HikariCP, and -> Spring JDBC: the executor may hold the PostgreSQL driver and Flyway for
#      its own ledger (ADR-053), nothing else of the persistence stack.
#      evidence -> PostgreSQL JDBC driver: every other module none of it (ADR-035).
#   5. identity -> remediation: the correlation module has no write path (ADR-043 §9, proposed amendment of ADR-032).
#   6. access -> identity: who can do what stays apart from who is who (ADR-046, amendment of ADR-032).
#   7. approval-authority-app -> OAuth 2.0 resource server: it signs people in and accepts no token (ADR-052).
#   8. approval-authority-app -> remediation: it decides, it does not know how an operation is carried out (ADR-052).
#   9. access-verifier-app -> observation: it knows the questions, not what they are about (ADR-054).
#
# Usage: backend/scripts/verify-boundary-enforcement.sh   (extra Maven flags may follow)
set -euo pipefail

backend_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

probe() {
  local module="$1" dependency="$2" expected="$3" description="$4"
  local work_dir
  work_dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand now: each probe cleans up its own directory
  trap "rm -rf '$work_dir'" RETURN

  (cd "$backend_dir" && tar --exclude='./*/target' --exclude='./target' --exclude='./*/*/target' -cf - .) \
    | (cd "$work_dir" && tar -xf -)

  local pom="$work_dir/$module/pom.xml"
  awk -v line="$dependency" '/<dependencies>/ && !done { print; print line; done = 1; next } { print }' "$pom" > "$pom.tmp"
  mv "$pom.tmp" "$pom"
  grep -qF "$dependency" "$pom" || { echo "probe injection failed: $description" >&2; exit 2; }

  local log="$work_dir/probe.log"
  shift 4
  if (cd "$work_dir" && ./mvnw -B -ntp "$@" validate) > "$log" 2>&1; then
    cat "$log"
    echo "FAIL: the build accepted $description" >&2
    exit 1
  fi
  if ! grep -qF "$expected" "$log"; then
    cat "$log"
    echo "FAIL: the build failed, but not because of the rule for $description" >&2
    exit 1
  fi
  grep -F "$expected" "$log" | head -n 2 || true
  echo "OK: $description was rejected"
}

probe modules/identity \
  '    <dependency><groupId>io.identivyr</groupId><artifactId>remediation</artifactId><version>${project.version}</version></dependency>' \
  'Illegal IDENTIVYR module dependency' \
  'illegal module dependency identity -> remediation' "$@"

probe modules/access \
  '    <dependency><groupId>io.identivyr</groupId><artifactId>identity</artifactId><version>${project.version}</version></dependency>' \
  'Illegal IDENTIVYR module dependency' \
  'illegal module dependency access -> identity' "$@"

probe apps/core-app \
  '    <dependency><groupId>io.identivyr</groupId><artifactId>executor-app</artifactId><version>${project.version}</version></dependency>' \
  'Illegal IDENTIVYR module dependency' \
  'illegal module dependency core-app -> executor-app' "$@"

probe apps/executor-app \
  '    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security-oauth2-resource-server</artifactId></dependency>' \
  'OAuth 2.0 / JOSE libraries are allowed in the core runtime and, as a client, in the Approval Authority only' \
  'token authentication stack in executor-app' "$@"

# ADR-035, narrowed for the read plane by ADR-040 §2: the read plane may hold the PostgreSQL JDBC driver
# (target discovery) and nothing else of the persistence stack.
probe apps/read-plane-app \
  '    <dependency><groupId>com.zaxxer</groupId><artifactId>HikariCP</artifactId></dependency>' \
  'Only the PostgreSQL JDBC driver is allowed in the read plane' \
  'connection pool in read-plane-app' "$@"

probe apps/read-plane-app \
  '    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-jdbc</artifactId></dependency>' \
  'Only the PostgreSQL JDBC driver is allowed in the read plane' \
  'Spring JDBC in read-plane-app' "$@"

probe apps/executor-app \
  '    <dependency><groupId>com.zaxxer</groupId><artifactId>HikariCP</artifactId></dependency>' \
  'Only the PostgreSQL JDBC driver and Flyway are allowed in the executor' \
  'connection pool in executor-app' "$@"

probe apps/executor-app \
  '    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-jdbc</artifactId></dependency>' \
  'Only the PostgreSQL JDBC driver and Flyway are allowed in the executor' \
  'Spring JDBC in executor-app' "$@"

probe modules/evidence \
  '    <dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId></dependency>' \
  'JDBC, connection pools and Flyway are allowed in the core runtime and in the Approval Authority only' \
  'JDBC driver in evidence' "$@"

# ADR-052: the Approval Authority holds an OAuth 2.0 client and its own database, and nothing that would let a
# token of the console count as an approval.
probe apps/approval-authority-app \
  '    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security-oauth2-resource-server</artifactId></dependency>' \
  'The Approval Authority signs people in but accepts no access token' \
  'token authentication in approval-authority-app' "$@"

probe apps/approval-authority-app \
  '    <dependency><groupId>io.identivyr</groupId><artifactId>remediation</artifactId><version>${project.version}</version></dependency>' \
  'Illegal IDENTIVYR module dependency' \
  'illegal module dependency approval-authority-app -> remediation' "$@"

# ADR-054: the verifier only knows the questions. What it is asked about, findings and observations, is not its business.
probe apps/access-verifier-app \
  '    <dependency><groupId>io.identivyr</groupId><artifactId>observation</artifactId><version>${project.version}</version></dependency>' \
  'Illegal IDENTIVYR module dependency' \
  'illegal module dependency access-verifier-app -> observation' "$@"

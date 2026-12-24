"""B04: every database credential of the installation, tried on every database server. verification.sh drives it.

  python3 -m gate.credentials PROJECT      the running lab with that Compose project; IDV_SECRETS is its secrets directory

A container beside the four servers tries them over TCP, with more reach than any component has. Each password is tried
with its own role and with every other role's name, so that a password used twice is seen too.
"""

import os
import subprocess
import sys
from pathlib import Path

SECRETS = Path(os.environ["IDV_SECRETS"])
# Server and database: who may enter, and with which secret.
OWN = {
    ("platform-db", "identivyr"): {"identivyr_app": "core-runtime/identivyr_app_db_password", "identivyr_migrator": "core-migration/identivyr_migrator_db_password"},
    ("approval-db", "approval"): {"approval_app": "approval-runtime/approval_app_db_password", "approval_migrator": "approval-migration/approval_migrator_db_password"},
    ("executor-db", "identivyr_executor"): {"identivyr_executor": "executor-runtime/executor_db_password", "executor_migrator": "executor-migration/executor_migrator_db_password"},
    ("postgres", "keycloak"): {"keycloak": "keycloak_db_password"},
}
# The administrators. On the three databases of the product: by their socket only, so never over TCP.
ADMINISTRATORS = {"platform-db": "platform_db_superuser_password", "approval-db": "approval_db_superuser_password",
                  "executor-db": "executor_db_superuser_password", "postgres": "postgres_superuser_password"}
# Keycloak's own server lets its administrator in over TCP. It is on a network that only Keycloak shares, and no component has this password.
KNOWN = ("postgres", "postgres", "postgres_superuser_password")
LOOP = """while read -r host database role password; do
  said="$(PGPASSWORD="$password" PGCONNECT_TIMEOUT=5 psql --no-psqlrc -tA -h "$host" -U "$role" -d "$database" -c 'select 7' 2>&1)" || true
  case "$said" in 7) echo in ;; *"no pg_hba.conf entry"*|*"rejects connection"*|*"password authentication failed"*|*"permission denied for database"*) echo refused ;; *) echo "?? $said" | tr '\\n' ' '; echo ;; esac
done"""


def main(project: str) -> int:
    def docker(*arguments: str, **options) -> str:
        return subprocess.run(["docker", *arguments], check=True, capture_output=True, text=True, **options).stdout.strip()
    secret = {name: (SECRETS / name).read_text().strip() for name in [f for own in OWN.values() for f in own.values()] + list(ADMINISTRATORS.values())}
    problems = [] if len(set(secret.values())) == len(secret) else ["two credentials have the same password"]
    roles = sorted({role for own in OWN.values() for role in own} | {"postgres"})
    tries = [(host, database, role, name) for host, own in OWN for database in (own, "postgres", "template1")
             for role in roles for name in secret]
    server = docker("ps", "-q", "-f", f"label=com.docker.compose.project={project}", "-f", "label=com.docker.compose.service=platform-db")
    probe, networks = f"{project}-gate-probe", [f"{project}_{n}" for n in ("platform-db", "approval-db", "executor-db", "admin-db")]
    subprocess.run(["docker", "rm", "-f", probe], capture_output=True)
    docker("run", "-d", "--name", probe, "--network", networks[0], "--entrypoint", "sleep", docker("inspect", "-f", "{{.Image}}", server), "600")
    try:
        for network in networks[1:]:
            docker("network", "connect", network, probe)
        # The passwords go by standard input: not in the arguments of a process.
        answers = docker("exec", "-i", probe, "sh", "-c", LOOP, input="".join(f"{h} {d} {r} {secret[n]}\n" for h, d, r, n in tries)).splitlines()
    finally:
        subprocess.run(["docker", "rm", "-f", probe], capture_output=True)
    if len(answers) != len(tries):
        problems.append(f"{len(answers)} answers for {len(tries)} attempts")
    entered = known = 0
    for (host, database, role, name), answer in zip(tries, answers):
        if (host, role, name) == KNOWN:
            known += answer == "in"
            continue
        allowed = OWN.get((host, database), {}).get(role) == name
        entered += allowed and answer == "in"
        if answer != ("in" if allowed else "refused"):
            problems.append(f"{role} with {Path(name).name} on {host}/{database}: {answer}")
    print(f"{'FAIL' if problems else 'ok  '} B04 each component's database role; it connects to every other component's database: {len(tries)} attempts with "
          f"{len(secret)} credentials on {len(ADMINISTRATORS)} servers; {entered} enter, each its own database"
          + f"\n     besides: the administrator of Keycloak's server enters it over TCP with its own password ({known} databases)" * bool(known) + "".join(f"\n     {p}" for p in problems[:20]))
    return bool(problems)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))

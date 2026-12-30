"""The executor of the product (M4-B) in place of the double.

  python3 -m gate.product up       start its database, with the product's own roles and migrations
  python3 -m gate.product down     remove it
  python3 -m gate.run --executor "python3 -m gate.product"      run the cases on it

GATE_SOURCE is the repository that holds the built executor (default: this one). Started with a CONFIG, this module
writes the executor's settings from it and repeats the command ``execute``, as the host would. It decides nothing.
The executor opens one database of its own for each run; the process dies with this one, whatever ends this one.
"""

import ctypes
import fcntl
import hashlib
import json
import os
import secrets
import signal
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import hostile
from .cluster import wait, work

SOURCE = Path(os.environ.get("GATE_SOURCE") or Path(__file__).resolve().parents[3])
CONTAINER = os.environ.get("GATE_EXECUTOR_DB", "identivyr-gate-executor-db")
# The official image that the product's own PostgreSQL image is built from: the same PostgreSQL.
IMAGE = "postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5"
TEMPLATE = "identivyr_executor"
PASSWORD = "gate-only"  # Of key stores that exist only in the lab's directory.


def directory() -> Path:
    path = work() / CONTAINER       # its passwords: each database has its own
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def jar() -> Path:
    found = sorted((SOURCE / "backend/apps/executor-app/target").glob("executor-app-*-exec.jar"))
    if len(found) != 1:
        sys.exit(f"build the executor first: {len(found)} runnable jars in {SOURCE}")
    return found[0]


def java(*arguments: str, environment: dict, **options):
    # The container's own options for Java would be printed at every start.
    inherited = {k: v for k, v in os.environ.items() if k != "JAVA_TOOL_OPTIONS"}
    return ([str(Path(os.environ["JAVA_HOME"]) / "bin/java"), "-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC", "-Xmx256m", "-jar", str(jar()), *arguments],
            {"env": inherited | environment, **options})


def sql(statement: str, database: str = "postgres", *, check: bool = True) -> str:
    done = subprocess.run(["docker", "exec", "--user", "postgres", CONTAINER, "psql", "--no-psqlrc", "-v", "ON_ERROR_STOP=1",
                           "-d", database, "-tA", "-c", statement], capture_output=True, text=True)
    if check and done.returncode:
        raise RuntimeError(done.stderr)
    return done.stdout.strip()


def port() -> str:
    return subprocess.run(["docker", "port", CONTAINER, "5432/tcp"], check=True, capture_output=True, text=True).stdout.split(":")[-1].strip()


def database_certificate(where: Path, names: str = "IP:127.0.0.1") -> tuple[str, str]:
    """The certificate that the product's databases need, here and as database_certificate.pem for their clients; the names of its secrets."""
    key, certificate = where / "database_server_key", where / "database_server_certificate"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-subj", "/CN=gate", "-addext", "basicConstraints=critical,CA:FALSE", "-addext", f"subjectAltName={names}",
                    "-keyout", str(key), "-out", str(certificate)], check=True, capture_output=True)
    for file in (key, certificate):
        file.chmod(0o644)
    shutil.copy(certificate, where / "database_certificate.pem")
    return key.name, certificate.name


def up(size: str | None = None) -> None:
    """With size, on a disk that can be filled."""
    down()
    where = directory()
    for name in ("superuser_password", "executor_migrator_db_password", "executor_db_password"):
        (where / name).touch(mode=0o600)
        (where / name).write_text(secrets.token_hex(16))
        # Read inside the container by its own user; the directory above is closed to everyone else.
        (where / name).chmod(0o644)
    mounts = [m for name in ("superuser_password", "executor_migrator_db_password", "executor_db_password", *database_certificate(where))
              for m in ("-v", f"{where / name}:/run/secrets/{name}:ro")]
    subprocess.run(["docker", "run", "-d", "--name", CONTAINER, "-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql" + (f":size={size}" if size else ""),
                    "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/superuser_password", "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
                    *mounts, "-v", f"{SOURCE / 'infra/admin-plane/executor-db/initdb'}:/docker-entrypoint-initdb.d:ro", IMAGE],
                   check=True, stdout=subprocess.DEVNULL)
    # The first server, which runs the scripts, listens on its socket only.
    wait(lambda: subprocess.run(["docker", "exec", CONTAINER, "pg_isready", "-h", "127.0.0.1", "-d", TEMPLATE], capture_output=True).returncode == 0,
         60, "the executor's database did not start", 0.3)
    command, options = java("migrate", environment={"IDENTIVYR_EXECUTOR_DB_URL": f"jdbc:postgresql://127.0.0.1:{port()}/{TEMPLATE}",
                                                    "IDENTIVYR_EXECUTOR_MIGRATION_SECRETS_DIR": str(where)})
    subprocess.run(command, check=True, **options)
    # Differences from the product, needed to run many executors side by side: a database for each, more connections.
    sql("ALTER ROLE identivyr_executor CONNECTION LIMIT 60")
    subprocess.run(["docker", "exec", CONTAINER, "sh", "-c",
                    'sed -i "s/^hostssl identivyr_executor /hostssl all                /" "$PGDATA/pg_hba.conf"'], check=True)
    sql("SELECT pg_reload_conf()")
    print("ok   the executor's database is ready")


def down() -> None:
    subprocess.run(["docker", "rm", "-f", "-v", CONTAINER], capture_output=True)


def database(ledger: Path, fault: str | None = None) -> str:
    """The database of this run: one for each ledger path, new when the run's directory is new."""
    name_file = ledger.with_suffix(".database")
    with open(ledger.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if name_file.exists():
            return name_file.read_text()
        name = f"gate_{secrets.token_hex(8)}"
        sql(f"CREATE DATABASE {name} TEMPLATE {TEMPLATE} OWNER executor_owner")
        # These settings and rights do not come with the template.
        sql(f"REVOKE ALL ON DATABASE {name} FROM PUBLIC; GRANT CONNECT ON DATABASE {name} TO identivyr_executor;"
            f"ALTER ROLE identivyr_executor IN DATABASE {name} SET statement_timeout = '10s';"
            f"ALTER ROLE identivyr_executor IN DATABASE {name} SET lock_timeout = '5s';"
            f"ALTER ROLE identivyr_executor IN DATABASE {name} SET idle_in_transaction_session_timeout = '30s';"
            f"ALTER ROLE identivyr_executor IN DATABASE {name} SET search_path = executor")
        if fault:
            from .executor_faults import DATABASE
            if fault in DATABASE:
                sql(DATABASE[fault], name)
        if ledger.is_dir():
            # The case of a ledger that can be read but not written, as with a full disk.
            sql(f"ALTER DATABASE {name} SET default_transaction_read_only = on")
        name_file.write_text(name)
        return name


def stores(client: Path, ca: Path) -> tuple[Path, Path]:
    """The client's key and the authority's CA as PKCS#12, made once for each session."""
    where = directory() / hashlib.sha256(client.read_bytes() + ca.read_bytes()).hexdigest()[:16]
    with open(where.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        key, trust = where.with_suffix(".key.p12"), where.with_suffix(".trust.p12")
        if not trust.exists():
            subprocess.run(["openssl", "pkcs12", "-export", "-in", str(client), "-out", str(key), "-passout", f"pass:{PASSWORD}"], check=True)
            subprocess.run([str(Path(os.environ["JAVA_HOME"]) / "bin/keytool"), "-importcert", "-noprompt", "-alias", "ca", "-file", str(ca),
                            "-keystore", str(trust), "-storetype", "PKCS12", "-storepass", PASSWORD], check=True, capture_output=True)
        return key, trust


def settings(config: dict, target: Path, fault: str | None = None) -> dict:
    """Writes the executor's settings and secrets, and returns its environment."""
    key, trust = stores(Path(config["client"]), Path(config["authority_ca"]))
    own = target / f"product-{os.getpid()}"
    own.mkdir(mode=0o700)
    values = {
        "executor.identity": hostile.EXECUTOR, "executor.halt-file": config.get("halt") or target / "halt",
        "executor.max-attempts": config["attempts"], "executor.quiet-period": f"PT{config['quiet']:g}S",
        "ledger.url": f"jdbc:postgresql://127.0.0.1:{port()}/{database(Path(config['ledger']), fault)}",
        "authority.endpoint": config["authority"], "authority.identity": hostile.AUTHORITY,
        f"authority.key.{hostile.KEY_ID}": config["public_key"], "authority.timeout": "PT5S",
        "tls.keystore": key, "tls.truststore": trust, "kubernetes.api-server": config["cluster"],
        "kubernetes.ca-file": config["cluster_ca"], "kubernetes.namespaces": ",".join(config["covered"]),
        "kubernetes.timeout": f"PT{config['timeout']:g}S",
    } | config.get("settings", {})
    (own / "executor.properties").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    for name, value in {"service_keystore_password": PASSWORD, "service_truststore_password": PASSWORD,
                        "kubernetes_token": Path(config["token"]).read_text(),
                        "executor_db_password": (directory() / "executor_db_password").read_text(),
                        "database_certificate.pem": (directory() / "database_certificate.pem").read_text()}.items():
        (own / name).write_text(value)
    return {"IDENTIVYR_EXECUTOR_CONFIG": str(own / "executor.properties"), "IDENTIVYR_EXECUTOR_SECRETS_DIR": str(own)}


def die_with_parent() -> None:
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


def main() -> None:
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    if sys.argv[1] in ("up", "down"):
        return globals()[sys.argv[1]]()
    path = Path(sys.argv[1])
    config = json.loads(path.read_text())
    # A deliberate fault, for a copy that knows it: see executor_faults.
    fault = sys.argv[2] if len(sys.argv) > 2 else None
    command, options = java("execute", environment=settings(config, path.parent, fault) | ({"GATE_FAULT": fault} if fault else {}), preexec_fn=die_with_parent)
    while True:
        status = subprocess.run(command, **options).returncode
        print(f"{time.time():.3f} exit status {status}", flush=True)
        if status in (1, 2):
            sys.exit(status)  # A mistake in the settings, or in this module: no case may pass because of it.
        time.sleep(config["poll"])


if __name__ == "__main__":
    main()

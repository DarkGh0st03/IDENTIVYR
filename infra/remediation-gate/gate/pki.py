"""Keys, certificates and Ed25519 signatures, all made by the openssl command at each start."""

import subprocess
from pathlib import Path


def openssl(*arguments: str, data: bytes | None = None) -> bytes:
    done = subprocess.run(["openssl", *arguments], input=data, capture_output=True)
    if done.returncode != 0:
        raise RuntimeError(f"openssl {arguments[0]} failed: {done.stderr.decode()[-300:]}")
    return done.stdout


class Authority:
    """A certificate authority of the lab, in a directory of its own."""

    def __init__(self, directory: Path, name: str):
        self.directory, self.name = directory, name
        directory.mkdir(parents=True, exist_ok=True)
        self.certificate = directory / f"{name}.crt"
        self._key = directory / f"{name}.key"
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
                "-subj", f"/CN=IDENTIVYR gate {name}", "-keyout", str(self._key), "-out", str(self.certificate),
                "-addext", "keyUsage=critical,keyCertSign", "-addext", "basicConstraints=critical,CA:TRUE")

    def issue(self, name: str, *alternative_names: str) -> Path:
        """A leaf certificate and its key, in one PEM file."""
        key, request, extensions, out = (self.directory / f"{name}.{s}" for s in ("key", "csr", "ext", "pem"))
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", f"/CN={name}",
                "-keyout", str(key), "-out", str(request))
        extensions.write_text(f"subjectAltName={','.join(alternative_names)}\nbasicConstraints=critical,CA:FALSE\n")
        certificate = openssl("x509", "-req", "-in", str(request), "-CA", str(self.certificate), "-CAkey", str(self._key),
                              "-days", "2", "-extfile", str(extensions))
        out.write_bytes(certificate + key.read_bytes())
        out.chmod(0o600)
        return out


class SigningKey:
    """An Ed25519 key pair in files."""

    def __init__(self, path: Path, pem: bytes | None = None):
        self.path = path
        if pem is not None:
            path.write_bytes(pem)
        elif not path.exists():
            openssl("genpkey", "-algorithm", "ed25519", "-out", str(path))
        path.chmod(0o600)
        self.public = path.with_suffix(".pub")
        openssl("pkey", "-in", str(path), "-pubout", "-out", str(self.public))

    def sign(self, data: bytes) -> bytes:
        # openssl reads the input of a one-shot algorithm twice, so it must be a file.
        message = self.path.with_suffix(".in")
        message.write_bytes(data)
        return openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(self.path), "-in", str(message))


def verify(public: Path, data: bytes, signature: bytes) -> bool:
    message, detached = public.with_suffix(".msg"), public.with_suffix(".sig")
    message.write_bytes(data)
    detached.write_bytes(signature)
    return subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(public), "-in", str(message),
                           "-sigfile", str(detached)], capture_output=True).returncode == 0

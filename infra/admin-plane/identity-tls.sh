#!/usr/bin/env bash
# The certificate of the admin Keycloak, and the authority that signs it (SR-014, ADR-064).
#
#   identity-tls.sh DIRECTORY     creates what is missing, and a new certificate when the present one is near its end
#
#   DIRECTORY/ca.pem              the authority's certificate: for the core, the Approval Authority and the browsers
#   DIRECTORY/ca.key              its key: read by this script only, mounted in no container
#   DIRECTORY/server/tls.{pem,key}  Keycloak's own. The directory is mounted: Keycloak sees a new pair without a restart
#
# The authority can sign only for localhost, the names that end in .localhost and 127.0.0.1 (name constraints), so that a browser that trusts it trusts it for
# nothing else, even if the key is stolen.
set -euo pipefail

directory="${1:?usage: identity-tls.sh DIRECTORY}"
command -v openssl >/dev/null 2>&1 || { echo "FAIL: openssl is required" >&2; exit 1; }
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
run() {
  local said
  said="$(MSYS_NO_PATHCONV=1 openssl "$@" 2>&1)" || { echo "FAIL: openssl $1: $said" >&2; exit 1; }
}

umask 077
mkdir -p "$directory/server"
chmod 700 "$directory" "$directory/server"
work="$(mktemp -d "$directory/.new.XXXXXX")"
trap 'rm -rf "$work"' EXIT

if [[ ! -s "$directory/ca.key" || ! -s "$directory/ca.pem" ]]; then
  run req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1825 -subj "/CN=IDENTIVYR lab, this computer only" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:localhost,permitted;IP:127.0.0.1/255.255.255.255" \
    -keyout "$(native "$work/ca.key")" -out "$(native "$work/ca.pem")"
  chmod 644 "$work/ca.pem"
  # A certificate of the authority before would be refused from now on.
  rm -f "$directory/server/tls.key" "$directory/server/tls.pem"
  mv "$work/ca.key" "$directory/ca.key"
  mv "$work/ca.pem" "$directory/ca.pem"
  echo "Authority for the admin Keycloak's certificate created: import $directory/ca.pem in the browsers of the people who sign in."
fi

if ! MSYS_NO_PATHCONV=1 openssl x509 -checkend 0 -noout -in "$(native "$directory/ca.pem")" >/dev/null 2>&1; then
  echo "FAIL: the authority in $directory has expired: make a new one (docs/channels.md, section 3)" >&2
  exit 1
fi

# 30 days before the end there is time to notice; Keycloak reads the pair again by itself.
if [[ ! -s "$directory/server/tls.key" ]] || ! MSYS_NO_PATHCONV=1 openssl x509 -checkend 2592000 -noout -in "$(native "$directory/server/tls.pem")" >/dev/null 2>&1; then
  cat > "$work/extensions" <<'EXTENSIONS'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXTENSIONS
  run req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=localhost" \
    -keyout "$(native "$work/tls.key")" -out "$(native "$work/request")"
  run x509 -req -in "$(native "$work/request")" -CA "$(native "$directory/ca.pem")" -CAkey "$(native "$directory/ca.key")" \
    -set_serial "0x$(openssl rand -hex 16 | sed 's/^./1/')" -days 365 -extfile "$(native "$work/extensions")" -out "$(native "$work/tls.pem")"
  # As the passwords: the container's own user reads them, and the directory is private.
  chmod 644 "$work/tls.key" "$work/tls.pem"
  mv "$work/tls.key" "$directory/server/tls.key"
  mv "$work/tls.pem" "$directory/server/tls.pem"
  echo "Certificate of the admin Keycloak created, valid for 365 days."
fi
chmod 755 "$directory/server"

#!/usr/bin/env bash
# Prepares a Claude Code cloud container (root, Docker installed but stopped) and runs validate.py in it.
#
#   tools/validation/cloud.sh setup           pinned tools, Docker, images, unprivileged user (safe to repeat)
#   tools/validation/cloud.sh run [REF] ...   setup, then validate.py run with the same arguments, as that user
#   tools/validation/cloud.sh status|compare  validate.py status|compare in the same place
#
# Every version, digest and checksum comes from the files that already pin it (ci.yml, .nvmrc, versions.env,
# the Compose files); nothing is pinned here. For a cloud container only: it starts Docker and adds a user.
set -euo pipefail

REPOSITORY="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOOLS=/opt/identivyr-tools
RUNNER=idv
RUNNER_REPOSITORY="/home/$RUNNER/identivyr"
CI="$REPOSITORY/.github/workflows/ci.yml"

fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "note $*" >&2; }

ci_value() { # name: a value of the workflow's env block
  local value
  value="$(sed -n "s/^  $1: \"\(.*\)\"$/\1/p" "$CI")"
  [[ -n "$value" ]] || fail "$1 not found in ci.yml"
  printf '%s' "$value"
}

fetch() { # url sha256 file
  [[ -f "$3" ]] && echo "$2  $3" | sha256sum --check --status && return
  curl -sSfL --retry 3 -o "$3.part" "$1" || fail "could not download $1"
  echo "$2  $3.part" | sha256sum --check --status || fail "checksum of $1"
  mv "$3.part" "$3"
}

install_tools() {
  local dl="$TOOLS/downloads" node version
  mkdir -p "$dl" "$TOOLS/bin" "$TOOLS/jdk" "$TOOLS/node"
  fetch "$(ci_value TEMURIN_URL)" "$(ci_value TEMURIN_SHA256)" "$dl/jdk.tar.gz"
  node="node-v$(tr -d 'v\r\n ' < "$REPOSITORY/frontend/.nvmrc")-linux-x64.tar.xz"
  version="${node#node-}"; version="${version%-linux-x64.tar.xz}"
  # nodejs.org publishes the checksums beside the archive, over TLS: the same trust as actions/setup-node.
  fetch "https://nodejs.org/dist/$version/$node" \
    "$(curl -sSfL "https://nodejs.org/dist/$version/SHASUMS256.txt" | awk -v f="$node" '$2 == f { print $1 }')" "$dl/$node"
  version="$(ci_value OSV_SCANNER_VERSION)"
  fetch "https://github.com/google/osv-scanner/releases/download/v$version/osv-scanner_linux_amd64" \
    "$(ci_value OSV_SCANNER_SHA256)" "$dl/osv-scanner"
  version="$(ci_value GITLEAKS_VERSION)"
  fetch "https://github.com/gitleaks/gitleaks/releases/download/v$version/gitleaks_${version}_linux_x64.tar.gz" \
    "$(ci_value GITLEAKS_SHA256)" "$dl/gitleaks.tar.gz"
  version="$(ci_value TRIVY_VERSION)"
  fetch "https://github.com/aquasecurity/trivy/releases/download/v$version/trivy_${version}_Linux-64bit.tar.gz" \
    "$(ci_value TRIVY_SHA256)" "$dl/trivy.tar.gz"
  # shellcheck source=/dev/null
  source "$REPOSITORY/infra/kubernetes-lab/versions.env"
  fetch "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64" "$KIND_SHA256_LINUX_AMD64" "$dl/kind"
  fetch "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" "$KUBECTL_SHA256_LINUX_AMD64" "$dl/kubectl"
  # Unpacked again only when a download is newer: a changed pin replaces the tool.
  [[ "$TOOLS/jdk/release" -nt "$dl/jdk.tar.gz" ]] || { rm -rf "$TOOLS/jdk"; mkdir "$TOOLS/jdk"; tar xzmf "$dl/jdk.tar.gz" -C "$TOOLS/jdk" --strip-components=1; }
  [[ "$TOOLS/node/bin/node" -nt "$dl/$node" ]] || { rm -rf "$TOOLS/node"; mkdir "$TOOLS/node"; tar xJmf "$dl/$node" -C "$TOOLS/node" --strip-components=1; }
  tar xzf "$dl/gitleaks.tar.gz" -C "$TOOLS/bin" gitleaks
  tar xzf "$dl/trivy.tar.gz" -C "$TOOLS/bin" trivy
  install -m 755 "$dl/osv-scanner" "$dl/kind" "$dl/kubectl" "$TOOLS/bin/"
}

start_docker() {
  docker info >/dev/null 2>&1 && return
  nohup dockerd > /var/log/dockerd.log 2>&1 &
  local _
  for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && return; sleep 1; done
  tail -n 20 /var/log/dockerd.log >&2
  fail "Docker did not start"
}

pull_images() {
  local image digest mirror
  while read -r image; do
    docker image inspect "$image" >/dev/null 2>&1 && continue
    docker pull -q "$image" >/dev/null 2>&1 && continue
    # Keycloak publishes the same image on Docker Hub. Pulled by the pinned digest, it is the same bytes.
    [[ "$image" == quay.io/keycloak/keycloak:*@sha256:* ]] || fail "could not pull $image"
    digest="${image#*@}"
    mirror="docker.io/keycloak/keycloak@$digest"
    docker pull -q "$mirror" >/dev/null || fail "could not pull $image, nor $mirror"
    docker tag "$mirror" "${image%@*}"
    docker image inspect "$image" >/dev/null || fail "$mirror does not answer for $image"
    note "quay.io not reachable: Keycloak pulled from Docker Hub by the same digest"
  done < <(cd "$REPOSITORY" && grep -rhoE '[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' infra backend \
    --include='*.yaml' --include=Dockerfile --include='*.env' --include='*.java' | sort -u)
}

# The images the labs build themselves (built-images.env). A build container cannot reach this container's proxy and does not
# trust its certificate authority, so the repository's Dockerfile is built here with both given to its RUN
# steps as mounts, which leave nothing in the image. The Dockerfile, its pins and its packages are otherwise
# unchanged. The labs and the image gate then use these images (IDV_LAB_PREBUILT_IMAGES) instead of building.
# Rebuilt without cache when the Dockerfile or a file it copies changes, and every day: the packages are upgraded at build time.
build_images() { # commit
  local commit="$1" name image context key work mounts dockerfile file base
  for name in $(git -C "$REPOSITORY" show "$commit:infra/admin-plane/built-images.env" | sed -n 's/^\([A-Z0-9_]*\)_IMAGE=.*/\1/p'); do
    image="$(git -C "$REPOSITORY" show "$commit:infra/admin-plane/built-images.env" | sed -n "s/^${name}_IMAGE=//p")"
    context="$(git -C "$REPOSITORY" show "$commit:infra/admin-plane/built-images.env" | sed -n "s/^${name}_CONTEXT=//p")"
    dockerfile="$(git -C "$REPOSITORY" show "$commit:$context/Dockerfile")"
    key="$(for file in Dockerfile $(awk '/^(COPY|ADD) / && !/ --from=/ { for (i = 2; i < NF; i++) if ($i !~ /^--/) print $i }' <<< "$dockerfile"); do
      git -C "$REPOSITORY" rev-parse --verify "$commit:$context/$file" || exit 1
    done | sha256sum | cut -c1-40)-$(date -u +%F)" || fail "cannot identify the files of $image"
    [[ "$(docker image inspect -f '{{index .Config.Labels "io.identivyr.cloud-build"}}' "$image" 2>/dev/null)" == "$key" ]] && continue
    work="$(mktemp -d)"
    mkdir "$work/context"
    git -C "$REPOSITORY" archive "$commit:$context" | tar xf - -C "$work/context"
    mounts="--mount=type=secret,mode=0444,id=ca,target=/etc/apk/ca.pem --mount=type=secret,mode=0444,id=ca,target=/run/proxy-ca.pem"
    mounts+=" --mount=type=secret,mode=0444,id=apt,target=/etc/apt/apt.conf.d/99proxy --mount=type=secret,mode=0444,id=sources,target=/etc/apt/sources.list.d/debian.sources"
    mounts+=" --mount=type=secret,mode=0444,id=apk,target=/etc/apk/repositories"
    sed "s|^RUN |RUN $mounts export SSL_CERT_FILE=/run/proxy-ca.pem; |" "$work/context/Dockerfile" > "$work/Dockerfile"
    printf 'Acquire::https::CAInfo "/run/proxy-ca.pem";\n' > "$work/apt"
    # The last stage's own package sources: Debian's over TLS, because the proxy accepts nothing else, and
    # Alpine's from the mirror this container may reach. Signatures are checked as always.
    base="$(sed -n 's/^FROM \([^ ]*\).*/\1/p' "$work/Dockerfile" | tail -n 1)"
    docker run --rm --entrypoint cat "$base" /etc/apt/sources.list.d/debian.sources 2>/dev/null | sed 's|http://|https://|' > "$work/sources" || true
    docker run --rm --entrypoint cat "$base" /etc/apk/repositories 2>/dev/null | sed 's|//cdn\.alpinelinux|//dl-cdn.alpinelinux|' > "$work/apk" || true
    docker build -q --no-cache --network host --build-arg "https_proxy=${HTTPS_PROXY:-}" --build-arg "HTTPS_PROXY=${HTTPS_PROXY:-}" \
      --secret "id=ca,src=${SSL_CERT_FILE:-/etc/ssl/certs/ca-certificates.crt}" --secret "id=apt,src=$work/apt" --secret "id=sources,src=$work/sources" --secret "id=apk,src=$work/apk" \
      --label "io.identivyr.cloud-build=$key" -t "$image" -f "$work/Dockerfile" "$work/context" >/dev/null \
      || fail "could not build $image: the environment must allow dl-cdn.alpinelinux.org and deb.debian.org"
    rm -rf "$work"
  done
}

create_runner() {
  id "$RUNNER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$RUNNER"
  getent group docker >/dev/null || groupadd docker
  usermod -aG docker "$RUNNER"
  chgrp docker /var/run/docker.sock
  chmod 660 /var/run/docker.sock
  # The container's proxy has a certificate authority of its own, in a directory only root can read.
  if [[ -r "${SSL_CERT_FILE:-}" ]]; then install -m 644 "$SSL_CERT_FILE" "$TOOLS/ca-bundle.crt"; fi
  sudo -u "$RUNNER" git config --global --replace-all safe.directory "$REPOSITORY"
  sudo -u "$RUNNER" git config --global --add safe.directory "$REPOSITORY/.git"
}

as_runner() { # command... : with the tools, the proxy settings of this container and nothing else of root's
  local keep=PATH,JAVA_HOME,IDV_KIND,IDV_KUBECTL,IDV_LAB_INGEST_BIND,IDV_LAB_PREBUILT_IMAGES,IDV_K8S_KIND_CONFIG,IDV_OSV_FLAGS,IDV_EXCEPTIONS_MODE
  keep+=,JAVA_TOOL_OPTIONS,_JAVA_OPTIONS,HTTPS_PROXY,https_proxy,NO_PROXY,no_proxy,SSL_CERT_FILE,NODE_EXTRA_CA_CERTS
  export JAVA_HOME="$TOOLS/jdk" PATH="$TOOLS/jdk/bin:$TOOLS/node/bin:$TOOLS/bin:$PATH"
  export IDV_KIND="$TOOLS/bin/kind" IDV_KUBECTL="$TOOLS/bin/kubectl" IDV_LAB_INGEST_BIND=gateway IDV_LAB_PREBUILT_IMAGES=1
  export IDV_EXCEPTIONS_MODE="${IDV_EXCEPTIONS_MODE:-accepted-only}"
  if [[ -f "$TOOLS/ca-bundle.crt" ]]; then export SSL_CERT_FILE="$TOOLS/ca-bundle.crt" NODE_EXTRA_CA_CERTS="$TOOLS/ca-bundle.crt"; fi
  # Kubernetes 1.35+ refuses a cgroup v1 host by default.
  if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then export IDV_K8S_KIND_CONFIG=kind-config-restricted-host.yaml; fi
  # The OSV API may be blocked while its database is not: the same advisories, downloaded at each scan.
  if ! curl -sS -o /dev/null --max-time 10 https://api.osv.dev/ 2>/dev/null; then
    export IDV_OSV_FLAGS="--offline-vulnerabilities --download-offline-databases"
  fi
  (cd "/home/$RUNNER" && sudo -u "$RUNNER" --preserve-env="$keep" env HOME="/home/$RUNNER" "PATH=$PATH" "$@")
}

setup() {
  [[ "$(id -u)" == 0 && "$(uname -s)" == Linux ]] || fail "cloud.sh is for a cloud container, as root; elsewhere use validate.py"
  local started=$SECONDS
  install_tools & local tools=$!
  start_docker
  pull_images
  wait "$tools" || fail "the tools could not be installed"
  create_runner
  echo "Ready in $((SECONDS - started)) s."
}

validate() {
  local command="$1" ref commit
  shift
  ref=HEAD
  if [[ "$command" != compare && $# -gt 0 && "$1" != -* ]]; then ref="$1"; shift; fi
  if [[ ! -d "$RUNNER_REPOSITORY/.git" ]]; then as_runner git clone -q --no-checkout "$REPOSITORY" "$RUNNER_REPOSITORY"; fi
  # Commits only: what is validated is what can be pushed.
  if [[ "$command" == compare ]]; then
    local commits=()
    for ref in "$@"; do commits+=("$(git -C "$REPOSITORY" rev-parse --verify "$ref^{commit}")"); done
    set -- "${commits[@]}"
  else
    commit="$(git -C "$REPOSITORY" rev-parse --verify "$ref^{commit}")"
    if [[ "$command" == run ]]; then build_images "$commit"; fi
    as_runner git -C "$RUNNER_REPOSITORY" fetch -q "$REPOSITORY" "$commit"
    set -- "$commit" "$@"
  fi
  # The runner is the one of this checkout, also when an older tree is validated.
  install -o "$RUNNER" -d "/home/$RUNNER/runner/tools/validation"
  install -o "$RUNNER" -m 755 "$REPOSITORY/tools/validation/validate.py" "/home/$RUNNER/runner/tools/validation/validate.py"
  as_runner env IDV_REPOSITORY="$RUNNER_REPOSITORY" python3 "/home/$RUNNER/runner/tools/validation/validate.py" "$command" "$@"
}

# In braces, so that bash has read all of it before a run of several minutes: the file may change meanwhile.
{
  case "${1:-}" in
    setup) setup ;;
    run) shift; setup; validate run "$@" ;;
    status|compare) validate "$@" ;;
    *) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
  esac
  exit
}

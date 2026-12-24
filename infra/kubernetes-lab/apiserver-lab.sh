#!/usr/bin/env bash
# A disposable Kubernetes API server without nodes, for the differential harness (M2-5): etcd, kube-apiserver with the
# authorizers Node,RBAC, and the controllers that RBAC and ServiceAccounts need. No container, no Kind; ready in seconds.
# Linux amd64 only. Everything listens on 127.0.0.1. Keys are made for one laboratory and never leave its directory.
#
#   apiserver-lab.sh up VERSION PORT DIRECTORY     VERSION: v1.37.0 or v1.36.8; uses PORT, PORT+1 and PORT+2
#   apiserver-lab.sh down DIRECTORY                stops the processes and deletes the directory
#
# The kubeconfig of the administrator is DIRECTORY/admin.conf. Binaries are kept in $IDENTIVYR_LAB_BIN
# (default ~/.cache/identivyr-kubernetes-lab) and are checked against the published SHA-256 values below before each start.
set -euo pipefail

ETCD=v3.6.6
declare -A SHA256=(
  [etcd]=887afaa4a99f22d802ccdfbe65730a5e79aa5c9ce2c8799c67e9d804c50ecedb
  [v1.37.0/kube-apiserver]=6207beb6d74effa86ccfdbd624c1699477755993d6056e41f90b65e6341b7f78
  [v1.37.0/kube-controller-manager]=4eb2466c5cd28e2d9c3feef812663b05206581101809af8c26c38de5f664c6d3
  [v1.37.0/kubectl]=6129359f4e1f3848a5572ccb0b26cf28b8ca08cef38c95a765b2f64a2c961a2f
  [v1.36.8/kube-apiserver]=d2a2d144a856a4cba0fdd1e590f22428103699df538c6dd56c9054c4369e95ee
  [v1.36.8/kube-controller-manager]=ab956130a9abbd208c3d826844286f55dd66a0800e0ca2ad9c97a596e30cd02d
  [v1.36.8/kubectl]=ce77dd448bc306a1dee7b5913fa805b2dd1d6039340b8032b17be1b1c0c79f4d
)
BIN="${IDENTIVYR_LAB_BIN:-$HOME/.cache/identivyr-kubernetes-lab}"

fail() { echo "FAIL $1" >&2; exit 1; }

fetch() { # key url
  local file="$BIN/$1"
  [[ -f "$file" ]] || { mkdir -p "$(dirname "$file")"; curl --fail --silent --show-error --location --output "$file.part" "$2"; mv "$file.part" "$file"; }
  echo "${SHA256[$1]}  $file" | sha256sum --check --status || fail "$file is not the published file"
}

certificate() { # name subject extensions
  openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "$2" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -out "$1.crt" -days 7 \
    -extfile <(printf '%s\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n' "$3") 2>/dev/null
}

background() { # directory name command...
  local directory="$1" name="$2"
  shift 2
  nohup "$@" >"$directory/$name.log" 2>&1 &
  echo $! >"$directory/$name.pid"
}

up() { # version port directory
  local version="$1" port="$2" directory="$3" binary
  [[ -n "${SHA256[$version/kube-apiserver]:-}" ]] || fail "unknown version $version"
  [[ ! -e "$directory" ]] || fail "$directory exists: a laboratory starts in a new directory"
  fetch etcd "https://github.com/etcd-io/etcd/releases/download/$ETCD/etcd-$ETCD-linux-amd64.tar.gz"
  for binary in kube-apiserver kube-controller-manager kubectl; do
    fetch "$version/$binary" "https://dl.k8s.io/release/$version/bin/linux/amd64/$binary"
    chmod +x "$BIN/$version/$binary"
  done
  umask 077
  mkdir -p "$directory/pki"
  directory="$(cd "$directory" && pwd)"
  tar -xzf "$BIN/etcd" -C "$directory" --strip-components=1 "etcd-$ETCD-linux-amd64/etcd"
  cd "$directory/pki"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj /CN=identivyr-lab-ca -days 7 \
    -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
  certificate server /CN=kube-apiserver "subjectAltName=IP:127.0.0.1,DNS:localhost"
  certificate admin "/O=system:masters/CN=identivyr-lab-admin" extendedKeyUsage=clientAuth
  openssl genrsa -out accounts.key 2048 2>/dev/null
  openssl rsa -in accounts.key -pubout -out accounts.pub 2>/dev/null
  cat >"$directory/admin.conf" <<EOF
{"apiVersion": "v1", "kind": "Config", "current-context": "lab",
 "clusters": [{"name": "lab", "cluster": {"server": "https://127.0.0.1:$port", "certificate-authority": "$PWD/ca.crt"}}],
 "users": [{"name": "admin", "user": {"client-certificate": "$PWD/admin.crt", "client-key": "$PWD/admin.key"}}],
 "contexts": [{"name": "lab", "context": {"cluster": "lab", "user": "admin"}}]}
EOF
  local store="http://127.0.0.1:$((port + 1))" peer="http://127.0.0.1:$((port + 2))"
  background "$directory" etcd "$directory/etcd" --data-dir "$directory/data" --unsafe-no-fsync --listen-client-urls "$store" \
    --advertise-client-urls "$store" --listen-peer-urls "$peer" --initial-advertise-peer-urls "$peer" --initial-cluster "default=$peer"
  background "$directory" kube-apiserver "$BIN/$version/kube-apiserver" --etcd-servers="$store" --secure-port="$port" \
    --bind-address=127.0.0.1 --advertise-address=127.0.0.1 --endpoint-reconciler-type=none --service-cluster-ip-range=10.96.0.0/16 \
    --authorization-mode=Node,RBAC --client-ca-file=ca.crt --tls-cert-file=server.crt --tls-private-key-file=server.key \
    --service-account-issuer=https://identivyr-lab --service-account-key-file=accounts.pub --service-account-signing-key-file=accounts.key
  local _
  for _ in $(seq 1 120); do
    curl --silent --noproxy '*' --cacert ca.crt --cert admin.crt --key admin.key "https://127.0.0.1:$port/readyz" | grep -qx ok && break
    kill -0 "$(cat "$directory/kube-apiserver.pid")" 2>/dev/null || { tail -n 5 "$directory/kube-apiserver.log" >&2; fail "the API server ended"; }
    sleep 0.5
  done
  background "$directory" kube-controller-manager "$BIN/$version/kube-controller-manager" --kubeconfig="$directory/admin.conf" \
    --service-account-private-key-file=accounts.key --root-ca-file=ca.crt --leader-elect=false --secure-port=0 \
    --controllers=clusterrole-aggregation-controller,serviceaccount-controller,namespace-controller
  echo "ready: KUBECTL=$BIN/$version/kubectl kubeconfig $directory/admin.conf"
}

down() { # directory
  local name pid
  [[ -f "$1/admin.conf" && -d "$1/pki" ]] || fail "$1 is not a laboratory of this script"
  for name in kube-controller-manager kube-apiserver etcd; do
    [[ -f "$1/$name.pid" ]] || continue
    pid="$(cat "$1/$name.pid")"
    # Only a process that is still this program: a number can be used again.
    [[ "$(ps -o comm= -p "$pid" 2>/dev/null)" == "${name:0:15}" ]] && kill "$pid"
    for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
  done
  rm -rf "$1"
}

case "${1:-}" in
  up) [[ $# == 4 ]] || fail "usage: up VERSION PORT DIRECTORY"; up "$2" "$3" "$4" ;;
  down) [[ $# == 2 ]] || fail "usage: down DIRECTORY"; down "$2" ;;
  *) sed -n '2,11p' "$0"; exit 2 ;;
esac

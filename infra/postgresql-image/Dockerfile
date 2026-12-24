# IDENTIVYR: the PostgreSQL image of every lab: the admin PostgreSQL, the platform database and the
# disposable target of PostgreSQL discovery. One image to patch and to scan.
#
# Why it is built here: no official PostgreSQL 18.7 image is free of CRITICAL or HIGH findings with a fix.
# All of them ship a gosu built with Go 1.24.6 (30 findings), and the Alpine one a BusyBox older than its fix
# (3 findings). PostgreSQL itself is not rebuilt: it is the one of the official image, pinned by digest.
#
# - gosu: the same release (1.20) as the official image, from the commit of its tag, built with a corrected
#   Go. The Go checksum database verifies the module.
# - Alpine packages: upgraded at build time, as in infra/read-plane/Dockerfile.
#
# The built image has no registry digest: scan-images.sh builds it from infra/admin-plane/built-images.env
# and gates it with no exception possible. Return to the official image when one passes the gate.
# After a change here, raise the revision (-rN) of the tag in built-images.env and in both compose.yaml files.
FROM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS gosu
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
# Tag 1.20 of github.com/tianon/gosu.
RUN go install -ldflags '-s -w' github.com/tianon/gosu@29b939aa5bd4dc588af765b8248f6e39150d2565

FROM postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5
RUN apk upgrade --no-cache
COPY --from=gosu /go/bin/gosu /usr/local/bin/gosu
# As the official image checks its own: the binary runs, and drops privileges.
RUN gosu --version && gosu nobody true

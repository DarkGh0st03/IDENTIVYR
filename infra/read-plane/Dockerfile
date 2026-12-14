# IDENTIVYR M1.3: the read plane's runtime image, one container per discovery target on that target's
# network (ADR-040 §5). The read-plane jar is not baked in: it is mounted read-only at run time.
#
# Base: the official Eclipse Adoptium image (Temurin 25.0.5.1+2, the JDK the build uses), pinned by its
# multi-architecture index digest (provenance checked 2026-12-13). The Alpine packages are upgraded at build
# time, so security fixes published after the base image (busybox, OpenSSL) are applied without waiting for
# an upstream rebuild. The built image has no registry digest: scan-images.sh builds it from
# infra/admin-plane/built-images.env and gates it with no exception possible.
FROM eclipse-temurin:25-jre-alpine@sha256:69c2a26e9894016e274c880fa542956d005b3755f84db765145185e87405bd89

RUN apk upgrade --no-cache

# IDENTIVYR M1.3 lab: the Samba AD domain controller that is the target of Active Directory discovery.
# Lab only, synthetic data only, never joined to or replicated with a real directory. Built from the E-02a
# image definition: base image pinned by digest, Samba packages pinned to exact Debian versions. Built
# locally (identivyr-ad-dc:m1.3) and scanned with a failing gate (infra/admin-plane/scan-images.sh).
# The other packages are upgraded from the Debian security archive at build time (apt-get upgrade): fixes
# published after the base image (for example glibc, zstd) are applied without waiting for a new base.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# deb13u3: the Debian security update that replaced deb13u2 on the security mirror (December 2026; deb13u2
# replaced the deb13u1 that E-02a pinned). A pin that no longer resolves fails the build: it is never
# loosened silently, only moved deliberately to the published security update.
ARG SAMBA_VERSION=2:4.22.11+dfsg-0+deb13u3
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      samba-ad-dc=${SAMBA_VERSION} samba-ad-provision=${SAMBA_VERSION} samba=${SAMBA_VERSION} \
      winbind=${SAMBA_VERSION} ldb-tools ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/samba/smb.conf

COPY --chmod=0755 entrypoint.sh /usr/local/sbin/idv-ad-entrypoint
ENTRYPOINT ["/usr/local/sbin/idv-ad-entrypoint"]

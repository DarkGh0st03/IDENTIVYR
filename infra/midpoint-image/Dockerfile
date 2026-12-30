# IDENTIVYR: midPoint 4.11.2 with corrected libraries, for the lab only (mandate AP, study E-08).
#
# Why it is built here: no official midPoint image is free of CRITICAL or HIGH findings with a fix. The Alpine
# one has two, both in midpoint.jar: tomcat-embed-core 11.0.27 (CVE-2026-118028, fixed in 11.0.29) and
# spring-boot-security 4.1.2 (CVE-2026-59414, fixed in 4.1.3).
#
# - midpoint.jar: every Spring Boot library becomes 4.1.3 and every Tomcat library 11.0.29, from Maven Central,
#   each with its digest in libraries.sha256 (the one Maven Central publishes). Nothing else in it changes:
#   Spring Framework stays 7.0.10 and Spring Security 7.1.2, one release behind those Spring Boot 4.1.3 names.
# - Alpine packages: upgraded at build time, as in infra/read-plane/Dockerfile.
#
# This is not the producer's midPoint: its signature on midpoint.jar is gone, and midPoint says "unofficial build".
# It is never pushed to a registry. Return to the official image when one passes the gate.
#
# The built image has no registry digest: scan-images.sh builds it from infra/admin-plane/built-images.env
# and gates it with no exception possible. After a change here, raise the revision (-rN) of the tag there.
FROM evolveum/midpoint:4.11.2-alpine@sha256:8be874f159312967799b55e9b1e22378aa0138cee7e54a549fd5f7028c42b195 AS corrected
USER root
WORKDIR /work
COPY libraries.sha256 CorrectMidpoint.java /work/
# Maven Central limits how many files one address may ask for. A file it refuses comes from the copy of Maven
# Central that Google keeps. Where it comes from does not matter: the digest decides.
RUN mkdir libraries && while read -r digest file; do \
      artifact="${file%-*}"; version="${file##*-}"; version="${version%.jar}"; \
      case "$artifact" in tomcat-embed-*) group=org/apache/tomcat/embed ;; *) group=org/springframework/boot ;; esac; \
      path="maven2/$group/$artifact/$version/$file"; \
      curl -fsS -o "libraries/$file" "https://repo1.maven.org/$path" \
        || curl -fsS --retry 5 -o "libraries/$file" "https://maven-central.storage-download.googleapis.com/$path" \
        || exit 1; \
    done < libraries.sha256 && cd libraries && sha256sum -c ../libraries.sha256
RUN java CorrectMidpoint.java /opt/midpoint/lib/midpoint.jar libraries midpoint.jar

FROM evolveum/midpoint:4.11.2-alpine@sha256:8be874f159312967799b55e9b1e22378aa0138cee7e54a549fd5f7028c42b195
USER root
RUN apk upgrade --no-cache
COPY --from=corrected --chown=midpoint:midpoint /work/midpoint.jar /opt/midpoint/lib/midpoint.jar
USER midpoint

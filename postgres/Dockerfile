# Official PostgreSQL Alpine image with two security fixes:
#  - Alpine packages upgraded to the current patch releases.
#  - gosu removed and replaced by Alpine's su-exec. The official image's gosu
#    is a Go binary built with an old Go toolchain (CVE-2025-68121 and
#    others), and upstream has not rebuilt it. docker-entrypoint.sh calls it
#    once, as `gosu postgres <cmd>`, which su-exec accepts unchanged.
#    The file is deleted rather than overwritten: scanners keep reporting the
#    base layer's binary when the same path is replaced.
#
# Build: docker build -t carapamail-postgres:17 postgres/
#        docker build --build-arg POSTGRES_IMAGE=postgres:18.4-alpine -t carapamail-postgres:18 postgres/
ARG POSTGRES_IMAGE=postgres:17-alpine
FROM ${POSTGRES_IMAGE}

LABEL org.opencontainers.image.licenses="PostgreSQL" \
      org.opencontainers.image.source="https://github.com/carapa-ai/carapa-mail"

# The PostgreSQL License asks for its notice in every copy; the official image
# does not ship it. COPYRIGHT is the upstream file (REL_18_4).
COPY COPYRIGHT /usr/share/licenses/postgresql/COPYRIGHT

RUN set -eux; \
    apk upgrade --no-cache; \
    apk add --no-cache su-exec; \
    rm /usr/local/bin/gosu; \
    sed -i 's/\bgosu postgres\b/su-exec postgres/' /usr/local/bin/docker-entrypoint.sh; \
    ! grep -n gosu /usr/local/bin/docker-entrypoint.sh

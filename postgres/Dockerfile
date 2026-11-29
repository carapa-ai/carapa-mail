# Official PostgreSQL Alpine image with two security fixes:
#  - Alpine packages upgraded to the current patch releases.
#  - gosu replaced by Alpine's su-exec. The official image's gosu is a Go
#    binary built with an old Go toolchain (CVE-2025-68121 and others), and
#    upstream has not rebuilt it. docker-entrypoint.sh uses it once, as
#    `gosu postgres <cmd>`, which su-exec accepts unchanged.
#
# Build: docker build -t carapamail-postgres:17 postgres/
#        docker build --build-arg POSTGRES_IMAGE=postgres:18.4-alpine -t carapamail-postgres:18 postgres/
ARG POSTGRES_IMAGE=postgres:17-alpine
FROM ${POSTGRES_IMAGE}

RUN apk upgrade --no-cache \
    && apk add --no-cache su-exec \
    && ln -sf /sbin/su-exec /usr/local/bin/gosu

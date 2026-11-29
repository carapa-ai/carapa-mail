#!/bin/bash
# ── CarapaMail — Build & CVE Scan ─────────────────────────────────
# Builds the carapamail, snappymail and patched PostgreSQL images and
# scans them for known CVEs.
# Exit code is always 0 (advisory only).
set -e

echo "══════════════════════════════════════════════════════════"
echo "  Carapa-Mail — Build & CVE Scan"
echo "══════════════════════════════════════════════════════════"

BUILD_ARGS=""
if [[ "${1:-}" == "--no-cache" ]]; then
    BUILD_ARGS="--no-cache"
    shift
fi

echo ""
echo "Building carapamail:latest...${BUILD_ARGS:+ (no cache)}"
docker build $BUILD_ARGS -t "carapamail:latest" .

echo ""
echo "Building snappymail:latest...${BUILD_ARGS:+ (no cache)}"
docker build $BUILD_ARGS -t "snappymail:latest" webmail/

# Patched PostgreSQL images used by the compose files (see postgres/Dockerfile).
# Keep the 18 base in sync with docker-compose.postgres18.yml.
echo ""
echo "Building carapamail-postgres:17...${BUILD_ARGS:+ (no cache)}"
docker build $BUILD_ARGS -t "carapamail-postgres:17" postgres/

echo ""
echo "Building carapamail-postgres:18...${BUILD_ARGS:+ (no cache)}"
docker build $BUILD_ARGS --build-arg POSTGRES_IMAGE=postgres:18.4-alpine -t "carapamail-postgres:18" postgres/

# CVE scan
scan_image() {
    local img="$1"
    echo ""
    echo "Scanning $img for CVEs..."
    if command -v docker &>/dev/null && docker scout version &>/dev/null 2>&1; then
        docker scout cves "$img" --only-severity critical,high 2>/dev/null || true
    elif command -v trivy &>/dev/null; then
        trivy image "$img" --severity CRITICAL,HIGH 2>/dev/null || true
    else
        echo "  (no CVE scanner found — install docker scout or trivy)"
        return
    fi
}

scan_image "carapamail:latest"
scan_image "snappymail:latest"
scan_image "carapamail-postgres:17"
scan_image "carapamail-postgres:18"

echo ""
echo "Done."

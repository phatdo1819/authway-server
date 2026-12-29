#!/bin/sh
# Resolve live multi-arch SHA-256 digests for Dockerfile base images and pin them in place.
# Usage: ./scripts/pin-images.sh
set -eu

DOCKERFILE="${1:-Dockerfile}"
command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }

resolve_digest() {
	image="$1"
	digest=$(docker buildx imagetools inspect "$image" --format '{{json .Manifest.Digest}}' 2>/dev/null | tr -d '"')
	[ -n "$digest" ] || { echo "Failed to resolve digest for $image" >&2; exit 1; }
	printf '%s@%s' "$image" "$digest"
}

NODE_PINNED=$(resolve_digest "node:22-alpine")
GOLANG_PINNED=$(resolve_digest "golang:1.27-alpine")
ALPINE_PINNED=$(resolve_digest "alpine:3.22")

sed -i.bak \
	-e "s|^ARG NODE_IMAGE=.*|ARG NODE_IMAGE=${NODE_PINNED}|" \
	-e "s|^ARG GOLANG_IMAGE=.*|ARG GOLANG_IMAGE=${GOLANG_PINNED}|" \
	-e "s|^ARG ALPINE_IMAGE=.*|ARG ALPINE_IMAGE=${ALPINE_PINNED}|" \
	"$DOCKERFILE"
rm -f "${DOCKERFILE}.bak"

echo "Pinned $DOCKERFILE:"
echo "  NODE_IMAGE=${NODE_PINNED}"
echo "  GOLANG_IMAGE=${GOLANG_PINNED}"
echo "  ALPINE_IMAGE=${ALPINE_PINNED}"

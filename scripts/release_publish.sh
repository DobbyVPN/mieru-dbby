#!/usr/bin/env bash
set -euo pipefail
export RELEASE_PUBLICATION_LOCK="${RUNNER_TEMP:?}/mieru-dbby-release.lock"
source scripts/release_image.sh
require_publication_authority
export RELEASE_STATE_DIR
RELEASE_STATE_DIR="$(mktemp -d)"
export REGISTRY_AUTH_FILE="$RELEASE_STATE_DIR/registry-auth.json"
trap 'rm -rf "$RELEASE_STATE_DIR"' EXIT
printf '%s' "$GH_TOKEN" | skopeo login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
bash scripts/release_preflight.sh
source scripts/release_image.sh
digest="$(cat "$RELEASE_STATE_DIR/digest.txt")"
latest="$(cat "$RELEASE_STATE_DIR/latest.txt")"
if [[ "$(jq -r '. == null' "$RELEASE_STATE_DIR/release-state.json")" == true ]]; then
  flags=()
  if [[ "$PRERELEASE" == true ]]; then flags+=(--prerelease); fi
  gh release create "$TAG" --verify-tag --draft --title "$TAG" --generate-notes --latest=false "${flags[@]}"
fi
mapfile -t missing < "$RELEASE_STATE_DIR/missing-assets.txt"
if ((${#missing[@]})); then gh release upload "$TAG" "${missing[@]}"; fi
for tag in "$DOCKER_VERSION" "${DOCKER_VERSION#v}"; do
  publish_exact_tag "docker://${IMAGE}:${tag}" oci-archive:image/mieru-dbby.oci.tar "$digest"
done
gh release edit "$TAG" --draft=false --prerelease="$PRERELEASE" --latest="$latest"
while IFS= read -r alias; do
  ref="docker://${IMAGE}:${alias}"
  skopeo copy --all --preserve-digests "docker://${IMAGE}@${digest}" "$ref"
  verify_remote "$ref" "$digest"
done < "$RELEASE_STATE_DIR/rolling-aliases.txt"

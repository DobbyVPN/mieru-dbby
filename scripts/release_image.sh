# Shared image checks. Sourcing this file performs no I/O.
verify_index() {
  jq -e '
    [.manifests[].platform |
      .os + "/" + .architecture +
      (if .variant then "/" + .variant else "" end)
    ] | sort == ["linux/amd64", "linux/arm/v7", "linux/arm64"]
  ' "$1" >/dev/null
}
verify_metadata() {
  local ref="$1" arch variant config
  for arch in amd64 arm64 arm; do
    variant=''
    if [[ "$arch" == arm ]]; then variant=v7; fi
    config="$(skopeo --override-os linux --override-arch "$arch" --override-variant "$variant" inspect --config "$ref")" || return 1
    jq -e --arg commit "$COMMIT" --arg version "$TAG" --arg date "$DATE" '
        .config.Labels["org.opencontainers.image.revision"] == $commit and
        .config.Labels["org.opencontainers.image.version"] == $version and
        .config.Labels["org.opencontainers.image.created"] == $date
      ' <<< "$config" >/dev/null || return 1
  done
}
# Return 0 for identical content, 3 for absent content, and fail closed otherwise.
check_exact_tag() {
  local ref="$1" candidate="$2" remote
  if skopeo inspect --raw "$ref" > "$RELEASE_STATE_DIR/remote-index.json" 2> "$RELEASE_STATE_DIR/inspect-error"; then
    remote="$(skopeo manifest-digest "$RELEASE_STATE_DIR/remote-index.json")" || return 1
    if [[ "$remote" != "$candidate" ]]; then
      printf 'Exact image tag differs: %s; refusing replacement\n' "$ref" >&2
      return 1
    fi
    verify_index "$RELEASE_STATE_DIR/remote-index.json" || return 1
    verify_metadata "$ref" || return 1
    return 0
  fi
  if grep -Eiq 'manifest unknown|name unknown' "$RELEASE_STATE_DIR/inspect-error"; then return 3; fi
  cat "$RELEASE_STATE_DIR/inspect-error" >&2
  return 1
}
verify_remote() {
  local ref="$1" digest="$2" actual
  skopeo inspect --raw "$ref" > "$RELEASE_STATE_DIR/published-index.json" || return 1
  verify_index "$RELEASE_STATE_DIR/published-index.json" || return 1
  actual="$(skopeo manifest-digest "$RELEASE_STATE_DIR/published-index.json")" || return 1
  if [[ -z "$digest" || "$actual" != "$digest" ]]; then
    printf 'Published image digest differs: %s; expected %s, observed %s\n' "$ref" "$digest" "$actual" >&2
    return 1
  fi
}
# Only this workflow's publish job is given package write permission. GitHub's
# repository-wide workflow concurrency group serializes its runners; flock also
# serializes callers on a runner. Neither mechanism locks independent GHCR writers.
require_publication_authority() {
  [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_JOB:-}" == publish &&
     "${GITHUB_WORKFLOW_REF:-}" == "${GH_REPO:?}/.github/workflows/release.yml@"* &&
     -n "${RELEASE_PUBLICATION_LOCK:-}" ]] || {
    printf 'Publication requires the exclusive Release workflow publish job\n' >&2
    return 1
  }
}
# The lock covers observation, push and verification. GHCR/skopeo copy is an
# unconditional write: registry ACLs must exclude other publication authorities.
publish_exact_tag() (
  require_publication_authority || return 1
  exec 9>"$RELEASE_PUBLICATION_LOCK" || return 1
  flock -x 9 || return 1
  local ref="$1" archive="$2" digest="$3" status
  if check_exact_tag "$ref" "$digest"; then return 0; else status=$?; fi
  if [[ "$status" != 3 ]]; then return "$status"; fi
  skopeo copy --all --preserve-digests "$archive" "$ref" || return 1
  verify_remote "$ref" "$digest"
)

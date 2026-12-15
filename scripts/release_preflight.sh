#!/usr/bin/env bash
# Read-only remote preflight: runs for dry runs and again before publication.
set -euo pipefail
: "${RELEASE_STATE_DIR:?}" "${TAG:?}" "${COMMIT:?}" "${DATE:?}" "${DOCKER_VERSION:?}" "${GH_REPO:?}" "${IMAGE:?}"
source scripts/release_image.sh
mkdir -p "$RELEASE_STATE_DIR"

object="$(gh api "repos/$GH_REPO/git/ref/tags/$TAG" --jq '.object')"
for ((i = 0; i < 10; i++)); do
  type="$(jq -r .type <<< "$object")"
  sha="$(jq -r .sha <<< "$object")"
  if [[ "$type" == commit ]]; then break; fi
  test "$type" = tag
  object="$(gh api "repos/$GH_REPO/git/tags/$sha" --jq '.object')"
done
test "$type" = commit
test "$sha" = "$COMMIT"
# Draft releases are hidden without push access. Fail instead of interpreting
# an incomplete listing as an absent draft. These calls perform no mutations.
push_perm="$(gh api "repos/$GH_REPO" --jq '.permissions.push // ""')"
if [[ -n "$push_perm" ]]; then
  test "$push_perm" = true
fi
gh api --paginate --slurp "repos/$GH_REPO/releases?per_page=100" > "$RELEASE_STATE_DIR/releases.json"
python3 scripts/release_policy.py preflight

archive=oci-archive:image/mieru-dbby.oci.tar
skopeo inspect --raw "$archive" > "$RELEASE_STATE_DIR/source-index.json"
verify_index "$RELEASE_STATE_DIR/source-index.json"
verify_metadata "$archive"
digest="$(skopeo manifest-digest "$RELEASE_STATE_DIR/source-index.json")"
printf '%s' "$digest" > "$RELEASE_STATE_DIR/digest.txt"
for tag in "$DOCKER_VERSION" "${DOCKER_VERSION#v}"; do
  if check_exact_tag "docker://${IMAGE}:${tag}" "$digest"; then :; else
    status=$?
    test "$status" = 3
  fi
done
mkdir -p "$RELEASE_STATE_DIR/existing-assets"
if [[ "$(jq -r 'if . == null then 0 else (.assets | length) end' "$RELEASE_STATE_DIR/release-state.json")" != 0 ]]; then
  gh release download "$TAG" --dir "$RELEASE_STATE_DIR/existing-assets"
fi
python3 - <<'PY'
import json
import os
from pathlib import Path
from scripts.release_policy import assets
state = Path(os.environ['RELEASE_STATE_DIR'])
release = json.loads((state / 'release-state.json').read_text())
missing = assets(release, Path('dist'), state / 'existing-assets')
(state / 'missing-assets.txt').write_text(''.join(f'dist/{name}\n' for name in missing))
PY

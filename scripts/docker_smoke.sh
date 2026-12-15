#!/usr/bin/env bash
set -euo pipefail
image=mieru-dbby:smoke
platform="${SMOKE_PLATFORM:-linux/amd64}"
name=mieru-dbby-smoke
client_name=mieru-dbby-client-smoke
cleanup() {
  docker logs "$client_name" 2>&1 || true
  docker rm -f "$client_name" >/dev/null 2>&1 || true
  docker logs "$name" 2>&1 || true
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

test "$(docker image inspect "$image" --format '{{.Config.User}}')" = '65532:65532'
test "$(docker run --platform "$platform" --rm "$image" version)" = \
  "mieru-dbby $VERSION (commit $COMMIT, built $DATE)"
chmod a+r examples/server.json
docker run --platform "$platform" -d --name "$name" --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,src=$PWD/examples/server.json,dst=/etc/mieru-dbby/server.json,readonly" \
  "$image"

ready=false
for ((i = 0; i < 30; i++)); do
  test "$(docker inspect -f '{{.State.Running}}' "$name")" = true
  if docker logs "$name" 2>&1 |
      sed -n 's/^MIERU_DBBY_READY //p' |
      jq -e '
        .version == 1 and .role == "server" and
        any(.listeners[];
          .network == "tcp" and .address == "127.0.0.1:8964")
      ' >/dev/null; then
    ready=true
    break
  fi
  sleep 1
done
test "$ready" = true
pid="$(docker inspect -f '{{.State.Pid}}' "$name")"
sudo nsenter --target "$pid" --net \
  timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8964'
# Run the packaged client in the server network namespace. The host Python
# destination checks a nonempty challenge and returns its digest through SOCKS.
chmod a+r examples/client.json
docker run --platform "$platform" -d --name "$client_name" --network "container:$name" --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,src=$PWD/examples/client.json,dst=/etc/mieru-dbby/client.json,readonly" \
  "$image" client -config /etc/mieru-dbby/client.json
ready=false
for ((i = 0; i < 30; i++)); do
  test "$(docker inspect -f '{{.State.Running}}' "$client_name")" = true
  if docker logs "$client_name" 2>&1 | sed -n 's/^MIERU_DBBY_READY //p' |
      jq -e '.version == 1 and .role == "client" and .socksAddress == "127.0.0.1:1080"' >/dev/null; then
    ready=true
    break
  fi
  sleep 1
done
test "$ready" = true
sudo nsenter --target "$pid" --net timeout 20 python3 scripts/application_smoke.py
docker kill --signal=TERM "$client_name"
test "$(timeout 15 docker wait "$client_name")" = 0
docker kill --signal=TERM "$name"
exit_code="$(timeout 15 docker wait "$name")"
test "$exit_code" = 0
test "$(docker inspect -f '{{.State.OOMKilled}}' "$name")" = false

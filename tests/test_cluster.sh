#!/usr/bin/env bash
set -euo pipefail

COMPOSE="docker compose -f deploy/docker-compose.yml"
API_URL="${API_URL:-http://127.0.0.1:8080}"
ADMIN_URL="${ADMIN_URL:-http://127.0.0.1:6060}"

TMPDIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

sha512_file() {
  if command -v sha512sum >/dev/null 2>&1; then
    sha512sum "$1" | awk '{print $1}'
  else
    shasum -a 512 "$1" | awk '{print $1}'
  fi
}

json_field() {
  python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

wait_for_live_nodes() {
  local want="$1"
  local label="$2"
  for _ in $(seq 1 30); do
    local ready
    ready="$(curl -fsS "${ADMIN_URL}/cluster/status" 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
live = d.get("live_nodes", [])
nodes = d.get("nodes", [])
all_probed = all(n.get("probed") for n in nodes if n.get("live"))
print(len(live) if all_probed else -1)
' 2>/dev/null || echo -1)"
    if [[ "$ready" == "$want" ]]; then
      echo "[ok] ${label}: live_nodes=${ready} (all probed)"
      return 0
    fi
    sleep 1
  done
  echo "[FAIL] timed out waiting for live_nodes=${want} (${label})" >&2
  curl -sS "${ADMIN_URL}/cluster/status" || true
  exit 1
}

echo "=== 0. Ensuring PQ-mTLS certs and starting cluster ==="
if [[ ! -f deploy/certs/ca.crt ]]; then
  ./scripts/gen_certs.sh
fi
$COMPOSE up -d --build
wait_for_live_nodes 3 "initial boot"

echo "=== 1. Uploading 4MB random object and verifying PQ-TLS X25519MLKEM768 ==="
dd if=/dev/urandom of="$TMPDIR/input.bin" bs=1048576 count=4 status=none
ORIG_HASH="$(sha512_file "$TMPDIR/input.bin")"
OBJECT_ID="$(curl -fsS -X POST --data-binary @"$TMPDIR/input.bin" "${API_URL}/objects" | json_field object_id)"
echo "[ok] uploaded object_id=${OBJECT_ID} sha512=${ORIG_HASH:0:16}..."

if $COMPOSE logs --no-color coordinator 2>&1 | grep -F '"curve_id":"X25519MLKEM768"' >/dev/null \
  && $COMPOSE logs --no-color node-1 2>&1 | grep -F '"curve_id":"X25519MLKEM768"' >/dev/null; then
  echo "[ok] verified negotiated X25519MLKEM768 handshake in coordinator and node-1 logs"
else
  echo "[FAIL] negotiated X25519MLKEM768 handshake not found in coordinator/node-1 logs" >&2
  $COMPOSE logs --no-color coordinator node-1
  exit 1
fi

echo "=== 2. Chaos 1: Stop node-2 mid-run and verify failover ==="
$COMPOSE stop node-2
wait_for_live_nodes 2 "after stopping node-2"

curl -fsS "${API_URL}/objects/${OBJECT_ID}" -o "$TMPDIR/after_kill.bin"
KILL_HASH="$(sha512_file "$TMPDIR/after_kill.bin")"
if [[ "$KILL_HASH" != "$ORIG_HASH" ]]; then
  echo "[FAIL] failover hash mismatch: expected ${ORIG_HASH}, got ${KILL_HASH}" >&2
  exit 1
fi
echo "[ok] Chaos 1 passed: full 4MB object retrieved during node-2 outage"

$COMPOSE start node-2
wait_for_live_nodes 3 "after restarting node-2"

echo "=== 3. Chaos 2: 1-byte disk bit-rot detection & self-healing read-repair ==="
FIRST_CHUNK="$($COMPOSE exec -T coordinator sh -c "cat /data/manifests/${OBJECT_ID}.json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["chunks"][0])')"
CHUNK_REL="chunks/${FIRST_CHUNK:0:2}/${FIRST_CHUNK:2:2}/${FIRST_CHUNK}"
echo "[info] targeting chunk ${FIRST_CHUNK:0:16}... (${CHUNK_REL})"

# Corrupt 1 byte on all replicas? No: corrupt 1 byte on a single replica that holds it,
# and verify GET succeeds + read-repair logs if it hit the primary.
# To deterministically trigger primary read-repair, we corrupt one node at a time
# until read-repair fires on the chunk's primary node.
REPAIRED=0
for svc in node-1 node-2 node-3; do
  if ! $COMPOSE exec -T "$svc" test -f "/data/${CHUNK_REL}"; then
    continue
  fi
  echo "[info] flipping 1 byte of ${CHUNK_REL} on ${svc}"
  $COMPOSE exec -T "$svc" sh -c "b=\$(od -An -tx1 -N1 /data/${CHUNK_REL} | tr -d ' \n'); if [ \"\$b\" = \"ff\" ]; then printf '\000'; else printf '\377'; fi | dd of=/data/${CHUNK_REL} bs=1 count=1 conv=notrunc status=none"

  BEFORE_REPAIRS="$($COMPOSE logs --no-color coordinator 2>&1 | grep -c 'read repair succeeded' || true)"

  curl -fsS "${API_URL}/objects/${OBJECT_ID}" -o "$TMPDIR/after_bitrot.bin"
  BITROT_HASH="$(sha512_file "$TMPDIR/after_bitrot.bin")"
  if [[ "$BITROT_HASH" != "$ORIG_HASH" ]]; then
    echo "[FAIL] bit-rot GET hash mismatch after corrupting ${svc}" >&2
    exit 1
  fi

  AFTER_REPAIRS="$BEFORE_REPAIRS"
  ON_DISK_HASH=""
  for _ in $(seq 1 10); do
    AFTER_REPAIRS="$($COMPOSE logs --no-color coordinator 2>&1 | grep -c 'read repair succeeded' || true)"
    ON_DISK_HASH="$($COMPOSE exec -T "$svc" sha512sum "/data/${CHUNK_REL}" | awk '{print $1}')"
    if [[ "$AFTER_REPAIRS" -gt "$BEFORE_REPAIRS" && "$ON_DISK_HASH" == "$FIRST_CHUNK" ]]; then
      break
    fi
    sleep 0.5
  done

  if [[ "$AFTER_REPAIRS" -gt "$BEFORE_REPAIRS" && "$ON_DISK_HASH" == "$FIRST_CHUNK" ]]; then
    echo "[ok] Chaos 2 passed: bit-rot on primary ${svc} detected, served cleanly, and self-healed on disk"
    REPAIRED=1
    break
  fi

  # Restore this non-primary replica in place (preserving shardvault file ownership).
  rm -f "$TMPDIR/restore_chunk"
  for donor in node-1 node-2 node-3; do
    if [[ "$donor" == "$svc" ]]; then continue; fi
    if $COMPOSE exec -T "$donor" test -f "/data/${CHUNK_REL}"; then
      $COMPOSE exec -T "$donor" cat "/data/${CHUNK_REL}" > "$TMPDIR/restore_chunk" 2>/dev/null || true
      if [[ -f "$TMPDIR/restore_chunk" && "$(sha512_file "$TMPDIR/restore_chunk")" == "$FIRST_CHUNK" ]]; then
        $COMPOSE exec -T "$svc" sh -c "cat > /data/${CHUNK_REL}" < "$TMPDIR/restore_chunk"
        break
      fi
    fi
  done
done

if [[ "$REPAIRED" -ne 1 ]]; then
  echo "[FAIL] Chaos 2 failed: primary read-repair did not trigger and restore corrupted chunk" >&2
  $COMPOSE logs coordinator
  exit 1
fi

echo "=== 4. Chaos 3: Tampered ML-DSA-65 manifest signature rejection ==="
$COMPOSE exec -T coordinator sh -c "cp /data/manifests/${OBJECT_ID}.json /data/manifests/${OBJECT_ID}.json.bak && awk '{
  match(\$0, /\"signature\":\"[^\"]+\"/)
  pre = substr(\$0, 1, RSTART + 12)
  sig = substr(\$0, RSTART + 13, RLENGTH - 14)
  post = substr(\$0, RSTART + RLENGTH - 1)
  c = substr(sig, 1, 1)
  repl = (c == \"A\") ? \"B\" : \"A\"
  print pre repl substr(sig, 2) post
}' /data/manifests/${OBJECT_ID}.json.bak > /data/manifests/${OBJECT_ID}.json"

STATUS="$(curl -s -o /dev/null -w "%{http_code}" "${API_URL}/objects/${OBJECT_ID}")"
$COMPOSE exec -T coordinator rm -f "/data/manifests/${OBJECT_ID}.json.bak"
if [[ "$STATUS" != "409" ]]; then
  echo "[FAIL] Chaos 3 failed: expected 409 Conflict on tampered manifest, got ${STATUS}" >&2
  exit 1
fi
echo "[ok] Chaos 3 passed: tampered manifest rejected with HTTP 409 Conflict"

echo "=== ALL 3 CHAOS SCENARIOS PASSED ==="

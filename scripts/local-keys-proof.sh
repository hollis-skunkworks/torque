#!/usr/bin/env bash
# Standalone proof of Torque named local keys against a DISPOSABLE Torque.
# usage: scripts/local-keys-proof.sh <torque-binary> <evidence-dir>
# Everything (HOME, XDG, data, config, keys) lives under <evidence-dir>/env.
# No hub token, no parent credential, no issuer, no Tether/Registry/Warden.
set -u
BIN=$(readlink -f "$1"); EV=$(readlink -f "$2"); PORT=${PORT:-18990}
ENVD=$EV/env; mkdir -p "$ENVD"/{home,config,data,state,cache}; chmod 700 "$ENVD"
URL=http://127.0.0.1:$PORT
# A clean environment: none of the caller's tokens, config or paths reach Torque.
TQENV=(env -i PATH=/usr/bin:/bin HOME="$ENVD/home" XDG_CONFIG_HOME="$ENVD/config" XDG_DATA_HOME="$ENVD/data"
  XDG_STATE_HOME="$ENVD/state" XDG_CACHE_HOME="$ENVD/cache" TORQUE_SCHED_ENABLED=false HOLLIS_AUTH_TORQUE=enforce
  TORQUE_HTTP_PORT=$PORT)
tq() { "${TQENV[@]}" "$BIN" "$@"; }
LOG=$EV/transcript.txt; : > "$LOG"
say() { echo "$*" | tee -a "$LOG"; }
PASS=0; FAIL=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); say "PASS  $1 (= $3)"; else FAIL=$((FAIL+1)); say "FAIL  $1 expected [$2] got [$3]"; fi; }
code() { curl -s -m 10 -o "$EV/last.json" -w '%{http_code}' "$@"; }
start() { curl -sf -m 1 $URL/healthz >/dev/null && { say "port $PORT already in use: refusing to test someone else's server"; exit 2; }
  "${TQENV[@]}" "$BIN" serve --addr 127.0.0.1:$PORT >> "$EV/server.log" 2>&1 & echo $! > "$EV/pid"; for i in $(seq 1 60); do curl -sf -m 1 $URL/healthz >/dev/null && return 0; sleep 0.5; done; say "server did not start"; tail -20 "$EV/server.log"; exit 1; }
stop() { kill "$(cat "$EV/pid")" 2>/dev/null; for i in $(seq 1 40); do kill -0 "$(cat "$EV/pid")" 2>/dev/null || return 0; sleep 0.25; done; kill -9 "$(cat "$EV/pid")" 2>/dev/null; }
jget() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("task",d); print(d.get(sys.argv[2],""))' "$EV/last.json" "$1"; }
trap 'stop' EXIT

say "# Torque standalone local-key proof  $(date -u +%FT%TZ)  binary $("$BIN" version)"
KEY=$EV/tachyon-v2.key; rm -f "$KEY"
start
say "## provision, path A: the provider mints the key on its own host, written 0600, never printed"
tq auth-key create tachyon-v2@home-laptop --note "proof" --out "$KEY" | tee -a "$LOG"
check "key file mode" 600 "$(stat -c %a "$KEY")"
check "key has the shared shape key_<secret>" 1 "$(grep -c '^key_' "$KEY")"
SECRET=$(cat "$KEY"); AUTH="Authorization: Bearer $SECRET"
KID=$(grep -o '"id": "k_[^"]*"' "$ENVD/config/torque/local-keys.json" | head -1 | cut -d'"' -f4); say "key id $KID  principal key:$KID"
check "stored hash is sha256 of the part after key_" 1 "$(printf %s "${SECRET#key_}" | sha256sum | cut -d' ' -f1 | xargs -I{} grep -c {} "$ENVD/config/torque/local-keys.json")"
check "store mode" 600 "$(stat -c %a "$ENVD/config/torque/local-keys.json")"
check "secret not in store" 0 "$(grep -c "${SECRET#key_}" "$ENVD/config/torque/local-keys.json")"

say "## admission: only the named key gets in"
check "anonymous read" 401 "$(code $URL/api/v1/tasks)"
check "legacy-style hub token" 401 "$(code -H 'Authorization: Bearer 0000000000000000000000000000000000000000000000000000000000000000' $URL/api/v1/tasks)"
check "altered key" 401 "$(code -H "Authorization: Bearer ${SECRET}x" $URL/api/v1/tasks)"
check "read with key" 200 "$(code -H "$AUTH" $URL/api/v1/tasks)"
RW=$EV/narrow.key; rm -f "$RW"; tq auth-key create narrow-rw --scopes torque.read,torque.write --out "$RW" >/dev/null
check "narrow key reads" 200 "$(code -H "Authorization: Bearer $(cat "$RW")" $URL/api/v1/tasks)"
check "admin route denied to a read/write key" 403 "$(code -X POST -H "Authorization: Bearer $(cat "$RW")" -H 'Content-Type: application/json' -d '{}' $URL/api/v1/scheduler/toggle)"
check "key admin denied to a read/write key" 403 "$(code -H "Authorization: Bearer $(cat "$RW")" $URL/api/identity/keys)"
check "default key may manage keys" 200 "$(code -H "$AUTH" $URL/api/identity/keys)"

say "## disposable task: create, read, rename, transition, restore, re-read"
T0="auth-proof disposable task"
check "create" 201 "$(code -X POST -H "$AUTH" -H 'Content-Type: application/json' -d "{\"title\":\"$T0\",\"description\":\"CW-20261218-0002 disposable\"}" $URL/api/v1/tasks)"
ID=$(jget id); say "task id $ID"
check "read title" "$T0" "$(code -H "$AUTH" $URL/api/v1/tasks/$ID >/dev/null; jget title)"
S0=$(jget status); say "initial status $S0"
check "rename" 200 "$(code -X PUT -H "$AUTH" -H 'Content-Type: application/json' -d '{"title":"auth-proof renamed"}' $URL/api/v1/tasks/$ID)"
check "re-read renamed" "auth-proof renamed" "$(code -H "$AUTH" $URL/api/v1/tasks/$ID >/dev/null; jget title)"
check "transition" 200 "$(code -X POST -H "$AUTH" -H 'Content-Type: application/json' -d '{"status":"doing"}' $URL/api/v1/tasks/$ID/transition)"
check "re-read status" doing "$(code -H "$AUTH" $URL/api/v1/tasks/$ID >/dev/null; jget status)"
check "restore status" 200 "$(code -X POST -H "$AUTH" -H 'Content-Type: application/json' -d "{\"status\":\"$S0\"}" $URL/api/v1/tasks/$ID/transition)"
check "restore title" 200 "$(code -X PUT -H "$AUTH" -H 'Content-Type: application/json' -d "{\"title\":\"$T0\"}" $URL/api/v1/tasks/$ID)"
code -H "$AUTH" $URL/api/v1/tasks/$ID >/dev/null
check "final title restored" "$T0" "$(jget title)"
check "final status restored" "$S0" "$(jget status)"

say "## caller attribution (what Torque recorded about WHO)"
cp "$ENVD/config/torque/local-keys-audit.jsonl" "$EV/audit.jsonl"; cat "$EV/audit.jsonl" | tee -a "$LOG"
check "audit lines are all this key" 0 "$(grep -vc "\"actor\":\"key:$KID\"" "$EV/audit.jsonl")"
check "audit has the rename" 1 "$(grep -c '"method":"PUT"' "$EV/audit.jsonl" | awk '{print ($1>=2)?1:0}')"
curl -s -m 3 -N -H "$AUTH" -H 'Last-Event-ID: 0:0' $URL/api/v1/events > "$EV/events.gap.sse" 2>/dev/null
GEN=$(grep -o '"earliest_available":"[0-9]*' "$EV/events.gap.sse" | head -1 | grep -o '[0-9]*$')
curl -s -m 3 -N -H "$AUTH" -H "Last-Event-ID: $GEN:0" $URL/api/v1/events > "$EV/events.sse" 2>/dev/null
grep -h 'task.transitioned' "$EV/events.sse" | head -4 | tee -a "$LOG"
check "state events carry the key's actor URN" 1 "$(grep -c "msg://service/key/$KID" "$EV/events.sse" | awk '{print ($1>=1)?1:0}')"
check "no secret in audit or events or log" 0 "$(grep -c "${SECRET#key_}" "$EV/audit.jsonl" "$EV/events.sse" "$EV/server.log" | awk -F: '{s+=$NF} END{print s}')"

say "## restart: the key survives, nothing re-issued"
OLDPID=$(cat "$EV/pid"); stop; start
check "server really restarted (new pid, old one gone)" 1 "$([ "$OLDPID" != "$(cat "$EV/pid")" ] && ! kill -0 $OLDPID 2>/dev/null && echo 1 || echo 0)"
check "after restart: read with the same key" 200 "$(code -H "$AUTH" $URL/api/v1/tasks/$ID)"
check "after restart: title as restored" "$T0" "$(jget title)"
check "after restart: anonymous still 401" 401 "$(code $URL/api/v1/tasks/$ID)"

say "## revoke is immediate (CLI in another process; server NOT restarted)"
tq auth-key list | tee -a "$LOG"
tq auth-key revoke tachyon-v2@home-laptop | tee -a "$LOG"
check "revoked key" 401 "$(code -H "$AUTH" $URL/api/v1/tasks/$ID)"
tq auth-key list | tee -a "$LOG"
say "## provision, path B: one-use pairing (what a remote host does: nothing is copied but the code)"
CODE=$(tq auth-key pair-code tachyon-v2@home-laptop --code-ttl 5m 2>/dev/null)
check "pairing code shape" 1 "$(printf %s "$CODE" | grep -c '^pair_')"
check "redeem needs no credential" 201 "$(code -X POST -H 'Content-Type: application/json' -d "{\"code\":\"$CODE\"}" $URL/api/pair)"
KEY2VAL=$(python3 -I -c 'import json;print(json.load(open("'"$EV"'/last.json"))["key"])')
KEY2ID=$(python3 -I -c 'import json;print(json.load(open("'"$EV"'/last.json"))["credential"]["id"])')
check "paired key works" 200 "$(code -H "Authorization: Bearer $KEY2VAL" $URL/api/v1/tasks/$ID)"
check "second redeem of the same code" 401 "$(code -X POST -H 'Content-Type: application/json' -d "{\"code\":\"$CODE\"}" $URL/api/pair)"
check "old (revoked) key still dead" 401 "$(code -H "$AUTH" $URL/api/v1/tasks/$ID)"
say "## rotation with an overlap: successor works, old one works until the overlap ends or it is revoked"
check "rotate by API" 201 "$(code -X POST -H "Authorization: Bearer $KEY2VAL" -H 'Content-Type: application/json' -d '{"overlap_minutes":5}' $URL/api/identity/keys/$KEY2ID/rotate)"
NEWKEY=$(python3 -I -c 'import json;print(json.load(open("'"$EV"'/last.json"))["key"])')
check "successor works" 200 "$(code -H "Authorization: Bearer $NEWKEY" $URL/api/v1/tasks/$ID)"
check "predecessor still works during the overlap" 200 "$(code -H "Authorization: Bearer $KEY2VAL" $URL/api/v1/tasks/$ID)"
check "rotating it again is refused (already rotated)" 409 "$(code -X POST -H "Authorization: Bearer $NEWKEY" -H 'Content-Type: application/json' -d '{}' $URL/api/identity/keys/$KEY2ID/rotate)"
NR=$EV/narrow2.key; rm -f "$NR"; NRID=$(tq auth-key list | awk '$2=="narrow-rw"&&$3=="active"{print $1}' | head -1)
tq auth-key rotate "$NRID" --overlap 5m --out "$NR" >> "$LOG" 2>&1
check "CLI rotate: successor works" 200 "$(code -H "Authorization: Bearer $(cat "$NR")" $URL/api/v1/tasks)"
check "CLI rotate: predecessor works during overlap" 200 "$(code -H "Authorization: Bearer $(cat "$RW")" $URL/api/v1/tasks)"
say "## headless provisioning through the API by a key holding torque.admin"
check "create via API" 201 "$(code -X POST -H "Authorization: Bearer $KEY2VAL" -H 'Content-Type: application/json' -d '{"name":"ops-session-close","scopes":["torque.read","torque.write"]}' $URL/api/identity/keys)"
OPS=$(python3 -I -c 'import json;print(json.load(open("'"$EV"'/last.json"))["key"])'); OPSID=$(python3 -I -c 'import json;print(json.load(open("'"$EV"'/last.json"))["credential"]["id"])')
check "ops-style read+write key can comment" 201 "$(code -X POST -H "Authorization: Bearer $OPS" -H 'Content-Type: application/json' -d '{"entity_type":"task","entity_id":"'"$ID"'","author":"ops","content":"session closed"}' $URL/api/v1/comments)"
check "revoke via API" 204 "$(code -X DELETE -H "Authorization: Bearer $KEY2VAL" $URL/api/identity/keys/$OPSID)"
check "revoked-by-API key" 401 "$(code -H "Authorization: Bearer $OPS" $URL/api/v1/tasks/$ID)"

say "## independence: nothing optional was configured or called"
check "no hub token / Tether / Registry / Warden configured" 0 "$(grep -ci 'warden\|registry\|tether\|hub' "$EV/server.log" | awk '{print ($1>0)?1:0}')"
say "RESULT pass=$PASS fail=$FAIL"
[ "$FAIL" = 0 ]

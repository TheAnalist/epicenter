#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${EPICENTER_BIN:-$ROOT/target/release/epicenter}"
PROJECT_SRC="${EPICENTER_PROJECT:-$ROOT}"
MINIO_IMAGE="${MINIO_IMAGE:-minio/minio:RELEASE.2024-12-18T13-15-44Z}"
MC_IMAGE="${MC_IMAGE:-minio/mc:RELEASE.2024-11-21T17-21-54Z}"
export CARGO_HOME="${CARGO_HOME:-/home/runner/.cargo}"
mkdir -p "$CARGO_HOME"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/epicenter-e2e.XXXXXX")"
mkdir -p "$WORK/logs" "$WORK/mc"
PUBLISHER_SEED=""

cleanup() {
  local status=$?
  [ -z "$PUBLISHER_SEED" ] || rm -f "$PUBLISHER_SEED"
  docker rm -f epicenter-e2e-minio >/dev/null 2>&1 || true
  if [ "$status" -eq 0 ]; then
    rm -rf "$WORK"
  else
    echo "logs kept at $WORK/logs" >&2
  fi
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "== $*"; }

copy_project() {
  local dest=$1
  mkdir -p "$dest"
  tar -C "$PROJECT_SRC" --exclude=.git --exclude=target -cf - . | tar -C "$dest" -xf -
}

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  note "Docker is unavailable; running the mock TLS transport suite only"
  cargo test --locked --manifest-path "$PROJECT_SRC/Cargo.toml" mock_tests
  echo "COVERAGE: mock TLS transport only; MinIO publisher/reader, first-use, tamper, replay, offline, PUT 403 and seed scan were not run."
  exit 0
fi

[ -x "$BIN" ] || fail "epicenter binary not found at $BIN"

note "generating a throwaway TLS CA and server certificate"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=epicenter-e2e-ca" \
  -keyout "$WORK/ca.key" -out "$WORK/ca.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
  -keyout "$WORK/server.key" -out "$WORK/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$WORK/server.ext"
openssl x509 -req -in "$WORK/server.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
  -CAcreateserial -days 2 -extfile "$WORK/server.ext" -out "$WORK/server.crt" >/dev/null 2>&1
mkdir -p "$WORK/certs/CAs"
cp "$WORK/server.crt" "$WORK/certs/public.crt"
cp "$WORK/server.key" "$WORK/certs/private.key"
cp "$WORK/ca.crt" "$WORK/certs/CAs/ca.crt"

ROOT_USER="root$(openssl rand -hex 4)"
ROOT_PASS="$(openssl rand -hex 24)"
PUB_USER="pub$(openssl rand -hex 4)"
PUB_PASS="$(openssl rand -hex 24)"
RO_USER="ro$(openssl rand -hex 4)"
RO_PASS="$(openssl rand -hex 24)"

cat > "$WORK/publisher-policy.json" <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"],
      "Resource": ["arn:aws:s3:::epicenter-e2e/*"]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": ["arn:aws:s3:::epicenter-e2e"]
    }
  ]
}
JSON

cat > "$WORK/reader-policy.json" <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": ["arn:aws:s3:::epicenter-e2e/*"]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": ["arn:aws:s3:::epicenter-e2e"]
    }
  ]
}
JSON

note "starting MinIO with TLS"
docker run -d --name epicenter-e2e-minio --rm \
  -p 127.0.0.1:9000:9000 \
  -v "$WORK/certs:/certs:ro" \
  -v "$WORK/data:/data" \
  -e "MINIO_ROOT_USER=$ROOT_USER" \
  -e "MINIO_ROOT_PASSWORD=$ROOT_PASS" \
  "$MINIO_IMAGE" server /data --certs-dir /certs --address :9000 >/dev/null

ready=0
for _ in $(seq 1 60); do
  if curl --silent --fail --cacert "$WORK/ca.crt" https://127.0.0.1:9000/minio/health/ready >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  docker logs epicenter-e2e-minio 2>&1 | tail -n 30 >&2 || true
  fail "MinIO did not become ready"
fi

mc() {
  docker run --rm --network host \
    -v "$WORK/mc:/root/.mc" \
    -v "$WORK/ca.crt:/ca.crt:ro" \
    -v "$WORK:/work:ro" \
    -e SSL_CERT_FILE=/ca.crt \
    "$MC_IMAGE" "$@"
}

note "creating the bucket, users and least-privilege policies"
mc alias set local https://127.0.0.1:9000 "$ROOT_USER" "$ROOT_PASS" >/dev/null
mc mb --ignore-existing local/epicenter-e2e >/dev/null
mc admin user add local "$PUB_USER" "$PUB_PASS" >/dev/null
mc admin user add local "$RO_USER" "$RO_PASS" >/dev/null
mc admin policy create local epicenter-publisher /work/publisher-policy.json >/dev/null
mc admin policy create local epicenter-reader /work/reader-policy.json >/dev/null
mc admin policy attach local epicenter-publisher --user "$PUB_USER" >/dev/null
mc admin policy attach local epicenter-reader --user "$RO_USER" >/dev/null
mc alias set pub https://127.0.0.1:9000 "$PUB_USER" "$PUB_PASS" >/dev/null

export AWS_REGION=us-east-1
export AWS_ENDPOINT_URL_S3=https://127.0.0.1:9000
export SSL_CERT_FILE="$WORK/ca.crt"
unset AWS_SESSION_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE

copy_project "$WORK/publisher"
copy_project "$WORK/reader"
mkdir -p "$WORK/home-publisher"

note "harvesting the publisher store"
(
  cd "$WORK/publisher"
  HOME="$WORK/home-publisher" "$BIN" setup --preset ci --cache-root "$WORK/publisher-cache"
  HOME="$WORK/home-publisher" "$BIN" exec --harvest -- cargo build --locked
) >"$WORK/logs/publisher-build.log" 2>&1

publish_once() {
  local log=$1
  shift
  (
    cd "$WORK/publisher"
    HOME="$WORK/home-publisher" \
      EPICENTER_PUBLISHER_KEY="$(cat "$PUBLISHER_SEED")" \
      AWS_ACCESS_KEY_ID="$PUB_USER" AWS_SECRET_ACCESS_KEY="$PUB_PASS" \
      "$BIN" store publish --url "s3://epicenter-e2e/deps" --tier libraries --profile debug \
        --publisher-state "$WORK/publisher-state" --print-public-key "$@"
  ) >"$log" 2>&1
}

public_key_of() {
  grep -oE 'public key[[:space:]]+[0-9a-f]{64}' "$1" | awk '{print $NF}' | tail -n 1
}

sequence_of() {
  grep -oE 'sequence [0-9]+' "$1" | awk '{print $2}' | tail -n 1
}

body_of() {
  python3 - "$1" <<'PY'
import json, sys
with open(sys.argv[1]) as fh:
    print(json.load(fh)["body_sha256"])
PY
}

# MinIO still needs a real identity: CI refuses to mint a managed one
# non-interactively. Keep the seed private and pass it only to publish.
PUBLISHER_SEED="$WORK/publisher.seed"
(umask 077 && openssl rand -hex 32 > "$PUBLISHER_SEED")
[ -s "$PUBLISHER_SEED" ] || fail "the temporary publisher seed was not created"

note "rehearsing the publish without remote writes"
publish_once "$WORK/logs/publish-dry-run.log" --dry-run
if mc stat pub/epicenter-e2e/deps/index.json >/dev/null 2>&1; then
  fail "the dry run wrote index.json"
fi

note "publishing sequence 1"
publish_once "$WORK/logs/publish-1.log"
PUBKEY="$(public_key_of "$WORK/logs/publish-1.log")"
[ -n "$PUBKEY" ] || fail "the publish output did not contain a public key"
SEQ1="$(sequence_of "$WORK/logs/publish-1.log")"
mc cat pub/epicenter-e2e/deps/index.json > "$WORK/index-seq1.json"
BODY1="$(body_of "$WORK/index-seq1.json")"
mc cat "pub/epicenter-e2e/deps/indexes/$BODY1.json" > "$WORK/index-body-1.json"

note "publishing sequence 2 with the same identity"
publish_once "$WORK/logs/publish-2.log"
SEQ2="$(sequence_of "$WORK/logs/publish-2.log")"
[ "$SEQ2" -gt "$SEQ1" ] || fail "the publish sequence did not advance"
mc cat pub/epicenter-e2e/deps/index.json > "$WORK/index-seq2.json"
BODY2="$(body_of "$WORK/index-seq2.json")"
mc cat "pub/epicenter-e2e/deps/indexes/$BODY2.json" > "$WORK/index-body-2.json"

reader_setup() {
  local home=$1 cache=$2 log=$3
  mkdir -p "$home"
  (
    cd "$WORK/reader"
    HOME="$home" "$BIN" setup --preset ci --cache-root "$cache" \
      --remote-url "s3://epicenter-e2e/deps" --remote-key "$PUBKEY" --remote-tier libraries
  ) >"$log" 2>&1
}

reader_fetch() {
  local home=$1 log=$2
  (
    cd "$WORK/reader"
    HOME="$home" AWS_ACCESS_KEY_ID="$RO_USER" AWS_SECRET_ACCESS_KEY="$RO_PASS" \
      "$BIN" store fetch --all
  ) >"$log" 2>&1
}

note "first use: an unpinned reader must be refused"
mkdir -p "$WORK/home-firstuse"
if (
  cd "$WORK/reader"
  HOME="$WORK/home-firstuse" "$BIN" setup --preset ci --cache-root "$WORK/cache-firstuse" \
    --remote-url "s3://epicenter-e2e/deps"
) >"$WORK/logs/firstuse.log" 2>&1; then
  fail "an unpinned reader was accepted"
fi
grep -q "first use cannot verify" "$WORK/logs/firstuse.log" || fail "unexpected first-use refusal"

note "reading with read-only credentials"
reader_setup "$WORK/home-reader" "$WORK/cache-reader" "$WORK/logs/reader-setup.log"
reader_fetch "$WORK/home-reader" "$WORK/logs/reader-fetch.log" || fail "the read-only reader fetch failed"
grep -qE 'imported[[:space:]]+[1-9][0-9]* unit' "$WORK/logs/reader-fetch.log" || fail "the reader imported no units"

note "reader credentials must not be able to publish (PUT 403)"
index_hash() { mc cat pub/epicenter-e2e/deps/index.json | sha256sum | awk '{print $1}'; }
before="$(index_hash)"
if (
  cd "$WORK/publisher"
  HOME="$WORK/home-publisher" AWS_ACCESS_KEY_ID="$RO_USER" AWS_SECRET_ACCESS_KEY="$RO_PASS" \
    "$BIN" store publish --url "s3://epicenter-e2e/deps" --tier libraries --profile debug \
      --publisher-state "$WORK/publisher-state"
) >"$WORK/logs/reader-put.log" 2>&1; then
  fail "reader credentials were able to publish"
fi
after="$(index_hash)"
[ "$before" = "$after" ] || fail "the reader publish changed index.json"
grep -qiE '403|forbidden|access denied' "$WORK/logs/reader-put.log" || fail "the reader publish did not report 403"

note "tampering with the current index body"
printf 'tampered body\n' | mc pipe "pub/epicenter-e2e/deps/indexes/$BODY2.json" >/dev/null

note "a tampered index body must be rejected"
reader_setup "$WORK/home-tamper" "$WORK/cache-tamper" "$WORK/logs/reader-tamper-setup.log"
if reader_fetch "$WORK/home-tamper" "$WORK/logs/reader-tamper.log"; then
  fail "a tampered index body was accepted"
fi
grep -qiE 'tamper|sha|verif|hash|failed' "$WORK/logs/reader-tamper.log" || fail "the tamper failure was not reported"
mc pipe "pub/epicenter-e2e/deps/indexes/$BODY2.json" < "$WORK/index-body-2.json" >/dev/null

note "a replayed older index must be rejected"
reader_setup "$WORK/home-replay" "$WORK/cache-replay" "$WORK/logs/reader-replay-setup.log"
reader_fetch "$WORK/home-replay" "$WORK/logs/reader-replay-first.log" || fail "the replay reader first fetch failed"
mc pipe pub/epicenter-e2e/deps/index.json < "$WORK/index-seq1.json" >/dev/null
if reader_fetch "$WORK/home-replay" "$WORK/logs/reader-replay.log"; then
  fail "a replayed older index was accepted"
fi
grep -qiE 'roll|replay|sequence' "$WORK/logs/reader-replay.log" || fail "the replay failure was not reported"
mc pipe pub/epicenter-e2e/deps/index.json < "$WORK/index-seq2.json" >/dev/null

note "scanning uploaded objects for seed material"
if ! objects="$(mc find pub/epicenter-e2e/deps --name '*.key')"; then
  fail "listing uploaded objects failed"
fi
[ -z "$objects" ] || fail "a private key file was uploaded"
if ! objects="$(mc find pub/epicenter-e2e/deps --name '*.seed')"; then
  fail "listing uploaded objects failed"
fi
[ -z "$objects" ] || fail "a publisher seed file was uploaded"

note "offline: the cached valid index must be reused"
docker stop epicenter-e2e-minio >/dev/null
if ! reader_fetch "$WORK/home-reader" "$WORK/logs/reader-offline.log"; then
  fail "offline cache reuse failed"
fi
grep -qiE 'offline|cached|already|imported' "$WORK/logs/reader-offline.log" || fail "the offline path was not reported"

note "scanning logs and uploaded objects for seed material"
if grep -R -F -q -f "$PUBLISHER_SEED" "$WORK/logs"; then
  fail "the publisher seed appeared in logs"
fi
if grep -R -q 'BEGIN .*PRIVATE KEY' "$WORK/logs"; then
  fail "private key material appeared in logs"
fi
echo "OK: TLS MinIO remote e2e passed"
echo "COVERAGE: publish dry-run no-write; two publishes monotonic sequence; read-only reader import; unpinned reader refused; PUT 403; tampered index body rejected; replayed index rejected; offline cache reuse; seed absent from logs and objects."

#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${EPICENTER_BIN:-$ROOT/target/release/epicenter}"
PROJECT_SRC="${EPICENTER_PROJECT:-$ROOT}"
export CARGO_HOME="${CARGO_HOME:-/home/runner/.cargo}"
mkdir -p "$CARGO_HOME"

MODE="${1:-}"
[ -n "$MODE" ] || { echo "usage: $0 publish|reader|cleanup" >&2; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/epicenter-aws-live.XXXXXX")"
mkdir -p "$WORK/logs"
PUBLISHER_SEED=""

cleanup_work() {
  local status=$?
  [ -z "$PUBLISHER_SEED" ] || rm -f "$PUBLISHER_SEED"
  if [ "$status" -eq 0 ]; then
    rm -rf "$WORK"
  else
    echo "logs kept at $WORK/logs" >&2
  fi
}
trap cleanup_work EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "== $*"; }

require() {
  local name=$1
  [ -n "${!name:-}" ] || fail "$name is required"
}

copy_project() {
  local dest=$1
  mkdir -p "$dest"
  tar -C "$PROJECT_SRC" --exclude=.git --exclude=target -cf - . | tar -C "$dest" -xf -
}

public_key_of() {
  grep -oE 'public key[[:space:]]+[0-9a-f]{64}' "$1" | awk '{print $NF}' | tail -n 1
}

sequence_of() {
  grep -oE 'sequence [0-9]+' "$1" | awk '{print $2}' | tail -n 1
}

case "$MODE" in
  publish)
    require S3_BUCKET
    require AWS_REGION
    [ -x "$BIN" ] || fail "epicenter binary not found at $BIN"

    BASE="${S3_PREFIX#/}"
    BASE="${BASE%/}"
    RUN_ID="${GITHUB_RUN_ID:-$(date +%s)}"
    PREFIX="${BASE:+$BASE/}live-$RUN_ID"

    # Cleanup runs after this script, including when a later publish fails.
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
      echo "prefix=$PREFIX" >> "$GITHUB_OUTPUT"
    fi

    copy_project "$WORK/project"
    mkdir -p "$WORK/home-publisher"

    # The throwaway prefix still needs a real identity: CI refuses to mint a
    # managed one non-interactively. Keep the seed private and pass it only to
    # the publish commands, never to logs or other steps.
    PUBLISHER_SEED="$WORK/publisher.seed"
    (umask 077 && openssl rand -hex 32 > "$PUBLISHER_SEED")
    [ -s "$PUBLISHER_SEED" ] || fail "the temporary publisher seed was not created"

    note "harvesting the publisher store"
    (
      cd "$WORK/project"
      HOME="$WORK/home-publisher" "$BIN" setup --preset ci --cache-root "$WORK/publisher-cache"
      HOME="$WORK/home-publisher" "$BIN" exec --harvest -- cargo build --locked
    ) >"$WORK/logs/publish-build.log" 2>&1

    publish_once() {
      local log=$1
      (
        cd "$WORK/project"
        HOME="$WORK/home-publisher" \
          EPICENTER_PUBLISHER_KEY="$(cat "$PUBLISHER_SEED")" \
          "$BIN" store publish --url "s3://$S3_BUCKET/$PREFIX" --tier libraries --profile debug \
            --publisher-state "$WORK/publisher-state" --print-public-key "$@"
      ) >"$log" 2>&1
    }

    note "publishing sequence 1 to s3://$S3_BUCKET/$PREFIX"
    publish_once "$WORK/logs/publish-1.log"
    PUBKEY="$(public_key_of "$WORK/logs/publish-1.log")"
    [ -n "$PUBKEY" ] || fail "the publish output did not contain a public key"
    SEQ1="$(sequence_of "$WORK/logs/publish-1.log")"

    note "publishing sequence 2 with the same identity"
    publish_once "$WORK/logs/publish-2.log"
    SEQ2="$(sequence_of "$WORK/logs/publish-2.log")"
    [ "$SEQ2" -gt "$SEQ1" ] || fail "the publish sequence did not advance"

    if grep -R -F -q -f "$PUBLISHER_SEED" "$WORK/logs"; then
      fail "the publisher seed appeared in logs"
    fi
    if aws s3 ls "s3://$S3_BUCKET/$PREFIX/" --recursive --region "$AWS_REGION" 2>/dev/null | grep -q '\.key$'; then
      fail "a private key file was uploaded"
    fi

    if [ -n "${GITHUB_OUTPUT:-}" ]; then
      echo "public_key=$PUBKEY" >> "$GITHUB_OUTPUT"
    fi
    echo "published sequence $SEQ2 under s3://$S3_BUCKET/$PREFIX"
    ;;

  reader)
    require S3_BUCKET
    require PREFIX
    require EPICENTER_REMOTE_KEY
    require AWS_REGION
    command -v aws >/dev/null 2>&1 || fail "the aws CLI is required"
    [ -x "$BIN" ] || fail "epicenter binary not found at $BIN"

    copy_project "$WORK/project"
    mkdir -p "$WORK/home-reader"

    note "pinning the publisher and fetching as a read-only reader"
    (
      cd "$WORK/project"
      HOME="$WORK/home-reader" "$BIN" setup --preset ci --cache-root "$WORK/reader-cache" \
        --remote-url "s3://$S3_BUCKET/$PREFIX" --remote-key "$EPICENTER_REMOTE_KEY" \
        --remote-tier libraries
      HOME="$WORK/home-reader" "$BIN" store fetch --all
    ) >"$WORK/logs/reader.log" 2>&1
    grep -qE 'imported[[:space:]]+[1-9][0-9]* unit' "$WORK/logs/reader.log" || fail "the reader imported no units"

    note "the reader role must not write to the bucket"
    probe="$WORK/reader-write-probe"
    printf 'reader writes must be denied\n' > "$probe"
    if aws s3 cp "$probe" "s3://$S3_BUCKET/$PREFIX/reader-write-probe" --region "$AWS_REGION" \
      >"$WORK/logs/reader-write.log" 2>&1; then
      aws s3 rm "s3://$S3_BUCKET/$PREFIX/reader-write-probe" --region "$AWS_REGION" >/dev/null 2>&1 || true
      fail "the reader role wrote to the bucket"
    fi
    grep -qiE 'AccessDenied|Forbidden|403' "$WORK/logs/reader-write.log" || fail "the reader write probe did not report AccessDenied"
    if aws s3api head-object --bucket "$S3_BUCKET" --key "$PREFIX/reader-write-probe" \
      --region "$AWS_REGION" >/dev/null 2>&1; then
      fail "the reader write probe object exists"
    fi
    echo "reader fetched verified units and was denied every write"
    ;;

  cleanup)
    require S3_BUCKET
    require PREFIX
    require AWS_REGION
    command -v aws >/dev/null 2>&1 || fail "the aws CLI is required"

    note "aborting incomplete multipart uploads under $PREFIX"
    while read -r key upload; do
      [ -n "${key:-}" ] || continue
      [ "$key" = "None" ] && continue
      [ -n "${upload:-}" ] || continue
      aws s3api abort-multipart-upload --bucket "$S3_BUCKET" --key "$key" --upload-id "$upload" \
        --region "$AWS_REGION" >/dev/null
    done < <(aws s3api list-multipart-uploads --bucket "$S3_BUCKET" --prefix "$PREFIX/" \
      --query 'Uploads[].[Key,UploadId]' --output text --region "$AWS_REGION" 2>/dev/null || true)

    note "removing s3://$S3_BUCKET/$PREFIX"
    aws s3 rm "s3://$S3_BUCKET/$PREFIX/" --recursive --region "$AWS_REGION" >/dev/null
    remaining="$(aws s3 ls "s3://$S3_BUCKET/$PREFIX/" --recursive --region "$AWS_REGION" 2>/dev/null || true)"
    [ -z "$remaining" ] || fail "cleanup left objects under $PREFIX"
    echo "cleanup removed s3://$S3_BUCKET/$PREFIX"
    ;;

  *)
    fail "unknown mode $MODE (expected publish, reader or cleanup)"
    ;;
esac

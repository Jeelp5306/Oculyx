#!/bin/sh
set -eu
umask 077

DIR="${SIEM_AGENT_DIR:-/etc/siem-agent}"
HOST="${SIEM_INGEST_HOST:-ingest.siem.example:8443}"
CA_SRC="${SIEM_CA_CERT:-ca.crt}"

if [ "${1-}" != "" ]; then
  TOKEN="$1"
else
  printf "Enrolment token: " >&2
  if [ -t 0 ]; then
    stty -echo
    read -r TOKEN
    stty echo
    printf "\n" >&2
  else
    read -r TOKEN
  fi
fi

if [ -z "$TOKEN" ]; then
  echo "Error: enrolment token is required." >&2
  exit 1
fi

if [ ! -f "$CA_SRC" ]; then
  echo "Error: CA certificate not found at $CA_SRC" >&2
  exit 1
fi

mkdir -p "$DIR"
cp "$CA_SRC" "$DIR/ca.crt"

openssl req -new -newkey rsa:3072 -nodes -subj "/CN=pending" \
  -keyout "$DIR/client.key" -out "$DIR/client.csr"

OS=linux
[ "$(uname)" = "Darwin" ] && OS=macos

jq -n --arg t "$TOKEN" --rawfile c "$DIR/client.csr" --arg h "$(hostname)" --arg o "$OS" \
  '{token:$t, csr:$c, hostname:$h, os:$o}' |
  curl -fsS --cacert "$DIR/ca.crt" -H "Content-Type: application/json" \
    --data-binary @- "https://$HOST/v1/enroll" > "$DIR/enroll.json"

jq -er .certificate "$DIR/enroll.json" > "$DIR/client.crt"
rm -f "$DIR/enroll.json" "$DIR/client.csr"
echo "Enrolled."

#!/usr/bin/env bash
# Asks for your Bugcrowd username and API token and saves them encrypted (SOPS).
# The token isn't shown while you paste it, and is never written to disk in plain text.
set -euo pipefail
cd "$(dirname "$0")/.."
f=workspace/secrets/bugcrowd.enc.yaml
out=${1:-$f}

read -rp "Bugcrowd username: " u
read -rsp "Bugcrowd token (paste it, nothing will show, then press Enter): " t; echo
u=$(printf %s "$u" | tr -d '[:space:]')
t=${t#Authorization:}; t=$(printf %s "$t" | tr -d "[:space:]\"'"); t=${t#Token}   # with or without the word in front

[[ $u =~ ^[A-Za-z0-9._+-]{1,64}$ ]] || { echo "Not saved: the username should be your Bugcrowd username, not an email address."; exit 1; }
[[ $t =~ ^[^:\\]+:[^:\\]+$ ]] || { echo "Not saved: a Bugcrowd token has two parts with a colon (:) in between. Copy the whole token and try again."; exit 1; }

umask 077
printf 'BUGCROWD_TOKEN: "Token %s"\nBUGCROWD_USERNAME: "%s"\n' "$t" "$u" |
  sops encrypt --filename-override "$f" --input-type yaml --output-type yaml /dev/stdin > "$out.tmp"
mv "$out.tmp" "$out"
echo "Saved. In Lab Tool, press n on the Programs screen and paste a program link."

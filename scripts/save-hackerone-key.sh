#!/usr/bin/env bash
# Asks for your HackerOne username and API token and saves them encrypted (SOPS).
# The token isn't shown while you paste it, and is never written to disk in plain text.
set -euo pipefail
cd "$(dirname "$0")/.."
f=workspace/secrets/hackerone.enc.yaml
out=${1:-$f}

echo "1. In your browser, open https://hackerone.com/settings/api_token/edit"
echo "2. Click 'Generate API token' and copy the token. An older token stops working then."
echo "3. Come back here:"
read -rp "HackerOne username (the name in your profile link, not your email): " u
read -rsp "Token (paste it, nothing will show, then press Enter): " t; echo
u=$(printf %s "$u" | tr -d '[:space:]'); u=${u#@}
t=$(printf %s "$t" | tr -d "[:space:]\"'")

[[ $u =~ ^[A-Za-z0-9._-]{1,64}$ ]] || { echo "Not saved: that doesn't look like a HackerOne username. It's the name in your profile link, not your email address."; exit 1; }
[[ $t =~ ^[A-Za-z0-9+/=_-]{20,}$ ]] || { echo "Not saved: that doesn't look like a HackerOne token. Copy the whole token and try again."; exit 1; }

umask 077
printf 'HACKERONE_TOKEN: "%s"\nHACKERONE_USERNAME: "%s"\n' "$t" "$u" |
  sops encrypt --filename-override "$f" --input-type yaml --output-type yaml /dev/stdin > "$out.tmp"
mv "$out.tmp" "$out"
echo "Saved. In Lab Tool, press n on the Programs screen and paste a program link."

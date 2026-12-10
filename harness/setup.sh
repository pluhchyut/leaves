#!/usr/bin/env bash
# Set up the leaves fork of SWE-agent v0.7 (MIT) under third_party/SWE-agent.
# The fork is kept as a patch series on top of the v0.7.0 tag, so what we changed is
# easy to read and to re-apply. Not based on EnIGMA+ (CC-BY-NC-4.0).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(dirname "$HERE")"
DEST="${1:-$REPO/third_party/SWE-agent}"
MAX_STEPS="${MAX_STEPS:-40}"

if [ ! -d "$DEST/.git" ]; then
  git clone --depth 1 --branch v0.7.0 https://github.com/SWE-agent/SWE-agent.git "$DEST"
fi
cd "$DEST"
for p in "$HERE"/patches/*.patch; do
  if git apply --reverse --check "$p" 2>/dev/null; then
    echo "already applied: $(basename "$p")"
  else
    git apply "$p" && echo "applied: $(basename "$p")"
  fi
done
python3 "$HERE/make_configs.py" "$DEST" --max-steps "$MAX_STEPS"

cat <<MSG

Next steps (not run automatically):
  cd $DEST && pip install -e . "swebench==2.1.0" "anthropic>=2.18"   # v0.7 breaks with newer swebench
  docker pull sweagent/enigma:latest   # the EnIGMA CTF image
  docker network create ctfnet         # SWE-agent attaches CTF containers to it
  echo "ANTHROPIC_API_KEY: '...'" > $DEST/keys.cfg
MSG

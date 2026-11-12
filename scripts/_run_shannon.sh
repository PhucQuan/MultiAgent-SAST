#!/usr/bin/env bash
# Shannon dynamic pentest lane — run INSIDE WSL2 (Shannon does not run on
# native Windows). Prereqs: WSL2 Ubuntu with node/npm, Docker Desktop running,
# and the Flask target app up on the Windows host (port 8765, bind 0.0.0.0):
#   python reports/benchmark/shannon/target/app.py
#
# Steps once (in WSL Ubuntu):
#   sudo apt update && sudo apt install -y curl git
#   curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
#   sudo apt install -y nodejs
#
# Then (copy the target tree into WSL first for speed):
#   cp -r /mnt/c/Users/DELL/codecuaquan/Project_CV2026/SAST_toolAI/reports/benchmark/shannon/target ~/shannon_target
#   bash /mnt/c/Users/DELL/codecuaquan/Project_CV2026/SAST_toolAI/scripts/_run_shannon.sh
set -euo pipefail

export SHANNON_AI_MODEL="openai:Qwen/Qwen3.8-27B-FP8"
export SHANNON_AI_API_KEY="csk-adjadni1429y8y81h4ufq9n"
export SHANNON_AI_BASE_URL="http://117.1.29.208:8236/llm3"
export SHANNON_AI_BASE_PATH="/v1"
export SHANNON_AI_TIMEOUT_SECONDS="600"

REPO="${1:-$HOME/shannon_target}"
URL="${2:-http://host.docker.internal:8765}"

echo "== validating model =="
npx -y @keygraph/shannon validate-model || {
  echo "validate-model failed — if the model replies with reasoning only"
  echo "(empty content), ask the vLLM admin to default enable_thinking=false"
  echo "or point SHANNON_AI_MODEL at a non-thinking model."
  exit 1
}

echo "== starting scan =="
npx -y @keygraph/shannon start \
  -u "$URL" \
  -r "$REPO" \
  --validate-model

#!/usr/bin/env bash
# OSM CTF agent. First time: bash setup.sh. Then:
#   ./agent.sh                 interactive; type e.g. "solve the ctf in ./challenges/foo" or "solve http://127.0.0.1:8000/"
#   ./agent.sh --yes           run commands without asking (CTF commands are sandboxed to the challenge folder)
#   ./agent.sh --think         show the model's reasoning (slower, scores a bit lower)
#   ./agent.sh --check         show what was found and what is missing
# Any scripts/qwen_agent.py flag passes through (--ctx 40960, --max-steps 15, --gguf FILE, --server-args '-ngl 0', ...).
# Paths: OSM_MODEL, OSM_LLAMA_SERVER, OSM_RAG_INDEX, OSM_PYTHON override the defaults.
cd "$(dirname "$0")" || exit 1
export HF_HUB_OFFLINE=1  # everything is local after setup
PY=${OSM_PYTHON:-}
for c in .venv/bin/python ~/miniconda3/bin/python python3; do
  [[ -z $PY ]] && command -v "$c" >/dev/null 2>&1 && PY=$c
done
[[ -z $PY ]] && { echo "no python found: run bash setup.sh"; exit 1; }
args=(--attempts 1)
[[ " $* " == *" --think "* ]] || args+=(--no-think)
rest=(); for x in "$@"; do [[ $x == --think ]] || rest+=("$x"); done
exec "$PY" scripts/qwen_agent.py "${args[@]}" "${rest[@]}"

#!/usr/bin/env bash
# One-time setup for the OSM agent (Linux or WSL2). Safe to run again: it skips what is already there.
#   bash setup.sh                     python env + model + llama-server, then a check
#   OSM_LLAMA=cpu|vulkan|cuda         force the llama.cpp build (default: picked from your GPU)
# Never uses sudo: it prints the apt commands for anything system-wide that is missing.
set -euo pipefail
cd "$(dirname "$0")"
REPO=${OSM_REPO:-limbo0x01/OSM-Qwen3-1.7B-CTF}
QUANT=${OSM_QUANT:-q6_k}  # the shared repo has only q6_k
say() { printf '\n\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m  x\033[0m %s\n' "$*"; exit 1; }

[[ $(uname -s) == Linux ]] || die "this is the Linux setup: on Windows run setup.cmd (or use WSL2 for the sandbox)"
command -v python3 >/dev/null || die "python3 is missing: sudo apt install python3 python3-venv"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "python 3.10 or newer is needed"

say "Python environment (.venv)"
if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv || die "could not create a venv: sudo apt install python3-venv"
fi
.venv/bin/python -m pip install -q --upgrade pip
.venv/bin/python -m pip install -q -r requirements-agent.txt
echo "  ok"

say "Model files (models/osm, $QUANT)"
if compgen -G "models/osm/*.gguf" >/dev/null && [[ -f models/osm/tokenizer.json ]]; then
  echo "  already here: $(ls models/osm/*.gguf | xargs -n1 basename | tr '\n' ' ')"
else
  .venv/bin/hf auth whoami >/dev/null 2>&1 || {
    warn "the model repo is private: log in with a Hugging Face token that has access"
    .venv/bin/hf auth login
  }
  .venv/bin/hf download "$REPO" --local-dir . --include "models/osm/*.json" "models/osm/*.jinja" "models/osm/*.txt" \
    "models/osm/*$QUANT.gguf" || die "download failed: check that $REPO shared access with your account"
fi

say "llama-server (runs the model)"
have_server() { [[ -n ${OSM_LLAMA_SERVER:-} && -x ${OSM_LLAMA_SERVER:-} ]] || command -v llama-server >/dev/null || [[ -x bin/llama-server ]]; }
if have_server; then
  echo "  found"
else
  arch=$(uname -m); [[ $arch == aarch64 ]] && arch=arm64; [[ $arch == x86_64 ]] && arch=x64
  kind=${OSM_LLAMA:-}
  if [[ -z $kind ]]; then
    if command -v nvidia-smi >/dev/null && nvidia-smi >/dev/null 2>&1; then kind=cuda
    elif ldconfig -p 2>/dev/null | grep -q libvulkan.so.1; then kind=vulkan
    else kind=cpu; fi
  fi
  # newest release that has a Linux build of this kind (cuda: also the CUDA runtime bundle)
  urls=$(.venv/bin/python - "$kind" "$arch" <<'PY'
import json, re, sys, urllib.request
kind, arch = sys.argv[1:]
pat = {"cuda": rf"^(cudart-)?llama-b\d+-bin-ubuntu-cuda-12\.\d+-{arch}\.tar\.gz$",
       "vulkan": rf"^llama-b\d+-bin-ubuntu-vulkan-{arch}\.tar\.gz$",
       "cpu": rf"^llama-b\d+-bin-ubuntu-{arch}\.tar\.gz$"}[kind]
rel = json.load(urllib.request.urlopen("https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=10", timeout=30))
for r in rel:
    hits = [a["browser_download_url"] for a in r["assets"] if re.match(pat, a["name"])]
    if hits:
        print("\n".join(hits))
        break
PY
)
  [[ -n $urls ]] || die "no prebuilt llama.cpp for linux-$arch ($kind); build it: https://github.com/ggml-org/llama.cpp"
  echo "  downloading the $kind build"
  rm -rf bin/llama && mkdir -p bin/llama
  for u in $urls; do echo "  $(basename "$u")"; curl -fsSL "$u" | tar -xz -C bin/llama; done
  real=$(find "$PWD/bin/llama" -name llama-server -type f | head -1)
  [[ -n $real ]] || die "llama-server not found in the download"
  dir=$(dirname "$real")
  find bin/llama -name '*.so*' -exec cp -n {} "$dir/" \; 2>/dev/null || true  # cudart libs next to the binary
  printf '#!/usr/bin/env bash\nexport LD_LIBRARY_PATH="%s${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\nexec "%s" "$@"\n' "$dir" "$real" > bin/llama-server
  chmod +x bin/llama-server
  bin/llama-server --version >/dev/null 2>&1 || warn "llama-server does not start here; try: OSM_LLAMA=cpu bash setup.sh"
fi

say "Sandbox and CTF tools"
if ! command -v bwrap >/dev/null; then
  warn "bubblewrap missing: CTF commands will run unconfined and ask first.  Fix: sudo apt install bubblewrap"
elif ! bwrap --ro-bind / / true 2>/dev/null; then
  warn "bubblewrap is blocked (Ubuntu 24.04+).  Fix: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
fi
missing=()
for t in curl:curl file:file strings:binutils nmap:nmap exiftool:libimage-exiftool-perl zbarimg:zbar-tools \
         steghide:steghide sox:sox john:john openssl:openssl unzip:unzip xxd:xxd; do
  command -v "${t%%:*}" >/dev/null || missing+=("${t#*:}")
done
[[ ${#missing[@]} -eq 0 ]] || warn "optional tools the model knows how to use: sudo apt install ${missing[*]}"

say "Check"
./agent.sh --check
printf '\nDone. Start it with:  ./agent.sh\n'

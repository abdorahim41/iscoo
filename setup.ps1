# One-time setup for the OSM agent on Windows. Safe to run again: it skips what is already there.
#   setup.cmd   (or: powershell -ExecutionPolicy Bypass -File setup.ps1)
#   $env:OSM_LLAMA = "cpu" | "vulkan" | "cuda"   force the llama.cpp build (default: picked from your GPU)
# Never asks for admin: it prints the winget command for anything missing.
# "Continue": under "Stop", Windows PowerShell 5.1 aborts when a native program (hf, llama-server) writes to stderr
$ErrorActionPreference = "Continue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = "SilentlyContinue"   # Invoke-WebRequest is very slow with its progress bar
Set-Location $PSScriptRoot
$Repo = if ($env:OSM_REPO) { $env:OSM_REPO } else { "limbo0x01/OSM-Qwen3-1.7B-CTF" }
$Quant = if ($env:OSM_QUANT) { $env:OSM_QUANT } else { "q6_k" }
function Say($m) { Write-Host "`n==> $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  ! $m" -ForegroundColor Yellow }
function Die($m) { Write-Host "  x $m" -ForegroundColor Red; exit 1 }
$check = "import sys; sys.exit(sys.version_info < (3, 10))"

Say "Python environment (.venv)"
$venvPy = ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPy)) {
    $py = $null
    if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 -c $check; if ($LASTEXITCODE -eq 0) { $py = @("py", "-3") } }
    if (-not $py -and (Get-Command python -ErrorAction SilentlyContinue)) { & python -c $check; if ($LASTEXITCODE -eq 0) { $py = @("python") } }
    if (-not $py) { Die "Python 3.10+ is missing: winget install Python.Python.3.12   (then open a new terminal)" }
    $pyArgs = @($py | Select-Object -Skip 1)
    & $py[0] @pyArgs -m venv .venv
    if ($LASTEXITCODE -ne 0) { Die "could not create .venv" }
}
& $venvPy -m pip install -q --upgrade pip
& $venvPy -m pip install -q -r requirements-agent.txt
if ($LASTEXITCODE -ne 0) { Die "pip install failed" }
Write-Host "  ok"

Say "Model files (models\osm, $Quant)"
$hf = ".venv\Scripts\hf.exe"
if ((Test-Path "models\osm\*.gguf") -and (Test-Path "models\osm\tokenizer.json")) {
    Write-Host "  already here"
} else {
    & $hf auth whoami *> $null
    if ($LASTEXITCODE -ne 0) {
        Warn "the model repo is private: log in with a Hugging Face token that has access"
        & $hf auth login
    }
    & $hf download $Repo --local-dir . --include "models/osm/*.json" "models/osm/*.jinja" "models/osm/*.txt" "models/osm/*$Quant.gguf"
    if ($LASTEXITCODE -ne 0) { Die "download failed: check that $Repo is shared with your account" }
}

Say "llama-server (runs the model)"
$server = Get-ChildItem bin\llama -Recurse -Filter llama-server.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if ($env:OSM_LLAMA_SERVER -or (Get-Command llama-server -ErrorAction SilentlyContinue) -or $server) {
    Write-Host "  found"
} else {
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
    $kind = $env:OSM_LLAMA
    if (-not $kind) {
        if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) { $kind = "cuda" }
        elseif (Test-Path "$env:WINDIR\System32\vulkan-1.dll") { $kind = "vulkan" }
        else { $kind = "cpu" }
    }
    $pats = @{
        cuda   = @("^llama-b\d+-bin-win-cuda-12\.\d+-$arch\.zip$", "^cudart-llama-bin-win-cuda-12\.\d+-$arch\.zip$")
        vulkan = @("^llama-b\d+-bin-win-vulkan-$arch\.zip$")
        cpu    = @("^llama-b\d+-bin-win-cpu-$arch\.zip$")
    }[$kind]
    $urls = @()
    try { $rels = Invoke-RestMethod "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=10" -ErrorAction Stop }
    catch { Die "could not reach GitHub to download llama.cpp: $_" }
    foreach ($r in $rels) {
        $urls = @($r.assets | Where-Object { $n = $_.name; @($pats | Where-Object { $n -match $_ }).Count -gt 0 } |
                  ForEach-Object { $_.browser_download_url })
        if ($urls.Count -ge $pats.Count) { break }   # newest release with every file (cuda: also the CUDA runtime)
    }
    if ($urls.Count -lt $pats.Count) { Die "no prebuilt llama.cpp for windows-$arch ($kind); try: `$env:OSM_LLAMA='cpu'; .\setup.cmd" }
    Write-Host "  downloading the $kind build"
    if (Test-Path bin\llama) { Remove-Item bin\llama -Recurse -Force }
    New-Item -ItemType Directory bin\llama | Out-Null
    foreach ($u in $urls) {
        $zip = Join-Path $env:TEMP (Split-Path $u -Leaf)
        Write-Host "  $(Split-Path $u -Leaf)"
        try {
            Invoke-WebRequest $u -OutFile $zip -UseBasicParsing -ErrorAction Stop
            Expand-Archive $zip -DestinationPath bin\llama -Force -ErrorAction Stop
        } catch { Die "download failed: $_" }
        Remove-Item $zip
    }
    $server = Get-ChildItem bin\llama -Recurse -Filter llama-server.exe | Select-Object -First 1
    if (-not $server) { Die "llama-server.exe not found in the download" }
    # the CUDA runtime DLLs must sit next to the exe
    Get-ChildItem bin\llama -Recurse -Filter *.dll | Where-Object { $_.DirectoryName -ne $server.DirectoryName } |
        Copy-Item -Destination $server.DirectoryName -Force
    & $server.FullName --version *> $null
    if ($LASTEXITCODE -ne 0) { Warn "llama-server does not start here; try:  `$env:OSM_LLAMA='cpu'; .\setup.cmd" }
}

Say "Git Bash (runs the model's commands)"
$git = Get-Command git -ErrorAction SilentlyContinue
if ($env:OSM_BASH -or $git -or (Test-Path "C:\Program Files\Git\bin\bash.exe")) {
    Write-Host "  found"
} else {
    Warn "Git for Windows is missing, so the model can't run commands:  winget install Git.Git   (then open a new terminal)"
}
Warn "Windows has no sandbox like Linux: the agent asks before every command unless you pass --yes."
Warn "For the full tool set (strings, binwalk, steghide, ...) and the sandbox, WSL2 + setup.sh works better."

Say "Check"
& .\agent.cmd --check
Write-Host "`nDone. Start it with:  .\agent.cmd"

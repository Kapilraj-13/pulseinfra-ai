# Build and launch the air-gapped local Docker sandbox for PulseInfra AI (Phase 2).
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker Desktop is not installed or not on PATH. Install Docker Desktop for Windows first: https://www.docker.com/products/docker-desktop/"
    exit 1
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    docker build -f Dockerfile.sandbox -t pulseinfra-sandbox:latest .
    $existing = docker ps -a --format '{{.Names}}'
    if ($existing -contains "pulseinfra_sandbox") {
        docker rm -f pulseinfra_sandbox | Out-Null
    }
    docker run -d `
        --name pulseinfra_sandbox `
        --network none `
        --cap-drop ALL `
        --cap-add NET_BIND_SERVICE `
        --cap-add SETUID `
        --cap-add SETGID `
        --cap-add CHOWN `
        --cap-add DAC_OVERRIDE `
        --security-opt no-new-privileges:true `
        --memory 256m `
        --cpus 0.5 `
        --pids-limit 64 `
        --tmpfs /var/log/pulseinfra:rw,noexec,nosuid,size=16m `
        pulseinfra-sandbox:latest
    Write-Host "Air-gapped container 'pulseinfra_sandbox' is running (--network none)."
    Write-Host "Set PULSE_SANDBOX_MODE=docker in .env and run: uv run streamlit run app.py"
}
finally {
    Pop-Location
}

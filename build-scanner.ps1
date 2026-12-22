# Builds Veritas.exe (single file, no .NET needed on the PC being checked).
# Usage:  .\build-scanner.ps1 -PanelUrl https://panel.mon-serveur.fr
param(
    [string]$PanelUrl = "http://127.0.0.1:8000"
)

$ErrorActionPreference = "Stop"
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Write-Error "Installe le SDK .NET 8 : winget install Microsoft.DotNet.SDK.8"
}

$out = Join-Path $PSScriptRoot "dist"
$exe = Join-Path $out "Veritas.exe"

# An exe that is running cannot be replaced.
$running = Get-Process -Name Veritas -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and ($_.Path -ieq $exe) }
if ($running) {
    Write-Host "Veritas.exe est encore ouvert (fenêtre du scan précédent). Ferme-la, puis relance ce script." -ForegroundColor Yellow
    exit 1
}

dotnet publish (Join-Path $PSScriptRoot "scanner\Veritas.Scanner.csproj") -c Release -o $out "-p:PanelUrl=$PanelUrl"
if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "La compilation a échoué (voir les erreurs ci-dessus)." -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host ("Veritas.exe -> $exe ({0:N1} Mo)" -f ((Get-Item $exe).Length / 1MB)) -ForegroundColor Green
Write-Host "Panel compilé dans l'exe : $PanelUrl"
Write-Host "Le panel sert cet exe : le joueur colle  irm $PanelUrl/c/<PIN> | iex  dans PowerShell."

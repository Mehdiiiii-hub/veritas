# Installe ou met à jour Veritas pour l'utilisateur courant (aucun droit admin nécessaire pour installer).
#
#   irm https://raw.githubusercontent.com/Mehdiiiii-hub/veritas/main/install.ps1 | iex
#
# Télécharge la dernière release GitHub, vérifie son empreinte SHA-256, copie Veritas.exe dans
# %LOCALAPPDATA%\Programs\Veritas et ajoute ce dossier au PATH : la commande `veritas` marche partout.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest est beaucoup plus rapide sans barre de progression

$repo = 'Mehdiiiii-hub/veritas'
$base = "https://github.com/$repo/releases/latest/download"
$dir  = Join-Path $env:LOCALAPPDATA 'Programs\Veritas'
$exe  = Join-Path $dir 'Veritas.exe'
$tmp  = "$exe.download"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Write-Host ''
Write-Host '  Installation de Veritas...' -ForegroundColor Magenta
New-Item -ItemType Directory -Force -Path $dir | Out-Null

try {
    Invoke-WebRequest "$base/Veritas.exe" -OutFile $tmp -UseBasicParsing
    Invoke-WebRequest "$base/Veritas.exe.sha256" -OutFile "$tmp.sha256" -UseBasicParsing
    $expected = ((Get-Content "$tmp.sha256" -Raw).Trim() -split '\s+')[0]
    $actual = (Get-FileHash $tmp -Algorithm SHA256).Hash
    if ($actual -ne $expected.ToUpperInvariant()) {
        throw 'Empreinte SHA-256 différente de celle publiée : fichier corrompu ou modifié, installation annulée.'
    }
    Move-Item -Force $tmp $exe
}
finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $tmp, "$tmp.sha256"
}

# Lecture et écriture directes du registre : [Environment] développerait les %VARIABLES% et passerait le PATH en REG_SZ.
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
$userPath = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
$entries = $userPath -split ';' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) }
if ($entries -notcontains $dir) {
    $kind = if ($userPath) { $key.GetValueKind('Path') } else { 'ExpandString' }
    $key.SetValue('Path', "$($userPath.TrimEnd(';'));$dir".TrimStart(';'), $kind)
    # Supprimer une variable absente ne change rien, mais prévient Windows que l'environnement a changé.
    [Environment]::SetEnvironmentVariable('VERITAS_REFRESH', $null, 'User')
    $env:Path += ";$dir"
}
$key.Close()

Write-Host "  Veritas installé : $exe" -ForegroundColor Green
Write-Host ''
Write-Host '  veritas scan     analyse complète de ce PC (rapport local)'
Write-Host '  veritas check    check demandé par un staff (PIN)'
Write-Host '  veritas update   met à jour les règles de détection'
Write-Host ''
Write-Host '  Ouvre une nouvelle fenêtre de terminal si la commande veritas n''est pas reconnue.' -ForegroundColor DarkGray

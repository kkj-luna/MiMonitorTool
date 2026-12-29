#Requires -Version 5.1
param(
    [Parameter(Mandatory = $true)]
    [string]$VersionFile,
    [Parameter(Mandatory = $true)]
    [string]$ManifestFile,
    [Parameter(Mandatory = $true)]
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'

$version = (Get-Content -LiteralPath $VersionFile -Raw).Trim()
if ($version -notmatch '^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$') {
    throw "Invalid version '$version' in $VersionFile. Expected x.y.z or x.y.z-prerelease."
}

$major = [int]$Matches[1]
$minor = [int]$Matches[2]
$patch = [int]$Matches[3]
$numeric = "$major.$minor.$patch.0"

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$header = @(
    '#ifndef GPRO_APP_VERSION_GENERATED_H'
    '#define GPRO_APP_VERSION_GENERATED_H'
    "#define GPRO_APP_VERSION `"$version`""
    "#define GPRO_VERSION_MAJOR $major"
    "#define GPRO_VERSION_MINOR $minor"
    "#define GPRO_VERSION_PATCH $patch"
    '#define GPRO_VERSION_BUILD 0'
    '#endif'
)
$headerPath = Join-Path $OutDir 'AppVersion.generated.h'
[System.IO.File]::WriteAllText($headerPath, ($header -join "`r`n") + "`r`n", (New-Object System.Text.ASCIIEncoding))

$manifest = Get-Content -LiteralPath $ManifestFile -Raw
if ($manifest -notmatch '<assemblyIdentity\s+version="[^"]*"') {
    throw "assemblyIdentity version attribute not found in $ManifestFile"
}
$updatedManifest = [regex]::Replace(
    $manifest,
    '(<assemblyIdentity\s+version=")[^"]*(")',
    ('${1}' + $numeric + '${2}')
)
$manifestOut = Join-Path $OutDir 'app.generated.manifest'
[System.IO.File]::WriteAllText($manifestOut, $updatedManifest, (New-Object System.Text.UTF8Encoding($false)))

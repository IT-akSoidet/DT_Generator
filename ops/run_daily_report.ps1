Param(
    [string]$BaseUrl = "http://127.0.0.1:5000",
    [string]$OutDir = ".\\reports\\daily"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}

$dateSuffix = Get-Date -Format "yyyyMMdd_HHmmss"
$zipPath = Join-Path $OutDir "report_$dateSuffix.zip"
$htmlPath = Join-Path $OutDir "report_$dateSuffix.html"

# In service mode URL/token are taken from env by backend.
# Only project selector value is required. Example: "MyProject 1.2.3 (uuid)"
if (-not $env:DTRG_PROJECT_SELECTOR_VALUE) {
    throw "Set DTRG_PROJECT_SELECTOR_VALUE env variable before running script."
}

$form = @{
    project = $env:DTRG_PROJECT_SELECTOR_VALUE
    url     = $env:DTRG_URL
    token   = $env:DTRG_TOKEN
}

Invoke-WebRequest -Uri "$BaseUrl/reports/get_report" -Method Post -Form $form -OutFile $zipPath | Out-Null
Invoke-WebRequest -Uri "$BaseUrl/reports/latest/html" -Method Get -OutFile $htmlPath | Out-Null

Write-Output "Saved ZIP:  $zipPath"
Write-Output "Saved HTML: $htmlPath"

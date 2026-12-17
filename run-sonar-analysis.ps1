param(
    [Parameter(Mandatory=$true)]
    [string]$SonarToken,
    [string]$SonarUrl = "http://localhost:9001"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "=== 1. Escaneando app-vulnerable (ANTES) ===" -ForegroundColor Red
Set-Location (Join-Path $root "app-vulnerable")
mvn clean verify sonar:sonar "-Dsonar.host.url=$SonarUrl" "-Dsonar.token=$SonarToken"

Write-Host "`n=== 2. Escaneando app-seguro (DESPUES) ===" -ForegroundColor Green
Set-Location (Join-Path $root "app-seguro")
mvn clean verify sonar:sonar "-Dsonar.host.url=$SonarUrl" "-Dsonar.token=$SonarToken"

Write-Host "`nAnalisis completo! Abre $SonarUrl en tu navegador para ver ambos proyectos." -ForegroundColor Cyan

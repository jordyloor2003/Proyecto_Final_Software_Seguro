# Script rapido para la presentacion en clase (Grupo 5 - OWASP A07:2025)
# Levanta ambas aplicaciones en ventanas separadas y ejecuta la demostracion de ataques.

$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Iniciando app-vulnerable (puerto 8080) y app-seguro (puerto 8081)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\app-vulnerable'; mvn spring-boot:run"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\app-seguro'; mvn spring-boot:run"

Write-Host "Esperando que ambos servidores esten listos..." -ForegroundColor Yellow
for ($i = 0; $i -lt 30; $i++) {
    $ok80 = (Test-NetConnection -ComputerName localhost -Port 8080 -WarningAction SilentlyContinue).TcpTestSucceeded
    $ok81 = (Test-NetConnection -ComputerName localhost -Port 8081 -WarningAction SilentlyContinue).TcpTestSucceeded
    if ($ok80 -and $ok81) { break }
    Start-Sleep -Seconds 2
}

Write-Host "Ejecutando script comparativo de escenarios y ataques..." -ForegroundColor Green
python "$root\exploits\demo_ataques.py" all

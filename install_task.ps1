# install_task.ps1 - registra la tarea diaria de NetWatch (hora aleatoria dentro de una ventana).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File install_task.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File install_task.ps1 -Uninstall
#   powershell -NoProfile -ExecutionPolicy Bypass -File install_task.ps1 -At 00:01 -RandomMinutes 1435
#
# No necesita administrador: la tarea corre como el usuario actual, con privilegios limitados.
# El desfase aleatorio lo aplica el propio Programador de tareas (RandomDelay): por defecto la base
# es 00:01 y el desfase 1435 minutos (23 h 55 min), asi que cada dia cae a una hora distinta
# dentro del dia completo. Un sondeo a hora fija lo anticipa cualquiera que quiera pasar
# desapercibido; uno uniforme en 24 h no deja patron.

param(
    [string]$At = "00:01",
    [int]$RandomMinutes = 1435,
    [string]$TaskName = "NetWatch diario",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Script = Join-Path $Root "run_daily.ps1"

if (-not (Test-Path $Script)) { throw "no encuentro run_daily.ps1 en $Root" }

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "tarea '$TaskName' eliminada"
    return
}

$action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument ("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"{0}`"" -f $Script) `
    -WorkingDirectory $Root

$trigger = New-ScheduledTaskTrigger -Daily -At $At
# desfase aleatorio diario: hasta N minutos despues de la hora base
$trigger.RandomDelay = "PT{0}M" -f $RandomMinutes

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 30) `
    -MultipleInstances IgnoreNew

$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Settings $settings -Principal $principal `
    -Description "Captura diaria loopback + frontera, analisis NetWatch y alerta si hay cambios." | Out-Null

Write-Host "tarea registrada: '$TaskName'"
Write-Host ("  base {0} + desfase aleatorio 0-{1} min cada dia" -f $At, $RandomMinutes)
Write-Host ("  accion: {0}" -f $Script)
Get-ScheduledTask -TaskName $TaskName | Select-Object TaskName, State |
    Format-Table -AutoSize

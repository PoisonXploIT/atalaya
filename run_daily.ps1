# run_daily.ps1 - pasada diaria de NetWatch: captura loopback + frontera, estado, analisis y alerta.
#
# Lo lanza la tarea programada "NetWatch diario" (ver install_task.ps1). Tambien se puede
# ejecutar a mano:  powershell -NoProfile -ExecutionPolicy Bypass -File run_daily.ps1
#
# Secuencia:
#   1. border_watch.py en segundo plano (frontera, 90 s)
#   2. dumpcap en la interfaz de loopback (90 s)  -> tshark -r -> loopback.tsv
#   3. collect_state.py en segundo plano durante la ventana (inventario + muestras de sockets)
#   4. analyze_watch.py con --external y --sockets  -> metrics, diff, selfcheck, alerta, md, pdf
#   5. resumen en runs\historial.log y, si hay novedades, runs\<fecha>\ALERTA.txt

param(
    [int]$Seconds = 90,
    [string]$Day = "",
    [string]$BaselineFile = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Tshark = "C:\Program Files\Wireshark\tshark.exe"
$Dumpcap = "C:\Program Files\Wireshark\dumpcap.exe"
# Interprete: NO se fia de PATH (dentro de Hermes apunta al venv del agente). Orden:
#   $env:NETWATCH_PYTHON  ->  Python312 del usuario  ->  python del PATH
$Python = $null
# python.txt lo escribe el instalador (es pythonw.exe; aqui hace falta python.exe, de la misma carpeta)
$Elegido = ""
if (Test-Path "$Root\python.txt") { $Elegido = (Get-Content "$Root\python.txt" -TotalCount 1).Trim() -replace 'pythonw\.exe$', 'python.exe' }
foreach ($cand in @($env:NETWATCH_PYTHON, $Elegido,
                    "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
                    "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe")) {
    if ($cand -and (Test-Path $cand)) { $Python = $cand; break }
}
if (-not $Python) { $Python = (Get-Command python).Source }
$Loopback = "\Device\NPF_Loopback"

if (-not $Day) { $Day = Get-Date -Format "yyyy-MM-dd" }
$Out = Join-Path $Root ("runs\" + $Day)
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Log = Join-Path $Root "runs\historial.log"

function Log($msg) {
    $line = "{0}  {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $msg
    Add-Content -Path $Log -Value $line
    Write-Host $line
}

Log "=== pasada $Day ==="
Log ("interprete: " + $Python)

try {
    Log "frontera: $Seconds s en la interfaz con salida"
    $border = Start-Job -ScriptBlock {
        param($py, $root, $out, $secs)
        Set-Location $root
        & $py border_watch.py --seconds $secs --out $out --baseline (Join-Path $root "runs\border_baseline.json") *>&1
    } -ArgumentList $Python, $Root, $Out, $Seconds

    Log "censo: muestreo de sockets mientras se captura ($Seconds s, cada 5 s)"
    $censo = Start-Job -ScriptBlock {
        param($py, $root, $out, $secs)
        Set-Location $root
        & $py collect_state.py --out $out --seconds $secs --interval 5 *>&1
    } -ArgumentList $Python, $Root, $Out, $Seconds

    Log "loopback: $Seconds s en $Loopback"
    $pcap = Join-Path $Out "loopback.pcapng"
    & $Dumpcap -i $Loopback -a ("duration:" + $Seconds) -w $pcap -q
    if (-not (Test-Path $pcap)) { Log "FALLO: dumpcap no escribio el pcap" }

    Log "censo: se espera al trabajo de muestreo"
    Wait-Job $censo -Timeout 120 | Out-Null
    Receive-Job $censo | Out-File -Append -Encoding UTF8 (Join-Path $Out "collect_run.log")
    Remove-Job $censo -Force
    if (-not (Test-Path (Join-Path $Out "sockets_start.csv"))) {
        Log "FALLO: el censo no dejo sockets_start.csv; puertos en escucha no evaluables"
    }

    if (Test-Path $pcap) {
        Log "loopback: pcap -> TSV"
        $tsv = Join-Path $Out "loopback.tsv"
        $fields = @(
            "frame.time_relative", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
            "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
            "tcp.flags", "tcp.seq", "tcp.ack", "tcp.len", "frame.len",
            "_ws.col.Protocol", "_ws.col.Info", "http.request.uri", "http.response.code",
            "tls.handshake.extensions_server_name"
        )
        $args = @("-r", $pcap, "-T", "fields", "-E", "separator=/t", "-E", "header=y", "-E", "occurrence=f")
        foreach ($f in $fields) { $args += @("-e", $f) }
        & $Tshark @args | Set-Content -Path $tsv -Encoding UTF8
    }

    Wait-Job $border -Timeout 300 | Out-Null
    Receive-Job $border | Out-File -Append -Encoding UTF8 (Join-Path $Out "border_run.log")
    Remove-Job $border -Force
    if (-not (Test-Path (Join-Path $Out "border.json"))) {
        # la frontera es opcional: si falla, la pasada sigue y el informe lo dira
        Log "frontera sin resultado: se continua solo con loopback"
        $vacio = '{"tool":"border_watch","interface":"","seconds":0,"packets":0,' +
                 '"bytes_total":0,"destroyed_non_border":{},"total_out":0,"total_in":0,' +
                 '"destinations":[],"sni":[],"dns":[],"flags":[],' +
                 '"policy":{"alerts":[],"counts":{},"expected":{"bytes_out":0,"bytes_in":0,"destinations":0}},' +
                 '"scope_note":"captura de frontera fallida"}'
        $vacio | Set-Content -Encoding UTF8 (Join-Path $Out "border.json")
    }

    # Reanalisis de la frontera ya con el censo de sockets delante: asi cada destino queda
    # atribuido a su proceso y clasificado (uso normal / salida local / entrante / revisar).
    $ext = Join-Path $Out "external.tsv"
    $sock = Join-Path $Out "sockets_start.csv"
    $proc = Join-Path $Out "processes.csv"
    # Las muestras dan nombre a las conexiones cortas que el censo no ve.
    $samp = Join-Path $Out "socket_samples.csv"
    $muestras = @()
    if (Test-Path $samp) { $muestras = @("--samples", $samp) }
    if ((Test-Path $ext) -and (Test-Path $sock)) {
        $out2 = & $Python border_watch.py --from-tsv $ext --out $Out --sockets $sock --processes $proc $muestras *>&1
        $out2 | Out-File -Append -Encoding UTF8 (Join-Path $Out "border_run.log")
    }

    Log "analisis"
    if (-not $BaselineFile) { $BaselineFile = Join-Path $Root "runs\baseline.json" }
    $base = $BaselineFile
    $a = @("analyze_watch.py", "--day", $Day,
           "--loopback", (Join-Path $Out "loopback.tsv"),
           "--sockets", (Join-Path $Out "sockets_start.csv"),
           "--processes", (Join-Path $Out "processes.csv"),
           "--out", $Out, "--pdf", "--update-baseline")
    if (Test-Path (Join-Path $Out "external.tsv")) { $a += @("--external", (Join-Path $Out "external.tsv")) }
    # las muestras de sockets son las que evaluan el detector de procesos puente; sin esto
    # salia "no_evaluable" en todas las pasadas
    if (Test-Path (Join-Path $Out "socket_samples.csv")) { $a += @("--samples", (Join-Path $Out "socket_samples.csv")) }
    if (Test-Path $base) { $a += @("--baseline", $base) } else { $a += @("--baseline", $base, "--freeze-baseline") }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $runOut = & $Python @a 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    # compactado: fuera capturas crudas del dia y sobrantes de dias viejos
    $maint = & $Python retention.py --runs (Join-Path $Root "runs") *>&1
    $maint | Out-File -Append -Encoding UTF8 (Join-Path $Root "runs\historial.log")
    Log ("mantenimiento: " + (($maint | Select-Object -Last 1) -join " "))

    if ($code -ne 0) {
        Log ("analisis termino con codigo " + $code)
        ($runOut | Out-String) | Set-Content -Encoding UTF8 (Join-Path $Out "ERROR.txt")
        $code = 0   # la pasada se archiva igual; el error queda visible en ERROR.txt
    }
    $runOut | Out-File -Encoding UTF8 (Join-Path $Out "analyze_run.log")
    $runOut | Select-Object -Last 25 | ForEach-Object { Log $_ }

    $alerta = Join-Path $Out "alerta_5_lineas.txt"
    if (Test-Path $alerta) {
        $txt = Get-Content -Raw $alerta
        if ($txt -notmatch "^OK - sin cambios") {
            Copy-Item $alerta (Join-Path $Out "ALERTA.txt") -Force
            Log "ALERTA: $(($txt -split "`r?`n")[1])"
            if ($env:NETWATCH_NOTIFY_CMD) {
                try { & $env:NETWATCH_NOTIFY_CMD "NetWatch $Day" $txt } catch { Log "aviso externo fallido" }
            }
        } else {
            Log "sin cambios respecto a la linea base"
        }
    }
    Log "fin: $Out"
} catch {
    Log ("FALLO: " + $_.Exception.Message)
    $code = 1
} finally {
    # el cerrojo del panel: si no se borra, el boton se queda en "Capturando..." para siempre
    $lock = Join-Path $Root "runs\.run.lock"
    if (Test-Path $lock) { Remove-Item $lock -Force -ErrorAction SilentlyContinue }
    Log "cerrojo liberado"
}
exit $code

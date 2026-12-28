#!/usr/bin/env python3
"""La captura diaria en Linux: lo mismo que run_daily.ps1 hace en Windows. Solo biblioteca estandar y tshark.

    python3 captura.py [--seconds 90] [--day 2026-01-31]
"""
import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
RUNS = RAIZ / "runs"
CAMPOS = ["frame.time_relative", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
          "tcp.flags", "tcp.seq", "tcp.ack", "tcp.len", "frame.len", "_ws.col.Protocol", "_ws.col.Info", "http.request.uri",
          "http.response.code", "tls.handshake.extensions_server_name"]


def apunta(msg):
    linea = "%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    with open(RUNS / "historial.log", "a", encoding="utf-8") as fh:
        fh.write(linea + "\n")
    print(linea)


def py(*args, **k):
    return subprocess.run([sys.executable, *map(str, args)], cwd=RAIZ, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, **k)


def pasada(dia, segundos):
    out = RUNS / dia
    out.mkdir(parents=True, exist_ok=True)
    apunta("=== pasada %s ===" % dia)
    dumpcap, tshark = shutil.which("dumpcap"), shutil.which("tshark")
    if not tshark or not dumpcap:
        (out / "ERROR.txt").write_text("Falta tshark: instala el paquete «tshark» de tu distribución.\n", encoding="utf-8")
        apunta("FALLO: falta tshark")
        return 1
    abrir = lambda nombre, *a: subprocess.Popen([sys.executable, *map(str, a)], cwd=RAIZ, stdin=subprocess.DEVNULL,  # noqa: E731
                                                stdout=open(out / nombre, "w", encoding="utf-8"), stderr=subprocess.STDOUT)
    frontera = abrir("border_run.log", "border_watch.py", "--seconds", segundos, "--out", out, "--baseline", RUNS / "border_baseline.json")
    censo = abrir("collect_run.log", "collect_state.py", "--out", out, "--seconds", segundos, "--interval", 5)
    pcap = out / "loopback.pcapng"
    r = subprocess.run([dumpcap, "-i", "lo", "-a", "duration:%d" % segundos, "-w", str(pcap), "-q"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if not pcap.exists():
        apunta("FALLO: dumpcap no grabó nada. ¿Estás en el grupo «wireshark»? %s" % (r.stderr or "").strip()[-200:])
    censo.wait(180)
    if pcap.exists():
        orden = [tshark, "-r", str(pcap), "-T", "fields", "-E", "separator=/t", "-E", "header=y", "-E", "occurrence=f"]
        for c in CAMPOS:
            orden += ["-e", c]
        with open(out / "loopback.tsv", "wb") as fh:
            subprocess.run(orden, stdout=fh, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    frontera.wait(300)
    censados = ["--sockets", out / "sockets_start.csv", "--processes", out / "processes.csv"]
    muestras = ["--samples", out / "socket_samples.csv"] if (out / "socket_samples.csv").exists() else []
    externa = out / "external.tsv"
    if externa.exists() and (out / "sockets_start.csv").exists():
        py("border_watch.py", "--from-tsv", externa, "--out", out, *censados, *muestras)
    base = RUNS / "baseline.json"
    r = py("analyze_watch.py", "--day", dia, "--loopback", out / "loopback.tsv", *censados, "--out", out, "--pdf", "--update-baseline",
           *(["--external", externa] if externa.exists() else []), *muestras, "--baseline", base, *([] if base.exists() else ["--freeze-baseline"]))
    (out / "analyze_run.log").write_text(r.stdout + r.stderr, encoding="utf-8")
    if r.returncode:
        (out / "ERROR.txt").write_text(r.stdout + r.stderr, encoding="utf-8")
        apunta("el análisis terminó con código %d" % r.returncode)
    apunta("mantenimiento: " + (py("retention.py", "--runs", RUNS).stdout.strip().splitlines() or [""])[-1])
    apunta("fin: %s" % out)
    return 0


def main():
    ap = argparse.ArgumentParser(description="Captura diaria de Atalaya en Linux")
    ap.add_argument("--seconds", type=int, default=90)
    ap.add_argument("--day", default=time.strftime("%Y-%m-%d"))
    a = ap.parse_args()
    RUNS.mkdir(exist_ok=True)
    os.umask(0o077)                       # dice con quien habla el equipo: solo para su dueño
    try:
        return pasada(a.day, a.seconds)
    except Exception as e:  # noqa: BLE001
        apunta("FALLO: %s" % e)
        return 1
    finally:
        (RUNS / ".run.lock").unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(main())

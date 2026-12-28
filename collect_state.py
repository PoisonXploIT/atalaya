#!/usr/bin/env python3
"""collect_state.py - instantanea del estado de red y procesos para NetWatch.

Genera tres CSV que analyze_watch.py consume:

  sockets_start.csv   inventario de sockets en el instante de arrancar la ventana
  socket_samples.csv  muestras periodicas (una fila por socket y muestra)
  processes.csv       pid, nombre, ruta, usuario, arranque

Uso:
  python collect_state.py --out runs/2026-12-13 --seconds 90 --interval 15
  python collect_state.py --out runs/2026-12-13 --once          # solo inventario

Solo stdlib. Windows usa netstat + tasklist; Linux usa ss + /proc.
Los errores se imprimen y el CSV sale vacio en vez de inventar filas.
"""

import argparse
import csv
import os
import re
import socket
import subprocess

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _NO_WINDOW():
    return _CREATE_NO_WINDOW


def _STARTUP():
    if os.name != "nt":
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return si

import sys
import time

IS_WIN = os.name == "nt"


def run(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=45,
                            creationflags=_NO_WINDOW(), startupinfo=_STARTUP())
        out = p.stdout or b""
    except Exception as exc:  # noqa: BLE001
        print("AVISO: fallo al ejecutar %s: %s" % (" ".join(cmd), exc), file=sys.stderr)
        return ""
    for enc in ("utf-8", "cp850", "cp1252"):
        try:
            return out.decode(enc)
        except UnicodeDecodeError:
            continue
    return out.decode("latin-1", "replace")


def split_endpoint(ep):
    """'0.0.0.0:5432' | '[::1]:8080' | '*:*' -> (addr, port|None)."""
    ep = ep.strip()
    if ep in ("*:*", "*", ""):
        return "", None
    if ep.startswith("["):
        addr, _, port = ep.partition("]:")
        addr = addr[1:]
    else:
        addr, _, port = ep.rpartition(":")
        if not port:
            return ep, None
    try:
        return addr, int(port)
    except ValueError:
        return addr, None


def netstat_rows():
    """Devuelve (proto, local, lport, remote, rport, state, pid)."""
    out = []
    if IS_WIN:
        for line in run(["netstat", "-ano"]).splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[0] not in ("TCP", "UDP"):
                continue
            proto = parts[0].lower()
            laddr, lport = split_endpoint(parts[1])
            raddr, rport = split_endpoint(parts[2])
            state = ""
            pid = parts[-1]
            if proto == "tcp":
                if len(parts) < 5:
                    continue
                state = parts[3]
            if not pid.isdigit():
                continue
            out.append((proto, laddr, lport, raddr, rport, state, int(pid)))
    else:
        for line in run(["ss", "-tunap"]).splitlines()[1:]:
            f = line.split()
            if len(f) < 5:
                continue
            proto = "tcp" if f[0].startswith("tcp") else "udp"
            laddr, lport = split_endpoint(f[4])
            raddr, rport = split_endpoint(f[5]) if len(f) > 5 else ("", None)
            state = f[1] if proto == "tcp" else ""
            m = re.search(r"pid=(\d+)", line)
            out.append((proto, laddr, lport, raddr, rport, state, int(m.group(1)) if m else 0))
    return out


def process_rows():
    rows = []
    if IS_WIN:
        txt = run(["tasklist", "/fo", "csv", "/nh"])
        for line in csv.reader(txt.splitlines()):
            if len(line) < 2:
                continue
            rows.append({
                "pid": int(line[1]) if line[1].isdigit() else 0,
                "name": line[0],
                "session": line[2] if len(line) > 2 else "",
                "mem_kb": line[4].replace(".", "").replace(",", "") if len(line) > 4 else "",
                "started": "",
            })
    else:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open("/proc/%s/comm" % pid) as fh:
                    name = fh.read().strip()
            except OSError:
                continue
            rows.append({"pid": int(pid), "name": name, "session": "", "mem_kb": "", "started": ""})
    return rows


def exe_paths(pids):
    """Ruta del ejecutable por PID (Windows via wmic/CIM, Linux via /proc)."""
    out = {}
    if not pids:
        return out
    if IS_WIN:
        txt = run(["powershell", "-NoProfile", "-Command",
                   "Get-CimInstance Win32_Process | Select-Object ProcessId,ExecutablePath,"
                   "CreationDate | ConvertTo-Csv -NoTypeInformation"])
        for line in csv.reader(txt.splitlines()):
            if len(line) < 3 or not line[0].isdigit():
                continue
            out[int(line[0])] = {"path": line[1], "started": line[2]}
    else:
        for pid in pids:
            try:
                out[pid] = {"path": os.readlink("/proc/%d/exe" % pid), "started": ""}
            except OSError:
                out[pid] = {"path": "", "started": ""}
    return out


def write_csv(path, header, rows):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    print("%-58s %6d filas" % (path, len(rows)))


def main():
    ap = argparse.ArgumentParser(description="Instantanea de sockets y procesos para NetWatch")
    ap.add_argument("--out", required=True, help="directorio de salida de la captura")
    ap.add_argument("--seconds", type=int, default=0, help="ventana de muestreo (0 = solo inventario)")
    ap.add_argument("--interval", type=int, default=15, help="segundos entre muestras")
    ap.add_argument("--once", action="store_true", help="solo inventario, sin bucle")
    args = ap.parse_args()

    host = socket.gethostname()
    start = time.time()
    first = netstat_rows()
    procs = process_rows()
    paths = exe_paths([p["pid"] for p in procs])

    write_csv(os.path.join(args.out, "sockets_start.csv"),
              ["host", "proto", "local_addr", "local_port", "remote_addr", "remote_port", "state", "pid"],
              [[host] + list(r) for r in first if r[5] == "LISTENING" or r[5] in ("ESTABLISHED", "")])

    write_csv(os.path.join(args.out, "processes.csv"),
              ["pid", "name", "exe_path", "started", "mem_kb"],
              [[p["pid"], p["name"], paths.get(p["pid"], {}).get("path", ""),
                paths.get(p["pid"], {}).get("started", ""), p["mem_kb"]] for p in procs])

    samples = []
    if args.seconds and not args.once:
        t_end = start + args.seconds
        while time.time() < t_end:
            ts = round(time.time() - start, 3)
            for r in netstat_rows():
                if r[5] in ("LISTENING", "") and r[3] in ("0.0.0.0", "::", "", "*"):
                    continue
                samples.append([ts] + list(r))
            time.sleep(max(1, args.interval))
    write_csv(os.path.join(args.out, "socket_samples.csv"),
              ["ts", "proto", "local_addr", "local_port", "remote_addr", "remote_port", "state", "pid"],
              samples)

    listen = [r for r in first if r[5] == "LISTENING"]
    wide = [r for r in listen if r[1] in ("0.0.0.0", "::", "*")]
    print("\nInventario: %d sockets, %d en escucha, %d expuestos fuera de loopback"
          % (len(first), len(listen), len(wide)))
    for r in sorted(wide, key=lambda x: x[2] or 0):
        print("   %-4s %-18s %-6s pid %s" % (r[0], r[1], r[2], r[6]))


if __name__ == "__main__":
    main()

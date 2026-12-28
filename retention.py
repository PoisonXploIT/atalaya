"""Retencion y compactado de runs/: que el historico no crezca sin control.

Reglas:
  1. Pesado fuera: tras una pasada correcta se borran las capturas crudas
     (loopback.pcapng, loopback.tsv, external.tsv, socket_samples.csv). Todo lo que
     necesita el panel (metrics, diff, border, autocontrol, alerta e informe) se queda.
  2. Dias viejos: pasado --keep-days, del dia solo sobreviven el resumen y el PDF.
  3. Duplicados: una pasada con la misma huella que otra del mismo dia se borra; el
     panel tambien las ignora al listar.

Uso:
    python retention.py --runs runs                 # compacta y poda con los valores por defecto
    python retention.py --runs runs --keep-days 30 --dry-run
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
import time

# lo que se puede borrar sin perder nada del informe ni del panel
CRUDO = ("loopback.pcapng", "loopback.pcap", "loopback.tsv", "external.tsv",
         "socket_samples.csv", "loopback_run.log", "border_run.log", "analyze_run.log",
         "collect_run.log")
# lo que se queda siempre
ESENCIAL = ("metrics.json", "diff.json", "border.json", "selfcheck.txt",
            "alerta_5_lineas.txt")


def dias(runs):
    out = []
    for name in os.listdir(runs):
        p = os.path.join(runs, name)
        if os.path.isdir(p) and len(name) >= 10 and name[:4].isdigit() and name[4] == "-":
            out.append((name, p))
    out.sort()
    return out


def huella(day_dir):
    """Huella del contenido de una pasada: sirve para detectar repetidas."""
    m = os.path.join(day_dir, "metrics.json")
    if not os.path.exists(m):
        return None
    try:
        d = json.load(open(m, encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None
    if d.get("fingerprint"):
        return d["fingerprint"]
    partes = [str(d.get("window_s")), str(d.get("frames")), str(d.get("bytes")),
              str((d.get("tcp") or {}).get("syn")), str((d.get("tcp") or {}).get("refusals"))]
    return hashlib.sha256("|".join(partes).encode()).hexdigest()[:16]


def tam(p):
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


def tam_dir(p):
    t = 0
    for base, _dirs, files in os.walk(p):
        for f in files:
            t += tam(os.path.join(base, f))
    return t


def compactar(dia, path, dry=False):
    """Borra las capturas crudas de un dia ya analizado. Devuelve bytes liberados."""
    if not os.path.exists(os.path.join(path, "metrics.json")):
        return 0        # pasada a medias: no se toca
    libre = 0
    for f in CRUDO:
        p = os.path.join(path, f)
        if os.path.exists(p):
            libre += tam(p)
            if not dry:
                try:
                    os.remove(p)
                except OSError:
                    libre -= tam(p)
    return libre


def podar(dia, path, keep_days, dry=False):
    """De un dia antiguo deja solo el resumen y el informe."""
    if not os.path.exists(os.path.join(path, "metrics.json")):
        return 0
    libre = 0
    for f in os.listdir(path):
        if f in ESENCIAL or f.startswith("informe_ejecutivo_"):
            continue
        p = os.path.join(path, f)
        if os.path.isfile(p):
            libre += tam(p)
            if not dry:
                try:
                    os.remove(p)
                except OSError:
                    libre -= tam(p)
    return libre


def main():
    ap = argparse.ArgumentParser(description="Compactado y poda del historico de NetWatch")
    ap.add_argument("--runs", default="runs")
    ap.add_argument("--keep-days", type=int, default=60,
                    help="dias que conservan algo mas que el resumen y el PDF (por defecto 60)")
    ap.add_argument("--keep-raw-days", type=int, default=0,
                    help="dias que conservan las capturas crudas (0 = ninguna)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    runs = os.path.abspath(args.runs)
    if not os.path.isdir(runs):
        sys.exit("no existe %s" % runs)
    hoy = time.strftime("%Y-%m-%d")
    todos = dias(runs)

    # huellas vistas: la primera (la mas reciente) manda
    vistas, borrados = {}, []
    for dia, path in reversed(todos):
        h = huella(path)
        if not h:
            continue
        if h in vistas:
            borrados.append((dia, tam_dir(path)))
            if not args.dry_run:
                shutil.rmtree(path, ignore_errors=True)
            continue
        vistas[h] = dia

    liberado = 0
    for dia, path in dias(runs):
        edad = (time.mktime(time.strptime(hoy, "%Y-%m-%d"))
                - time.mktime(time.strptime(dia[:10], "%Y-%m-%d"))) / 86400.0
        # las capturas crudas no se guardan salvo que se pidan dias de gracia
        if not (args.keep_raw_days > 0 and 0 <= edad <= args.keep_raw_days):
            liberado += compactar(dia, path, args.dry_run)
        # los dias manuales no son la serie diaria: se compactan pero no se podan
        if "manual" not in dia and "selftest" not in dia and edad > args.keep_days:
            liberado += podar(dia, path, args.keep_days, args.dry_run)

    restantes = dias(runs)
    print("dias guardados: %d | repetidos borrados: %d (%s B)"
          % (len(restantes), len(borrados), sum(b for _, b in borrados)))
    for dia, b in borrados:
        print("  repetido %s - %s B" % (dia, b))
    print("liberado en crudo: %.1f MB" % (liberado / 1e6))
    if restantes:
        print("mas antiguo: %s | mas reciente: %s" % (restantes[0][0], restantes[-1][0]))
    if args.verbose:
        for dia, path in restantes:
            print("  %-22s %7.2f MB" % (dia, tam_dir(path) / 1e6))
    total = sum(tam_dir(p) for _, p in restantes)
    print("tamano total: %.1f MB" % (total / 1e6))


if __name__ == "__main__":
    main()

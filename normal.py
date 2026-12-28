"""Lo normal de varios dias: la base con la que se comparan los avisos.

Solo biblioteca estandar. analyze_watch.py la usa para que un aviso diga
"esto es el doble de lo que hace siempre" en lugar de "esto existe".
"""
import csv
import json
import os
import re
from statistics import median

DIARIA = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAXIMO_DIAS = 14


def es_diaria(nombre):
    """True solo si la pasada es una fecha suelta; -manual o -prueba no cuentan."""
    return bool(DIARIA.fullmatch(str(nombre or "")))


def por_minuto(valor, ventana):
    """Convertir un total de la ventana en 'por minuto'."""
    try:
        v = float(valor)
        w = float(ventana)
    except (TypeError, ValueError):
        return None
    if w <= 0:
        return None
    return v * 60.0 / w


def historial(runs, antes_de, maximo=MAXIMO_DIAS):
    """Pasadas diarias anteriores a `antes_de`, de la mas nueva a la mas vieja.

    Un directorio sin metrics.json, con JSON roto o sin window_s se salta.
    Cada entrada lleva _dir con su carpeta, por si alguien la quiere abrir.
    """
    limite = str(antes_de or "")[:10]
    dias = []
    try:
        nombres = os.listdir(runs)
    except OSError:
        return []
    for nombre in nombres:
        if not es_diaria(nombre):
            continue
        if nombre >= limite:
            continue
        carpeta = os.path.join(runs, nombre)
        try:
            with open(os.path.join(carpeta, "metrics.json"), encoding="utf-8") as fh:
                m = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(m, dict) or not m.get("window_s"):
            continue
        m["_dir"] = carpeta
        dias.append(m)
    dias.sort(key=lambda m: m.get("day") or "", reverse=True)
    return dias[:maximo]


def _rechazos_por_minuto(m):
    lb = m.get("loopback_only") or {}
    n = lb.get("refusals")
    if n is None:
        n = (m.get("tcp") or {}).get("refusals")
    return por_minuto(n, m.get("window_s"))


def _denegados_por_minuto(m):
    return por_minuto((m.get("http") or {}).get("401_403"), m.get("window_s"))


def _puentes(m):
    nombres = set()
    for d in m.get("detectors") or []:
        if d.get("name") != "procesos puente":
            continue
        for f in d.get("findings") or []:
            name = str(f.get("name") or "").strip().lower()
            if name:
                nombres.add(name)
    return nombres


def _puertos_escucha(m):
    puertos = set()
    ruta = os.path.join(m.get("_dir") or "", "sockets_start.csv")
    if not ruta or not os.path.exists(ruta):
        return puertos
    try:
        with open(ruta, newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                state = (r.get("state") or "").strip().upper()
                port = r.get("local_port")
                if state == "LISTENING" and str(port).isdigit():
                    puertos.add(int(port))
    except (OSError, ValueError):
        return puertos
    return puertos


def calcular(hist):
    """Lo normal de esas pasadas. Devuelve siempre las mismas claves."""
    rechazos = [x for x in (_rechazos_por_minuto(m) for m in hist) if x is not None]

    denegados = []
    for m in hist:
        if (m.get("info_frames") or 0) <= 0:
            continue
        v = _denegados_por_minuto(m)
        if v is not None:
            denegados.append(v)

    puentes = set()
    puertos = set()
    for m in hist:
        puentes |= _puentes(m)
        puertos |= _puertos_escucha(m)

    return {
        "dias": len(hist),
        "rechazos_min": round(median(rechazos), 2) if rechazos else None,
        "dias_denegados": len(denegados),
        "denegados_min": round(median(denegados), 2) if denegados else None,
        "puentes": sorted(puentes),
        "puertos": sorted(puertos),
    }

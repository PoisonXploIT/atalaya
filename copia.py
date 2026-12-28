"""Copia de seguridad de Atalaya en otro disco: el programa y todos sus datos, en un .zip comprobado. Solo biblioteca estandar.

    python copia.py ahora                          hace una copia en el destino elegido
    python copia.py restaurar <copia.zip> <carpeta vacia>
"""
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from contextlib import closing
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
AJUSTES = "_copia.json"
GUARDAR = 14
CADA = 24 * 3600
VIEJA = 14 * 86400
NOMBRE = re.compile(r"atalaya-copia-\d{4}-\d\d-\d\d-\d{6}\.zip")
FUERA = {"__pycache__", ".git", "vigia.lock", ".run.lock"}
CANDADO = threading.Lock()
LEEME = """Copia de seguridad de Atalaya.

Para recuperarla, con Python instalado: descomprime este fichero en una carpeta nueva y abre Atalaya.vbs (Windows)
o ejecuta «python3 atalaya.py --open» (Linux).

Contiene con quien habla tu equipo. No esta cifrada: guardala en un sitio tuyo.
"""


def ajustes(runs):
    try:
        a = json.loads((Path(runs) / AJUSTES).read_text(encoding="utf-8"))
        return a if isinstance(a, dict) else {}
    except (OSError, ValueError):
        return {}


def _apuntar(runs, **cambios):
    f = Path(runs) / AJUSTES
    f.write_text(json.dumps(dict(ajustes(runs), **cambios), ensure_ascii=False, indent=1), encoding="utf-8")


def elegir(runs, destino):
    """Cambia la carpeta de destino. Tiene que existir y no estar dentro de Atalaya."""
    d = Path(str(destino or "").strip().strip('"'))
    if not d.is_absolute() or not d.is_dir():
        raise ValueError("esa carpeta no existe o el disco no está conectado")
    raiz = Path(RAIZ).resolve()                  # en Windows, NOMBRE~1 y el nombre largo son la misma carpeta
    if d.resolve() == raiz or raiz in d.resolve().parents or Path(runs).resolve() in [d.resolve(), *d.resolve().parents]:
        raise ValueError("la copia tiene que ir fuera de la carpeta de Atalaya")
    _apuntar(runs, destino=str(d))


def _ficheros(raiz, runs):
    """(ruta en disco, nombre en la copia)."""
    for base, prefijo in ((raiz, ""), (runs, "runs/")):
        for f in sorted(Path(base).rglob("*")):
            rel = f.relative_to(base)
            if not f.is_file() or f.is_symlink() or FUERA & set(rel.parts) or f.suffix in (".tmp", ".pyc"):
                continue
            if not prefijo and rel.parts[0] == "runs":
                continue
            yield f, prefijo + rel.as_posix()


def _leer(f):
    if f.name != "vigia.db":
        return f.read_bytes()
    with tempfile.TemporaryDirectory() as d:                 # una foto coherente aunque el vigia este escribiendo
        with closing(sqlite3.connect(str(f), timeout=20)) as origen, closing(sqlite3.connect(os.path.join(d, "foto.db"))) as foto:
            origen.backup(foto)
        return Path(d, "foto.db").read_bytes()


def comprobar(ruta):
    """True si todo lo que dice la copia esta dentro y entero."""
    try:
        with zipfile.ZipFile(ruta) as z:
            manifiesto = json.loads(z.read("COPIA.json"))["ficheros"]
            return bool(manifiesto) and all(hashlib.sha256(z.read(n)).hexdigest() == h for n, h in manifiesto.items())
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return False


def hacer(runs, raiz=RAIZ, reloj=time.time):
    """Hace la copia y la vuelve a leer entera antes de darla por buena. Devuelve {fichero, bytes, cuantos}."""
    a = ajustes(runs)
    if not a.get("destino"):
        raise ValueError("todavía no has elegido dónde guardarla")
    d = Path(a["destino"])
    if not d.is_dir():
        raise ValueError("el disco de la copia no está conectado")
    if not CANDADO.acquire(blocking=False):
        raise ValueError("ya se está haciendo una copia")
    t = int(reloj())
    final = d / time.strftime("atalaya-copia-%Y-%m-%d-%H%M%S.zip", time.localtime(t))
    tmp = final.with_suffix(".tmp")
    try:
        manifiesto = {}
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            def meter(nombre, datos):
                manifiesto[nombre] = hashlib.sha256(datos).hexdigest()
                z.writestr(nombre, datos)
            for f, nombre in _ficheros(raiz, runs):
                try:
                    datos = _leer(f)
                except FileNotFoundError:
                    continue                                 # la limpieza diaria lo quito mientras tanto
                meter(nombre, datos)
            if a.get("repo") and Path(a["repo"]).is_dir():
                meter("historial-del-codigo.bundle", _bundle(a["repo"]))
            meter("LEEME.txt", LEEME.encode("utf-8"))
            z.writestr("COPIA.json", json.dumps({"hecha": t, "ficheros": manifiesto}, indent=1))
        if not comprobar(tmp):
            raise OSError("la copia no se pudo leer bien después de escribirla")
        os.replace(tmp, final)
        _apuntar(runs, ultima=t, fichero=final.name, bytes=final.stat().st_size, error="")
        for vieja in sorted(f for f in d.iterdir() if NOMBRE.fullmatch(f.name))[:-GUARDAR]:
            try:
                vieja.unlink()
            except OSError:
                pass                                         # la copia nueva ya esta bien: la vieja se quita otro dia
        return {"fichero": final.name, "bytes": final.stat().st_size, "cuantos": len(manifiesto)}
    except (OSError, sqlite3.Error, subprocess.SubprocessError) as e:
        _apuntar(runs, error=str(e)[:200])
        raise
    finally:
        if tmp.exists():
            tmp.unlink()
        CANDADO.release()


def _bundle(repo):
    r = subprocess.run(["git", "-C", str(repo), "bundle", "create", "-", "--all"], capture_output=True, timeout=120, stdin=subprocess.DEVNULL,
                       creationflags=0x08000000 if os.name == "nt" else 0)
    if r.returncode:
        raise OSError("no se pudo copiar el historial del código")
    return r.stdout


def si_toca(runs, reloj=time.time):
    """La automatica: una al dia, si el disco esta conectado. Sin disco no protesta: el panel dice de cuando es la ultima."""
    a = ajustes(runs)
    if a.get("destino") and reloj() - a.get("ultima", 0) >= CADA and Path(a["destino"]).is_dir():
        return hacer(runs, reloj=reloj)
    return None


def estado(runs, reloj=time.time):
    a = ajustes(runs)
    d = a.get("destino") or ""
    hay = bool(d) and Path(d).is_dir()
    return {"destino": d, "conectado": hay, "ultima": a.get("ultima"), "fichero": a.get("fichero", ""), "bytes": a.get("bytes", 0), "error": a.get("error", ""),
            "cuantas": sum(1 for f in Path(d).iterdir() if NOMBRE.fullmatch(f.name)) if hay else None,
            "vieja": bool(d) and reloj() - a.get("ultima", 0) > VIEJA}


def restaurar(ruta, carpeta):
    c = Path(carpeta).resolve()
    if c.exists() and (not c.is_dir() or any(c.iterdir())):
        raise ValueError("la carpeta de destino tiene que estar vacía")
    if not comprobar(ruta):
        raise ValueError("esa copia está dañada o no es de Atalaya")
    with zipfile.ZipFile(ruta) as z:
        nombres = list(json.loads(z.read("COPIA.json"))["ficheros"])
        if any(c not in (c / n).resolve().parents for n in nombres):
            raise ValueError("esa copia intenta escribir fuera de su carpeta")
        for n in nombres:
            (c / n).parent.mkdir(parents=True, exist_ok=True)
            (c / n).write_bytes(z.read(n))
    return len(nombres)


if __name__ == "__main__":
    if sys.argv[1:] == ["ahora"]:
        print(hacer(RAIZ / "runs"))
    elif len(sys.argv) == 4 and sys.argv[1] == "restaurar":
        print("%d ficheros recuperados" % restaurar(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)

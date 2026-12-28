"""Lo que el dueño del equipo ha marcado como «Es normal». Un fichero pequeño en runs, sin base de datos. Solo biblioteca estandar.

tipos: destino (programa + destino), entrada (programa + puerto), puerto (programa + puerto) y apagado (puerto).
"""
import ipaddress
import json
import os
import re
import threading
import time

FICHERO = "_normal.json"
TIPOS = {"destino": ("programa", "destino"), "entrada": ("programa", "puerto"), "puerto": ("programa", "puerto"), "apagado": ("puerto",)}
MAXIMO = 500
_CANDADO = threading.Lock()
# Dominios donde cada cliente tiene un subdominio: dar por bueno uno no da por buenos a los demas.
COMPARTIDOS = ("cloudfront.net", "amazonaws.com", "azurewebsites.net", "azureedge.net", "windows.net", "github.io", "pages.dev",
               "workers.dev", "vercel.app", "netlify.app", "herokuapp.com", "railway.app", "firebaseapp.com", "web.app", "googleusercontent.com",
               "ngrok.io", "ngrok-free.app", "trycloudflare.com", "ts.net", "akamaiedge.net", "akamaitechnologies.com", "fastly.net", "hf.space")


def base(destino):
    """api.eu.ejemplo.com -> ejemplo.com. Una IP o un dominio compartido se quedan enteros."""
    d = str(destino or "").strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(d)
        return d
    except ValueError:
        pass
    if " " in d or any(d == c or d.endswith("." + c) for c in COMPARTIDOS):
        return d
    p = d.split(".")
    n = 3 if len(p) > 2 and len(p[-1]) == 2 and p[-2] in ("com", "co", "org", "net", "gob", "gov", "edu", "ac") else 2
    return ".".join(p[-n:])


def limpiar(item):
    """El item en su forma canonica. ValueError si no vale."""
    if not isinstance(item, dict) or item.get("tipo") not in TIPOS:
        raise ValueError("tipo no válido")
    out = {"tipo": item["tipo"]}
    for campo in TIPOS[item["tipo"]]:
        v = item.get(campo)
        if campo == "puerto":
            if isinstance(v, bool) or not isinstance(v, int) or not 0 < v < 65536:
                raise ValueError("puerto no válido")
        else:
            if not isinstance(v, str) or not v.strip() or len(v) > 200 or re.search(r"[\x00-\x1f]", v):
                raise ValueError("%s no válido" % campo)
            v = v.strip().lower()
            if v == "sin identificar":
                raise ValueError("no se puede dar por normal un programa sin identificar")
            v = base(v) if campo == "destino" else re.sub(r"\.exe$", "", v)
        out[campo] = v
    return out


def leer(runs):
    try:
        with open(os.path.join(str(runs), FICHERO), encoding="utf-8") as fh:
            return [x for x in json.load(fh)["normales"] if isinstance(x, dict)]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def cambiar(tmp, f):
    """Pone tmp en el sitio de f. En Windows falla si alguien lo esta leyendo en ese instante: se insiste un segundo."""
    for intento in range(20):
        try:
            return os.replace(tmp, f)
        except PermissionError:
            if intento == 19:
                raise
            time.sleep(0.05)


def _guardar(runs, lista):
    f = os.path.join(str(runs), FICHERO)
    with open(f + ".tmp", "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "normales": lista}, fh, ensure_ascii=False, indent=1)
    cambiar(f + ".tmp", f)


def _igual(a, b):
    return {k: v for k, v in a.items() if k != "desde"} == {k: v for k, v in b.items() if k != "desde"}


def poner(runs, items):
    """Marca como normales. O valen todos o no se guarda ninguno."""
    if not isinstance(items, list) or not items:
        raise ValueError("hace falta una lista")
    nuevos = [limpiar(x) for x in items]
    with _CANDADO:
        lista = leer(runs)
        for n in nuevos:
            if not any(_igual(n, x) for x in lista):
                lista.append(dict(n, desde=time.strftime("%Y-%m-%d")))
        if len(lista) > MAXIMO:
            raise ValueError("hay demasiadas marcas: quita alguna")
        _guardar(runs, lista)
    return lista


def quitar(runs, items):
    if not isinstance(items, list) or not items:
        raise ValueError("hace falta una lista")
    fuera = [limpiar(x) for x in items]
    with _CANDADO:
        lista = [x for x in leer(runs) if not any(_igual(x, f) for f in fuera)]
        _guardar(runs, lista)
    return lista


def es_normal(lista, tipo, **campos):
    """Si esa combinacion esta marcada. Un dato que no vale nunca es normal."""
    try:
        buscado = limpiar(dict(campos, tipo=tipo))
    except ValueError:
        return False
    return any(_igual(buscado, x) for x in lista)

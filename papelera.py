"""La papelera de las pasadas: "borrar" deja de borrar y se puede volver atras.

Solo biblioteca estandar. Una pasada se mueve a _papelera dentro de runs; solo
vaciar la papelera borra de verdad. Un nombre raro no mueve nada y lo dice.
"""
import os
import re
import shutil

NOMBRE = "_papelera"
VALIDO = re.compile(r"\d{4}-\d{2}-\d{2}(-[A-Za-z0-9_]+)*")


def _valido(nombre):
    """Solo nombres de captura: AAAA-MM-DD con sufijo opcional de letras, numeros o _."""
    return isinstance(nombre, str) and bool(VALIDO.fullmatch(nombre))


def _carpetas(carpeta):
    """Carpetas con nombre de captura, de la mas nueva a la mas vieja."""
    try:
        nombres = [n for n in os.listdir(carpeta)
                   if os.path.isdir(os.path.join(carpeta, n)) and _valido(n)]
    except OSError:
        return []
    return sorted(nombres, reverse=True)


def _peso(carpeta):
    """Bytes de todos los ficheros de esa carpeta, sin romperse si algo falta."""
    total = 0
    try:
        for raiz, _, ficheros in os.walk(carpeta):
            for f in ficheros:
                try:
                    total += os.path.getsize(os.path.join(raiz, f))
                except OSError:
                    continue
    except OSError:
        return 0
    return total


def estado(runs):
    """Que hay guardado en la papelera."""
    base = os.path.join(str(runs), NOMBRE)
    dirs = _carpetas(base)
    return {"dirs": dirs, "bytes": sum(_peso(os.path.join(base, d)) for d in dirs)}


def _comprobar(dirs):
    if not isinstance(dirs, list) or not dirs:
        raise ValueError("hace falta una lista de capturas")
    for d in dirs:
        if not _valido(d):
            raise ValueError("nombre de captura no valido: %r" % (d,))


def _mover(runs, dirs, a_papelera):
    """Mueve de runs a la papelera, o al reves. Nunca pisa lo que ya existe."""
    _comprobar(dirs)
    base = str(runs)
    papelera = os.path.join(base, NOMBRE)
    hechas, fallidas = [], []
    for nombre in dirs:
        origen = os.path.join(base, nombre) if a_papelera else os.path.join(papelera, nombre)
        destino = os.path.join(papelera, nombre) if a_papelera else os.path.join(base, nombre)
        try:
            if not os.path.isdir(origen) or os.path.islink(origen):
                fallidas.append(nombre)
                continue
            if os.path.exists(destino):
                fallidas.append(nombre)
                continue
            if a_papelera:
                os.makedirs(papelera, exist_ok=True)
            os.replace(origen, destino)
            hechas.append(nombre)
        except OSError:
            fallidas.append(nombre)
    return {"hechas": hechas, "fallidas": fallidas}


def borrar(runs, dirs):
    """Quita una pasada de la vista sin borrarla: la guarda en la papelera."""
    return _mover(runs, dirs, True)


def recuperar(runs, dirs):
    """Devuelve una pasada guardada a su sitio."""
    return _mover(runs, dirs, False)


def vaciar(runs):
    """Unico borrado definitivo: solo carpetas validas de la papelera."""
    base = os.path.join(str(runs), NOMBRE)
    hechas, fallidas = [], []
    for nombre in _carpetas(base):
        try:
            shutil.rmtree(os.path.join(base, nombre))
            hechas.append(nombre)
        except OSError:
            fallidas.append(nombre)
    return {"hechas": hechas, "fallidas": fallidas}

"""Lo que ensena el panel: la frase del dia, el trafico por programa y que mirar.

Solo biblioteca estandar. Un fichero roto o ausente nunca da error: devuelve None
o una lista vacia. Las palabras estan pensadas para alguien que no sabe de redes.
"""
import csv
import json
import os
import re
from statistics import median

import decisiones
import nombres
from normal import calcular, es_diaria, historial, por_minuto

# Detector del motor -> nombre que se ve en el panel y aviso que se propone.
DETECTORES = [
    ("destinos externos", "Destinos en Internet", ""),
    ("procesos puente", "Programas que hablan dentro y fuera", "Un programa nuevo habla dentro y fuera"),
    ("rechazos", "Rechazos", "Más rechazos de lo normal"),
    ("puertos en escucha", "Puertos abiertos", "Hay un puerto nuevo visible desde tu red"),
    ("abuso en localhost", "Accesos denegados", "Más accesos denegados de lo normal"),
    ("higiene: sondeo a puertos cerrados", "Servicios apagados", "Se llama a servicios apagados"),
    ("higiene: fallback IPv6", "Espera por IPv6", "Conexiones lentas por IPv6"),
    ("higiene: ventana TCP", "Receptores saturados", "Un programa no lee a tiempo lo que recibe"),
]
NOMBRE = {k: v for k, v, _ in DETECTORES}
AVISO = {k: a for k, _, a in DETECTORES}
ORDEN = {k: i for i, k in enumerate(NOMBRE)}
ESTADO = {"ok": "Sin novedad", "warn": "Revisar", "alert": "Alarma"}
TIPO = {"esperado": "Uso normal", "menor": "Poco volumen", "revisar": "Sin explicar",
        "local": "Fuga", "entrante": "Entrada", "tuyo": "Normal para ti"}
SERVICIOS = {5432: "PostgreSQL de Splunk", 6432: "PgBouncer de Splunk", 8191: "MongoDB de Splunk", 8080: "Motor de IA local",
             8087: "Motor de IA (8087)", 8094: "Motor de IA (8094)",
             8780: "Atalaya", 9222: "Chrome (depuración)", 8089: "Splunk", 24289: "Traefik",
             5037: "ADB (Android)"}
MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio",
         "agosto", "septiembre", "octubre", "noviembre", "diciembre"]


def _lectura(path):
    """JSON tolerante: si no existe o esta roto, devuelve None en vez de fallar."""
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _texto(path):
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return fh.read()
    except OSError:
        return ""


def _num(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def _segundos(v):
    """Los segundos vigilados, enteros y redondeados (89,8 son 90)."""
    try:
        return int(round(float(v)))
    except (TypeError, ValueError):
        return 0


def _dec(v, nd=1):
    """Numero con coma decimal, como se lee en espanol."""
    try:
        return ("%.*f" % (nd, float(v))).replace(".", ",")
    except (TypeError, ValueError):
        return ""


def tamano(n):
    """Bytes en palabras: 2,1 MB / 18 KB / 430 B (base 1000)."""
    n = abs(_num(n))
    if n < 1000:
        return "%d B" % n
    for unidad in ("KB", "MB", "GB", "TB"):
        n /= 1000.0
        if n < 1000:
            break
    if abs(n - round(n)) < 0.05:
        return "%d %s" % (round(n), unidad)
    return "%s %s" % (_dec(n), unidad)


def _arreglar(nota):
    """La nota tecnica del motor, pasada a palabras de persona."""
    s = str(nota or "").strip()
    s = s.replace("fuera de loopback nunca vistos en",
                  "visibles desde tu red que no se habían visto en")
    s = re.sub(r"\bdias\b", "días", s)
    return (s[:1].upper() + s[1:]) if s else ""


def _nombre_destino(d):
    """Como se llama el destino: DNS primero, y si no, el primer nombre que sepamos."""
    if _num(d.get("port")) == 53:
        return "Servidor DNS"
    for clave in ("sni", "hosts", "dns", "name"):
        v = d.get(clave)
        if isinstance(v, (list, tuple)) and v:
            return str(v[0])
        if isinstance(v, str) and v:
            return v
    return str(d.get("ip") or "")


def _item(d):
    """Lo que se marcaria como «Es normal» en este destino. None si no hay programa o no hace falta."""
    programa = (d.get("proc") or "").strip()
    if not programa or d.get("class") not in ("revisar", "local", "entrante", "tuyo"):
        return None
    if d.get("class") == "entrante" or d.get("entrada"):
        return {"tipo": "entrada", "programa": programa, "puerto": _num((d.get("local_ports") or [d.get("port")])[0])}
    return {"tipo": "destino", "programa": programa, "destino": _nombre_destino(d)}


def _con_marcas(dests, normales):
    """Los destinos, con los que su dueño ha marcado como normales fuera de los avisos."""
    out = []
    for d in dests:
        item = _item(d)
        if item and decisiones.es_normal(normales, **item):
            d = dict(d, entrada=d.get("class") == "entrante")
            d["class"] = "tuyo"
        out.append(d)
    return out


def _puertos_nuevos(m, dia_dir, normales):
    """Los puertos nuevos de esa pasada: [{puerto, programa, normal}]."""
    out = []
    for det in (m.get("detectors") or []):
        if not isinstance(det, dict) or det.get("name") != "puertos en escucha" or det.get("status") != "warn":
            continue
        for f in (det.get("findings") or []):
            for p in ((f or {}).get("new") or []) if isinstance(f, dict) else []:
                puerto = _num(p.get("port") if isinstance(p, dict) else p)
                if puerto and puerto not in [x["puerto"] for x in out]:
                    programa = _programa_escucha(dia_dir, puerto)
                    out.append({"puerto": puerto, "programa": programa,
                                "normal": decisiones.es_normal(normales, "puerto", programa=programa, puerto=puerto)})
    return out


def _programa_escucha(dia_dir, puerto):
    """Programa que escucha en ese puerto segun el censo, sin .exe."""
    pid = ""
    try:
        with open(os.path.join(dia_dir, "sockets_start.csv"), newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                if str(r.get("local_port")) == str(puerto) and (r.get("state") or "").upper().startswith("LISTEN"):
                    pid = (r.get("pid") or "").strip()
                    if pid:
                        break
    except OSError:
        return ""
    if not pid:
        return ""
    try:
        with open(os.path.join(dia_dir, "processes.csv"), newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                if (r.get("pid") or "").strip() == pid:
                    return (r.get("name") or "").replace(".exe", "").strip()
    except OSError:
        return ""
    return ""


def _minuto_de(m, puerto):
    """Rechazos por minuto de un puerto en esa pasada; 0 si ese puerto no aparece."""
    for p in (m.get("ports") or []):
        if isinstance(p, dict) and _num(p.get("port")) == puerto:
            v = por_minuto(p.get("refusals"), m.get("window_s"))
            return v if v is not None else 0.0
    return 0.0


def _nombre_puerto(puerto):
    return SERVICIOS.get(puerto) or "Puerto %d" % puerto


def _fecha_larga(fecha):
    """'2026-01-05' dicho como '5 de enero'."""
    s = str(fecha or "")
    if len(s) < 10 or not FECHA.match(s):
        return s
    try:
        return "%d de %s" % (int(s[8:10]), MESES[int(s[5:7]) - 1])
    except (ValueError, IndexError):
        return s


def _entero(v):
    """Numero dicho como lo diria una persona: 80, no 80,0."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return ""
    return str(int(round(f)))


def _miles(v):
    """Entero con punto de miles, como se lee: 10035 son 10.035."""
    s = str(_num(v))
    negativo = s.startswith("-")
    s = s.lstrip("-")
    grupos = []
    while len(s) > 3:
        grupos.append(s[-3:])
        s = s[:-3]
    if s:
        grupos.append(s)
    return ("-" if negativo else "") + ".".join(reversed(grupos))


def _desde(puerto, hoy, hist, dia):
    """Cuando empezo la racha de rechazos de este puerto. None si no se ve claro.

    Se va hacia atras: mientras una pasada tenga al menos la mitad de hoy, la racha
    sigue. La primera que tenga menos decide: si tiene la decima parte o menos, la
    racha empieza al dia siguiente; si no, no es una racha nueva.
    """
    if hoy < 20 or len(hist) < 3:
        return None
    inicio = str(dia or "")[:10]
    for h in hist:
        v = _minuto_de(h, puerto)
        if v >= hoy / 2.0:
            inicio = str(h.get("day") or os.path.basename(h.get("_dir") or ""))[:10]
            continue
        return inicio if v <= hoy / 10.0 else None
    return None


def _partes(m, hist=None, dia=None):
    """Rechazos por minuto de cada puerto. Con historial, su normal y cuando empezo."""
    out = []
    for p in (m.get("ports") or []):
        if not isinstance(p, dict):
            continue
        min_ = por_minuto(p.get("refusals"), m.get("window_s"))
        if min_ is None or min_ <= 0:
            continue
        puerto = _num(p.get("port"))
        parte = {"puerto": puerto, "nombre": _nombre_puerto(puerto), "min": round(min_, 1)}
        if hist is not None:
            if len(hist) >= 3:
                valores = [_minuto_de(h, puerto) for h in hist]
                parte["normal"] = round(median(valores), 1) if valores else None
                parte["desde"] = _desde(puerto, min_, hist, dia)
            else:
                parte["normal"] = None
                parte["desde"] = None
        out.append(parte)
    out.sort(key=lambda x: -x["min"])
    return out


def _lentos_ipv6(m):
    """Puertos que funcionan pero se prueban antes por IPv6: alguna entrada lenta
    (0,5 s o mas) en ipv6_fallback.detail y conexiones aceptadas (synack > 0) en ports.
    Si falta un campo, ese puerto no cuenta. Nunca falla."""
    lentos = set()
    for e in ((m.get("ipv6_fallback") or {}).get("detail") or []):
        if not isinstance(e, dict):
            continue
        try:
            if float(e.get("seconds")) >= 0.5:
                lentos.add(_num(e.get("port")))
        except (TypeError, ValueError):
            continue
    vivos = {_num(p.get("port")) for p in (m.get("ports") or [])
             if isinstance(p, dict) and _num(p.get("synack")) > 0}
    return lentos & vivos


# Splunk trae su PostgreSQL y lo comprueba cada 10 s con pg_isready, que prueba antes por IPv6.
# Es su forma de funcionar: no hay nada que configurar ni que arreglar.
IPV6_DE_SPLUNK = {5432}


def _ipv6_normal(m):
    """Si toda la espera por IPv6 es la comprobacion que Splunk se hace a si mismo."""
    lentos = _lentos_ipv6(m)
    return bool(lentos) and lentos <= IPV6_DE_SPLUNK


def _caido(parte, m):
    """True si el puerto de esta parte no contesta: 20 o mas llamadas por minuto,
    ninguna aceptada (synack 0) y tantas rechazadas como intentadas."""
    for p in (m.get("ports") or []):
        if isinstance(p, dict) and _num(p.get("port")) == parte.get("puerto"):
            return (parte.get("min", 0) >= 20 and _num(p.get("synack")) == 0
                    and _num(p.get("refusals")) >= _num(p.get("syn")))
    return False


def _frase_rechazos(min_, normal, aviso, partes):
    """Los rechazos explicados en una frase, con el programa que falla."""
    if not partes:
        return "Ningún programa llamó a un puerto cerrado."
    if normal is None:
        frase = "%s por minuto. Aún no hay días suficientes para saber lo normal." % _entero(min_)
    elif aviso is not None and min_ > aviso:
        frase = "%s por minuto: más del doble de lo normal (%s)." % (_entero(min_), _entero(normal))
    else:
        frase = "%s por minuto: dentro de lo normal (%s)." % (_entero(min_), _entero(normal))
    rotos = [p for p in partes if p.get("desde")]
    if rotos:
        frase += " %s falla desde el %s; antes no." % (rotos[0]["nombre"], _fecha_larga(rotos[0]["desde"]))
    elif normal is not None and aviso is not None and min_ > aviso:
        sube = max(partes, key=lambda p: p["min"] - (p["normal"] or 0.0))
        frase += " Lo que más sube es %s." % sube["nombre"]
    else:
        frase += " Casi todo viene de %s." % " y ".join(p["nombre"] for p in partes[:2])
    return frase


FECHA = re.compile(r"^\d{4}-\d{2}-\d{2}")


def dias(runs):
    """Las pasadas con metrics.json, de la mas nueva a la mas vieja por nombre de carpeta.

    Solo cuentan las carpetas cuyo nombre empieza por una fecha AAAA-MM-DD: una carpeta
    de pruebas (por ejemplo _test_tsv) no es una pasada.
    """
    out = []
    try:
        nombres = sorted((n for n in os.listdir(runs)
                          if os.path.isdir(os.path.join(runs, n)) and FECHA.match(n)), reverse=True)
    except (OSError, TypeError):
        return []
    for nombre in nombres:
        d = os.path.join(runs, nombre)
        m = _lectura(os.path.join(d, "metrics.json"))
        if not isinstance(m, dict):
            continue
        border = _lectura(os.path.join(d, "border.json"))
        if not border:
            internet = "sin_captura"
        elif _num(border.get("packets")) == 0:
            internet = "ciega"
        else:
            internet = "ok"
        lb = m.get("loopback_only") or {}
        rechazos = lb.get("refusals")
        if rechazos is None:
            rechazos = (m.get("tcp") or {}).get("refusals")
        valor = por_minuto(rechazos, m.get("window_s")) if rechazos is not None else None
        try:
            archivos = sorted(os.listdir(d))
        except OSError:
            archivos = []
        bytes_ = 0
        for f in archivos:
            try:
                if os.path.isfile(os.path.join(d, f)):
                    bytes_ += os.path.getsize(os.path.join(d, f))
            except OSError:
                continue
        out.append({
            "dir": nombre,
            "fecha": str(nombre)[:10],
            "manual": not es_diaria(nombre),
            "rechazos_min": round(valor, 1) if valor is not None else None,
            "internet": internet,
            "destinos": len((border or {}).get("destinations") or []),
            "ventana_s": _segundos(m.get("window_s")),
            "control": "TODO CUADRA" in _texto(os.path.join(d, "selfcheck.txt")),
            "pdf": next((f for f in archivos if f.lower().endswith(".pdf")), None),
            "md": next((f for f in archivos if f.lower().endswith(".md")), None),
            "bytes": bytes_,
            "partes": _partes(m),
        })
    return out


def _lista_destinos(dests):
    """Primero las alarmas, luego lo sin explicar, luego el resto; dentro, mas bytes primero."""
    def grupo(d):
        clase = d.get("class")
        if clase in ("local", "entrante"):
            return 0
        if clase == "revisar":
            return 1
        return 2

    orden = sorted(dests, key=lambda d: (grupo(d), -(_num(d.get("bytes_out")) + _num(d.get("bytes_in")))))
    return [{"destino": _nombre_destino(d), "ip": str(d.get("ip") or ""), "puerto": _num(d.get("port")),
            "programa": (d.get("proc") or "").strip() or "Sin identificar",
            "tipo": TIPO.get(d.get("class"), "Sin explicar"), "item": _item(d), "normal": d.get("class") == "tuyo", "ia": nombres.es_ia(_nombre_destino(d)) or nombres.es_ia(nombres.conocida_o_nada(d.get("ip"))),
            "sale": _num(d.get("bytes_out")), "entra": _num(d.get("bytes_in"))} for d in orden]


def _procesos(dests):
    """Suma de trafico por programa; los que tienen alarma, delante."""
    acumulado = {}
    for d in dests:
        nombre = (d.get("proc") or "").strip()
        ent = acumulado.setdefault(nombre, {"nombre": nombre or "Sin identificar", "sale": 0,
                                           "entra": 0, "alarma": False})
        ent["sale"] += _num(d.get("bytes_out"))
        ent["entra"] += _num(d.get("bytes_in"))
        if d.get("class") in ("local", "entrante"):
            ent["alarma"] = True
    items = sorted(acumulado.values(), key=lambda x: (not x["alarma"], -(x["sale"] + x["entra"])))
    if len(items) > 9:
        primeros, resto = items[:8], items[8:]
        items = primeros + [{"nombre": "Otros %d" % len(resto), "sale": sum(x["sale"] for x in resto),
                            "entra": sum(x["entra"] for x in resto), "alarma": any(x["alarma"] for x in resto)}]
    return items


def _por(dest, nombre, m, dests):
    """El 'por que' de una comprobacion, con los numeros del propio detector."""
    if dest.get("status") == "no_evaluable":
        nota = str(dest.get("note") or "")
        faltan = re.search(r"hacen falta\s+(\d+)", nota, re.I)
        hay = re.search(r"(?:solo hay|hay)\s+(\d+)", nota, re.I) or re.search(r"(\d+)\s*d[ií]as", nota, re.I)
        if faltan and hay:
            return "Faltan días para comparar: hay %s de %s." % (hay.group(1), faltan.group(1))
        return _arreglar(nota)
    f0 = (dest.get("findings") or [None])[0]

    if nombre == "destinos externos" and dests:
        alarmas = sum(1 for d in dests if d.get("class") in ("local", "entrante"))
        sin_exp = sum(1 for d in dests if d.get("class") == "revisar")
        return "%d destinos: %d alarmas y %d sin explicar." % (len(dests), alarmas, sin_exp)

    if nombre == "procesos puente":
        nombres = []
        for f in (dest.get("findings") or []):
            n = str(f.get("name") or "").lower().replace(".exe", "").strip()
            if n and n not in nombres:
                nombres.append(n)
        return ("Hablan dentro y fuera: " + ", ".join(nombres) + ".") if nombres else "Ninguno en esta ventana."

    if nombre == "higiene: sondeo a puertos cerrados" and isinstance(f0, dict) and f0.get("ports"):
        ports = f0["ports"]
        intentos = sum(_num(p.get("syn")) for p in ports)
        return "%d %s a %d %s sin nadie detrás." % (intentos, "intento" if intentos == 1 else "intentos",
                                                    len(ports), "puerto" if len(ports) == 1 else "puertos")

    if nombre == "higiene: fallback IPv6" and isinstance(f0, dict) and f0.get("seconds_lost") is not None:
        return "%s s perdidos en %d conexiones." % (_dec(f0["seconds_lost"]),
                                                   _num(f0.get("slow_cycles") or f0.get("cycles")))

    if nombre == "higiene: ventana TCP" and isinstance(f0, dict):
        avisos = _num(f0.get("zerowindow")) + _num(f0.get("windowfull"))
        if avisos:
            return "%d aviso%s de receptor lleno en %s tramas." % (
                avisos, "" if avisos == 1 else "s", _miles(m.get("frames")))

    if nombre in ("rechazos", "abuso en localhost") and isinstance(f0, dict) \
            and f0.get("por_minuto") is not None and f0.get("normal") is not None:
        return "%s por minuto. Lo normal son %s." % (_dec(f0["por_minuto"]), _dec(f0["normal"]))

    return _arreglar(dest.get("note"))


def _comprobaciones(m, dests):
    """Las comprobaciones del dia, con nombre de persona y su 'por'."""
    antigua = "normal" not in m
    dets = [d for d in (m.get("detectors") or []) if isinstance(d, dict)]
    dets.sort(key=lambda d: (ORDEN.get(d.get("name"), len(ORDEN)),))
    out = []
    for dest in dets:
        nombre = NOMBRE.get(dest.get("name"), str(dest.get("name") or ""))
        if antigua:
            out.append({"nombre": nombre, "estado": "Sin datos",
                       "por": "Pasada anterior a las comprobaciones actuales."})
            continue
        if dest.get("name") == "higiene: fallback IPv6" and dest.get("status") == "warn" and _ipv6_normal(m):
            out.append({"nombre": nombre, "estado": "Sin novedad",
                        "por": "Solo es Splunk, que comprueba su propia base de datos. No hay que hacer nada."})
            continue
        out.append({"nombre": nombre, "estado": ESTADO.get(str(dest.get("status")), "Sin datos"),
                    "por": _por(dest, dest.get("name"), m, dests) or _arreglar(dest.get("note"))})
    return out


def _aplicar_marcas(comprobaciones, m, dests, abiertos, apagados):
    """Una comprobacion cuyo motivo esta marcado como normal vuelve a «Sin novedad»."""
    por_nombre = {c["nombre"]: c for c in comprobaciones}

    def bien(clave, por):
        c = por_nombre.get(NOMBRE[clave])
        if c and c["estado"] in ("Revisar", "Alarma"):
            c["estado"], c["por"] = "Sin novedad", por

    if any(x.get("class") == "tuyo" for x in dests):
        clases = {x.get("class") for x in dests}
        if not clases & {"local", "entrante", "revisar"}:
            bien("destinos externos", "%d destinos. Lo que llamaba la atención lo marcaste como normal." % len(dests))
        elif not clases & {"local", "entrante"} and NOMBRE["destinos externos"] in por_nombre:
            c = por_nombre[NOMBRE["destinos externos"]]
            c["estado"] = "Revisar" if c["estado"] == "Alarma" else c["estado"]
    if abiertos and all(x["normal"] for x in abiertos):
        bien("puertos en escucha", "Los puertos nuevos los marcaste como normales.")
    for det in (m.get("detectors") or []):
        if isinstance(det, dict) and det.get("name") == "higiene: sondeo a puertos cerrados":
            cerrados = {_num(p.get("port")) for f in (det.get("findings") or []) if isinstance(f, dict) for p in (f.get("ports") or [])}
            if cerrados and cerrados <= apagados:
                bien("higiene: sondeo a puertos cerrados", "Los servicios apagados los marcaste como normales.")


def dia(runs, nombre):
    """Todo lo que el panel enseña de una pasada. None si no hay metricas."""
    d = os.path.join(str(runs), str(nombre or ""))
    m = _lectura(os.path.join(d, "metrics.json"))
    if not isinstance(m, dict):
        return None

    border = _lectura(os.path.join(d, "border.json")) or {}
    normales = decisiones.leer(runs)
    dests = _con_marcas([x for x in (border.get("destinations") or []) if isinstance(x, dict)], normales)
    if not border:
        internet = "sin_captura"
    elif _num(border.get("packets")) == 0:
        internet = "ciega"
    else:
        internet = "ok"
    ventana = _segundos(m.get("window_s")) or _segundos(border.get("seconds"))

    fugas = [x for x in dests if x.get("class") == "local"]
    entradas = [x for x in dests if x.get("class") == "entrante"]
    revisar = [x for x in dests if x.get("class") == "revisar"]
    alarmas = fugas + entradas

    if fugas:
        estado, titulo = "alarma", "Un programa local salió a Internet"
        d0 = sorted(fugas, key=lambda x: -_num(x.get("bytes_out")))[0]
        texto = ("%s solo debería hablar con este equipo, pero envió %s a %s. "
                 "Comprueba si lo has configurado tú; si no, ciérralo."
                 % ((d0.get("proc") or "Sin identificar").strip() or "Sin identificar",
                    tamano(d0.get("bytes_out")), _nombre_destino(d0)))
    elif entradas:
        estado, titulo = "alarma", "Alguien intentó entrar desde Internet"
        d0 = entradas[0]
        puerto = _num((d0.get("local_ports") or [d0.get("port")])[0])
        texto = ("%s llamó al puerto %s de este equipo. Revisa si ese puerto debe estar abierto."
                 % (d0.get("ip") or "una dirección desconocida", puerto))
    elif internet != "ok":
        estado, titulo = "ciega", "Este día no se pudo mirar Internet"
        texto = ("Hay datos de lo que pasó dentro del equipo, pero no de lo que salió o entró. "
                 "No se puede dar el día por bueno.")
    elif revisar:
        estado = "revisar"
        titulo = "Hay un destino sin explicar" if len(revisar) == 1 else "Hay %d destinos sin explicar" % len(revisar)
        texto = "En los %d s vigilados hubo %d destinos. Mira primero los que no tienen explicación." % (ventana, len(dests))
    else:
        estado, titulo = "tranquilo", "Nada sin explicar cruzó la frontera"
        texto = ("En los %d s vigilados, tus programas hablaron con %d destinos, conocidos o de poco volumen."
                 % (ventana, len(dests)))
        sin_proc = sum(1 for x in dests if not (x.get("proc") or "").strip())
        if sin_proc:
            texto += " En %d no se pudo saber qué programa fue." % sin_proc

    if estado == "alarma":
        primera = {"valor": str(len(alarmas)), "que": "alarma" if len(alarmas) == 1 else "alarmas"}
    elif estado == "revisar":
        primera = {"valor": str(len(revisar)), "que": "sin explicar"}
    else:
        primera = {"valor": "0", "que": "sin explicar"}
    segundos = {"valor": str(len(dests)), "que": "destinos"}
    if estado == "ciega":
        cifras = [{"valor": "Sin datos", "que": "de Internet"},
                  {"valor": "%d s" % ventana, "que": "vigilados"}]
    else:
        cifras = [primera, segundos, {"valor": "%d s" % ventana, "que": "vigilados"}]

    comprobaciones = _comprobaciones(m, dests)
    abiertos = _puertos_nuevos(m, d, normales)
    apagados = {_num(x.get("puerto")) for x in normales if x.get("tipo") == "apagado"}
    _aplicar_marcas(comprobaciones, m, dests, abiertos, apagados)

    hist = historial(runs, nombre)
    normal_min = calcular(hist).get("rechazos_min") if len(hist) >= 3 else None
    aviso_normal = round(normal_min * 2, 1) if normal_min is not None else None
    lb = m.get("loopback_only") or {}
    total = lb.get("refusals")
    if total is None:
        total = (m.get("tcp") or {}).get("refusals")
    min_ = round(por_minuto(total, m.get("window_s")), 1) if total is not None else None
    partes = _partes(m, hist, str(nombre)[:10])
    lentos = _lentos_ipv6(m)
    for parte in partes:
        parte["ipv6"] = parte["puerto"] in lentos
        parte["caido"] = _caido(parte, m)
        if parte["puerto"] in apagados:
            parte["caido"], parte["desde"] = False, None
    if min_ is None and partes:
        min_ = round(sum(p["min"] for p in partes), 1)
    rechazos_dia = {"min": min_, "normal": normal_min, "aviso": aviso_normal,
                "partes": partes, "frase": _frase_rechazos(min_, normal_min, aviso_normal, partes)}

    dets = [x for x in (m.get("detectors") or []) if isinstance(x, dict)]
    dets.sort(key=lambda x: ORDEN.get(x.get("name"), len(ORDEN)))
    mirar = []
    if internet != "ok":
        mirar.append({"que": "Frontera sin datos",
                      "por": "La captura de Internet no grabó ni una trama." if internet == "ciega"
                            else "Esta pasada no incluyó captura de Internet.",
                      "nivel": "aviso", "ir": "historial"})
    else:
        for x in fugas:
            mirar.append({"que": "Un programa local salió a Internet",
                         "por": "%s envió %s a %s" % ((x.get("proc") or "Sin identificar").strip() or "Sin identificar",
                                                     tamano(x.get("bytes_out")), _nombre_destino(x)),
                         "nivel": "alarma", "ir": "frontera", "items": [_item(x)] if _item(x) else []})
        for x in entradas:
            mirar.append({"que": "Alguien intentó entrar desde Internet",
                         "por": "%s llamó al puerto %s" % (x.get("ip") or "una dirección desconocida",
                                                          _num((x.get("local_ports") or [x.get("port")])[0])),
                         "nivel": "alarma", "ir": "frontera", "items": [_item(x)] if _item(x) else []})
        if revisar:
            mas_trafico = max(revisar, key=lambda x: _num(x.get("bytes_out")))
            mirar.append({"que": titulo,
                         "por": "El de más tráfico: %s, con %s enviados." % (_nombre_destino(mas_trafico),
                             tamano(mas_trafico.get("bytes_out"))),
                         "nivel": "aviso", "ir": "frontera",
                         "items": [_item(revisar[0])] if len(revisar) == 1 and _item(revisar[0]) else []})
    for p in partes:
        if p.get("desde"):
            mirar.append({"que": "%s no contesta desde el %s" % (p["nombre"], _fecha_larga(p["desde"])),
                         "por": "%s llamadas por minuto sin respuesta. Antes no pasaba." % _entero(p["min"]),
                         "nivel": "aviso", "ir": "equipo", "items": [{"tipo": "apagado", "puerto": p["puerto"]}]})
        elif p.get("caido"):
            mirar.append({"que": "%s no contesta" % p["nombre"],
                         "por": "%s llamadas por minuto y nadie responde." % _entero(p["min"]),
                         "nivel": "aviso", "ir": "equipo", "items": [{"tipo": "apagado", "puerto": p["puerto"]}]})
    for dest, comp in zip(dets, comprobaciones):
        aviso = AVISO.get(dest.get("name"))
        if aviso and comp["estado"] in ("Revisar", "Alarma"):
            mirar.append({"que": aviso, "por": comp["por"],
                         "nivel": "alarma" if comp["estado"] == "Alarma" else "aviso", "ir": "puertas" if dest.get("name") == "puertos en escucha" else "equipo",
                         "items": [{"tipo": "puerto", "programa": x["programa"], "puerto": x["puerto"]}
                                   for x in abiertos if x["programa"] and not x["normal"]]
                         if dest.get("name") == "puertos en escucha" else []})
    mirar.sort(key=lambda x: x["nivel"] != "alarma")
    mirar_mas = max(0, len(mirar) - 3)
    mirar = mirar[:3]

    puertos = []
    for p in (m.get("ports") or []):
        intentos, rechazos = _num(p.get("syn")), _num(p.get("refusals"))
        if rechazos > 0:
            puerto = _num(p.get("port"))
            servicio = "Apagado, normal para ti" if puerto in apagados and rechazos >= intentos else "Apagado" if rechazos >= intentos else (
                SERVICIOS.get(puerto) or _programa_escucha(d, puerto) or "Sin nombre")
            puertos.append({"puerto": puerto, "servicio": servicio, "intentos": intentos, "rechazos": rechazos})
    puertos.sort(key=lambda x: -x["rechazos"])
    puertos = puertos[:6]

    servicios = []
    for s in (m.get("services") or []):
        servido = _num(s.get("down"))
        if servido <= 0:
            continue
        puerto = _num(s.get("port"))
        servicios.append({"puerto": puerto,
                          "servicio": SERVICIOS.get(puerto) or _programa_escucha(d, puerto) or "Sin nombre",
                          "conexiones": _num(s.get("conns")), "servido": servido})
    servicios.sort(key=lambda x: -x["servido"])
    servicios = servicios[:5]

    return {
        "dir": str(nombre),
        "fecha": str(nombre)[:10],
        "manual": not es_diaria(nombre),
        "estado": estado,
        "titulo": titulo,
        "texto": texto,
        "cifras": cifras,
        "procesos": _procesos(dests),
        "mirar": mirar,
        "mirar_mas": mirar_mas,
        "comprobaciones": comprobaciones,
        "rechazos": rechazos_dia,
        "puertos": puertos,
        "servicios": servicios,
        "internet": internet,
        "destinos": _lista_destinos(dests),
    }

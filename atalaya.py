#!/usr/bin/env python3
"""Atalaya - panel local de la vigilancia diaria de red.

Lee las carpetas que deja `run_daily.ps1` en `runs/` y las sirve en un panel web de solo
lectura, mas un boton para lanzar una pasada a mano. No captura nada por si mismo: si no hay
pasadas, el panel lo dice en vez de inventar cifras.

    python atalaya.py                 # http://127.0.0.1:8780
    python atalaya.py --port 8781
    python atalaya.py --open          # abre el navegador al arrancar

Solo stdlib. Pensado para arrancarse desde el acceso directo (Atalaya.vbs), que lo deja en
segundo plano y abre el navegador.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import socket
import arranque
import copia
import decisiones
import panel
import normal
import vigia
import ayuda
import informe
import papelera
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import urllib.request

# Sin esto, un hijo de consola nacido de pythonw (sin consola propia) abre una VENTANA de consola
# que parpadea en pantalla. Con CREATE_NO_WINDOW el hijo sigue corriendo y capturando stdout,
# pero no se le asigna consola visible.
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
STARTUPINFO = None
if os.name == "nt":
    STARTUPINFO = subprocess.STARTUPINFO()
    STARTUPINFO.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    STARTUPINFO.wShowWindow = 0


def run_hidden(cmd, timeout=15):
    """subprocess.run sin ventana. Todo hijo de consola de este programa pasa por aqui."""
    return subprocess.run(cmd, capture_output=True, timeout=timeout,
                          creationflags=CREATE_NO_WINDOW, startupinfo=STARTUPINFO,
                          stdin=subprocess.DEVNULL)


ROOT = Path(__file__).resolve().parent
RUNS = ROOT / "runs"
WEB = ROOT / "web"
ASSETS = ROOT / "assets"
LOCK = RUNS / ".run.lock"
DAY_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")
DAY_FULL_RE = re.compile(r"\d{4}-\d{2}-\d{2}(-[A-Za-z0-9_]+)*")


def dia_valido(nombre):
    """True solo si es texto y la fecha casa ENTERO (con sufijo opcional, sin rutas).

    Un nombre malo podria colarse fuera de runs/ al montar la carpeta.
    """
    return isinstance(nombre, str) and bool(DAY_FULL_RE.fullmatch(nombre))
RUN_LOCK = threading.Lock()
_VIGIAS = {}


def el_vigia():
    """El vigia de esta carpeta de datos. Solo mira si alguien lo ha arrancado (lo hace main)."""
    return _VIGIAS.setdefault(str(RUNS), vigia.Vigia(RUNS))


def pendientes_del_vigia():
    """Los avisos de hoy sin marcar, para la portada. Un fallo aqui no tumba el panel."""
    try:
        r = el_vigia().resumen()
        return {"vivo": r["vivo"], "error": r["error"],
                "avisos": [{"que": a["que"], "por": a["por"], "nivel": a["nivel"], "ir": "vigilancia",
                            "items": [a["item"]] if a["item"] else []} for a in r["avisos"] if not a["normal"]]}
    except Exception as e:  # noqa: BLE001
        return {"vivo": False, "error": str(e), "avisos": []}


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:  # noqa: BLE001
        return None


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def _huella(m):
    """Huella de la pasada. Las metricas antiguas no la traen: se calcula igual que en retention.py."""
    if not m:
        return None
    if m.get("fingerprint"):
        return m["fingerprint"]
    partes = [str(round(m.get("window_s") or 0)), str(m.get("frames")), str(m.get("bytes")),
              str((m.get("tcp") or {}).get("syn")), str((m.get("tcp") or {}).get("refusals")),
              str((m.get("tcp") or {}).get("synack"))]
    return hashlib.sha256("|".join(partes).encode()).hexdigest()[:16]


def directorio_peso(p):
    t = 0
    for base, _d, files in os.walk(p):
        for f in files:
            try:
                t += os.path.getsize(os.path.join(base, f))
            except OSError:
                pass
    return t


def day_dirs():
    if not RUNS.exists():
        return []
    out = []
    for d in RUNS.iterdir():
        if not d.is_dir():
            continue
        if not d.name[:4].isdigit():
            continue
        out.append(d)
    return sorted(out, key=lambda d: d.name, reverse=True)


def summarize(dirpath):
    m = read_json(dirpath / "metrics.json")
    if not m:
        return None
    diff = read_json(dirpath / "diff.json") or {}
    border = read_json(dirpath / "border.json") or {}
    checks = read_text(dirpath / "selfcheck.txt")
    failed = checks.count("[FALLA]")
    tcp = m.get("tcp", {})
    rates = (diff.get("rates") or {}).get("refusals") or {}
    # ritmo propio: si la pasada no tiene diff (p.ej. la linea base), se calcula de su ventana
    now_min = rates.get("now_min")
    if now_min is None and m.get("window_s"):
        now_min = round((m.get("tcp", {}).get("refusals") or 0) * 60.0 / m["window_s"], 2)
    alerts = diff.get("alerts") or []
    # alertas de la politica de frontera, por gravedad: el panel no debe decir
    # "todo normal" cuando la captura no grabo nada
    sev = [str(a.get("severity")).lower()
           for a in ((border.get("policy") or {}).get("alerts") or [])]
    return {
        "day": m.get("day") or dirpath.name,
        "dir": dirpath.name,
        "scope": m.get("scope"),
        "window_s": m.get("window_s"),
        "frames": m.get("frames"),
        "bytes": m.get("bytes"),
        "syn": tcp.get("syn"),
        "synack": tcp.get("synack"),
        "refusals": tcp.get("refusals"),
        "refusal_pct": tcp.get("refusal_pct"),
        "refusals_min": now_min,
        "refusals_min_before": rates.get("before_min"),
        "refusals_delta": rates.get("delta_pct"),
        "fallback_s": (m.get("ipv6_fallback") or {}).get("seconds_lost"),
        "fallback_cycles": (m.get("ipv6_fallback") or {}).get("slow_cycles"),
        "servicios_publicos": sum(1 for s in (m.get("services") or []) if s.get("port")),
        "alerts": alerts,
        "alertas_txt": read_text(dirpath / "alerta_5_lineas.txt").strip().splitlines(),
        "detectors": [{"name": d.get("name"), "status": d.get("status")}
                      for d in (m.get("detectors") or [])],
        "selfcheck": {"failed": failed, "ok": failed == 0 and bool(checks),
                      "raw": checks},
        "pdf": any(dirpath.glob("informe_ejecutivo_*.pdf")),
        "fingerprint": _huella(read_json(dirpath / "metrics.json") or {}),
        "pdf_file": next((f.name for f in dirpath.glob("informe_ejecutivo_*.pdf")), None),
        "md_file": next((f.name for f in dirpath.glob("informe_ejecutivo_*.md")), None),
        "border": {
            "available": bool(border),
            "estado": ("sin_captura" if not border else
                     "ciega" if not border.get("packets") else "ok"),
            "alertas": {"alta": sev.count("alta"), "media": sev.count("media")},
            "interface": border.get("interface"),
            "destinations": len(border.get("destinations") or []),
            "out": border.get("total_out"),
            "in": border.get("total_in"),
            "sni": (border.get("sni") or [])[:12],
            "flags": border.get("flags") or [],
            "top": (border.get("destinations") or [])[:6],
            "new": (border.get("diff") or {}).get("counts") or {},
        },
    }


LOCK_MAX_MIN = 45   # una pasada normal dura 2-3 min; mas de esto es un cerrojo huerfano


def lock_alive():
    """True solo si el cerrojo es reciente. Un cerrojo viejo (o de una pasada que murio) no bloquea."""
    if not LOCK.exists():
        return False
    try:
        age_min = (time.time() - LOCK.stat().st_mtime) / 60.0
    except OSError:
        return False
    if age_min > LOCK_MAX_MIN:
        try:
            LOCK.unlink()
        except OSError:
            pass
        return False
    return True


LLM_PUERTOS = (8080, 8094, 8087, 8081, 8099, 8104, 8105, 11434, 1234)
LLM_FIJO = os.environ.get("NETWATCH_LLM_URL", "")
LLM_URL = LLM_FIJO or "http://127.0.0.1:%d/v1" % LLM_PUERTOS[0]
LLM_MODEL = os.environ.get("NETWATCH_LLM_MODEL", "")
LLM_MAX_TOKENS = int(os.environ.get("NETWATCH_LLM_MAX_TOKENS", "700"))


def _llm_post(path, payload, timeout=95):
    req = urllib.request.Request(LLM_URL.rstrip("/") + path,
                                 data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def llm_models(url=None, timeout=2.0):
    try:
        req = urllib.request.Request((url or LLM_URL).rstrip("/") + "/models")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        return [m.get("id") for m in data.get("data", []) if m.get("id")]
    except Exception:  # noqa: BLE001
        return []


def _url_motor(puerto):
    return "http://127.0.0.1:%d/v1" % puerto


def buscar_motor(saltar=""):
    """Modelos del motor que conteste; deja LLM_URL apuntando a el.

    Primero pregunta a LLM_URL (si no es el que se salta). Si no contesta y
    no hay motor fijado, pregunta a todos los puertos a la vez y gana el
    primero por orden de la lista con modelos. Un motor sin modelos no vale.
    Con LLM_FIJO no se busca nunca.
    """
    global LLM_URL
    if LLM_FIJO:
        return llm_models(LLM_FIJO)
    if LLM_URL != saltar:
        modelos = llm_models(LLM_URL, timeout=1.0)   # la primera, mas corta: si cae, se escanea
        if modelos:
            return modelos
    urls = [u for u in (_url_motor(p) for p in LLM_PUERTOS) if u != saltar]
    with ThreadPoolExecutor(max_workers=max(len(urls), 1)) as ex:
        resultados = list(ex.map(llm_models, urls))
    for url, modelos in zip(urls, resultados):
        if modelos:
            LLM_URL = url
            return modelos
    return []


def llm_state(saltar=""):
    modelos = buscar_motor(saltar)
    return {"available": bool(modelos), "endpoint": LLM_URL,
            "models": modelos[:5], "model": LLM_MODEL or (modelos[0] if modelos else "")}


def _digest(dirpath):
    """Resumen compacto de la pasada: solo lo que hace falta para opinar, sin volcar todo."""
    m = read_json(dirpath / "metrics.json") or {}
    d = read_json(dirpath / "diff.json") or {}
    b = read_json(dirpath / "border.json") or {}
    pol = (b.get("policy") or {})
    tcp = m.get("tcp") or {}
    fb = m.get("ipv6_fallback") or {}
    L = ["Pasada %s. Ventana %.0f s, %s tramas, %.2f MB." % (
        dirpath.name, m.get("window_s") or 0, m.get("frames") or 0, (m.get("bytes") or 0) / 1e6)]
    L.append("SYN %s, aceptadas %s, rechazos %s, abortos %s. Espera por doble pila %s s "
             "en %s ciclos." % (tcp.get("syn"), tcp.get("synack"), tcp.get("refusals"),
                                tcp.get("resets_after_accept"), fb.get("seconds_lost"),
                                fb.get("slow_cycles")))
    L.append("")
    L.append("## CAMBIOS")
    cambios = (d.get("alerts") or [])
    L += ["- " + str(a) for a in cambios[:8]] or ["- sin cambios respecto a la pasada anterior"]
    ratios = ((d.get("rates") or {}).get("refusals") or {})
    if ratios.get("now_min") is not None:
        L.append("- rechazos por minuto: hoy %s, en la pasada de referencia %s, la tasa cambia "
                 "un %s %% (es una variacion de ritmo, no un nivel)" % (
                     ratios["now_min"], ratios.get("before_min"), ratios.get("delta_pct")))
    if tcp.get("refusal_pct") is not None:
        L.append("- proporcion de rechazo sobre los SYN: %s %% (%s de %s)" % (
            tcp["refusal_pct"], tcp.get("refusals"), tcp.get("syn")))
    L.append("")
    L.append("## FRONTERA")
    if not (b.get("destinations") or []):
        L.append("- la captura de frontera duro %s s y no vio ningun paquete hacia una IP publica: "
                 "nada salio ni entro medible por la interfaz vigilada" % (
                     b.get("seconds") or b.get("capture_seconds") or "?"))
        L.append("- esto no es una fuga ni una intrusion: es una ventana sin trafico externo")
    else:
        L.append("- clases: %s" % (pol.get("counts") or {}))
        exp = pol.get("expected") or {}
        if exp.get("destinations"):
            L.append("- uso normal: %d destino(s), %s B arriba" % (exp["destinations"],
                                                                    exp["bytes_out"]))
        for a in (pol.get("alerts") or [])[:6]:
            L.append("- %s: %s" % (a.get("severity"), a.get("detail")))
        top = sorted(b.get("destinations") or [],
                     key=lambda x: -(x.get("bytes_out") or 0))[:4]
        for t in top:
            nombre = (t.get("sni") or t.get("hosts") or t.get("dns") or
                      ([t["name"]] if t.get("name") else []) or [t.get("ip")])
            L.append("- %s (%s) sube %s B, baja %s B" % (nombre[0], t.get("class"),
                                                          t.get("bytes_out"), t.get("bytes_in")))
    L.append("")
    L.append("## DETECTORES")
    for det in (m.get("detectors") or []):
        if det.get("status") == "no_evaluable":
            L.append("- %s: no evaluable en esta ventana (sin datos)" % det.get("name"))
            continue
        L.append("- %s: %s%s" % (det.get("name"), det.get("status"),
                                 (" - " + str(det.get("detail"))) if det.get("detail") else ""))
    L.append("")
    L.append("Nota: los puertos que aparecen como nuevos son servicios de este equipo escuchando; "
             "el ruido de loopback no es trafico hacia Internet. Loopback (127.0.0.1, ::1) es "
             "siempre trafico interno de la maquina.")
    return "\n".join(L)


ETIQUETAS = ("CAMBIOS", "FRONTERA", "DETECTORES")


def _partir(texto):
    """Separa la respuesta en sus tres bloques. Si el modelo no respeta el formato,
    el texto entero va a CAMBIOS y se avisa: nunca se inventa lo que no dijo."""
    partes = {k.lower(): "" for k in ETIQUETAS}
    actual = None
    for linea in (texto or "").splitlines():
        limpia = linea.strip()
        mayus = limpia.upper()
        cabecera = None
        for et in ETIQUETAS:
            if mayus.startswith(et):
                cabecera = et
                break
        if cabecera:
            actual = cabecera.lower()
            resto = limpia[len(cabecera):].lstrip(" :.-")
            if resto:
                partes[actual] = (partes[actual] + " " + resto).strip()
        elif actual and limpia:
            partes[actual] = (partes[actual] + " " + limpia).strip()
    if not any(partes.values()):
        partes["cambios"] = (texto or "").strip()
        partes["formato"] = False
    return partes


def verdict(dirpath):
    """Pide al motor LOCAL un veredicto corto. No arranca nada: si no esta, lo dice."""
    estado = llm_state()
    if not estado["available"]:
        return {"ok": False, "reason": "El motor local no responde en %s; arrancalo con tu .bat."
                % LLM_URL, "endpoint": LLM_URL}
    resumen = _digest(dirpath)
    sistema = ("Eres analista de red. Recibes el resumen de una pasada de vigilancia de un solo "
               "equipo, dividido en CAMBIOS, FRONTERA y DETECTORES. Contesta en espanol, sin "
               "emojis y sin markdown, con EXACTAMENTE tres bloques, cada uno empezando por su "
               "etiqueta en mayusculas seguida de dos puntos:\n"
               "CAMBIOS: dos frases. Veredicto (normal, vigilar o preocupante) y que cambio.\n"
               "FRONTERA: dos frases. A donde salio y de donde vino, separando el uso normal "
               "(APIs de modelos, CDN, telemetria) de lo que no se explica.\n"
               "DETECTORES: dos frases. Cual esta en aviso y que significa en la practica.\n"
               "Reglas que no puedes romper:\n"
               "- Un porcentaje del resumen es una VARIACION de una tasa, nunca un nivel ni una "
               "proporcion: si dice que la tasa de rechazos sube un 100 %, eso significa que se "
               "duplico, no que el 100 % de las conexiones se rechacen. La proporcion de rechazo "
               "es el otro numero, y es el que se cita si hace falta.\n"
               "- Si el resumen dice que la frontera no vio trafico hacia ninguna IP publica, la "
               "de FRONTERA debe decir exactamente eso y nada mas: no hables de fuga, de "
               "exfiltracion ni de destinos externos inexistentes.\n"
               "- Loopback (127.0.0.1, ::1) es trafico interno: no es un destino externo ni una "
               "salida a Internet, y ningun nombre con forma de IP es un dominio.\n"
               "- Puertos nuevos en escucha son servicios de este equipo, no intrusiones. Solo hay "
               "intrusion si el resumen habla de conexiones entrantes desde una IP publica.\n"
               "- No inventes cifras que no aparezcan en el resumen, no repitas el mismo destino dos "
               "veces y cita como maximo tres nombres concretos por bloque. Si un bloque no tiene "
               "datos, escribe 'sin datos'.")

    t0 = time.time()
    try:
        r = _llm_post("/chat/completions", {
            "model": estado["model"] or "local",
            "messages": [{"role": "system", "content": sistema},
                         {"role": "user", "content": resumen}],
            "temperature": 0.2, "max_tokens": LLM_MAX_TOKENS, "stream": False,
        })
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "reason": "El motor no contesto: %s." % e, "endpoint": LLM_URL}
    try:
        texto = r["choices"][0]["message"]["content"].strip()
    except Exception:  # noqa: BLE001
        texto = json.dumps(r)[:400]
    partes = _partir(texto)
    return {"ok": True, "text": texto, "parts": partes,
            "model": r.get("model") or estado["model"],
            "seconds": round(time.time() - t0, 1), "endpoint": LLM_URL,
            "prompt_chars": len(resumen)}


EXPLICAR_LOCK = threading.Lock()


def sin_pensar(texto):
    """Quita los bloques <think>...</think>, tambien si quedan sin cerrar."""
    texto = re.sub(r"<think>.*?</think\s*>", "", texto, flags=re.S | re.I)
    texto = re.sub(r"<think>.*", "", texto, flags=re.S | re.I)
    texto = re.sub(r".*?</think\s*>", "", texto, flags=re.S | re.I)
    return texto.strip()


def explicar(payload):
    """Lo que dice el modelo local sobre la pantalla que se esta viendo.

    Devuelve (codigo, respuesta). Una pregunta cada vez: si alguien esta
    esperando, la nueva sale con 429 y no se pisa la respuesta en curso.
    """
    payload = payload if isinstance(payload, dict) else {}
    vista = str(payload.get("vista") or "")
    if vista not in ayuda.VISTAS:
        return 400, {"ok": False, "reason": "No se conoce esa pantalla."}
    pregunta = payload.get("pregunta")
    if pregunta is not None and not isinstance(pregunta, str):
        return 400, {"ok": False, "reason": "La pregunta tiene que ser texto."}
    pregunta = " ".join(pregunta.split()) if pregunta else ""
    if len(pregunta) > ayuda.MAX_PREGUNTA:
        return 400, {"ok": False, "reason": "La pregunta es demasiado larga (máximo %d caracteres)."
                     % ayuda.MAX_PREGUNTA}
    nombre = str(payload.get("dia") or "")
    fecha = str(payload.get("fecha") or "")
    if fecha and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", fecha):
        return 400, {"ok": False, "reason": "La fecha no es válida."}
    if not nombre:
        nombre = next((d.name for d in day_dirs() if (d / "metrics.json").exists()), None)
    if vista in ("vigilancia", "puertas"):
        pass            # no depende de ninguna captura
    elif not nombre or not dia_valido(nombre) or not (RUNS / nombre).is_dir():
        return 404, {"ok": False, "reason": "Ese día no tiene captura."}
    propia = ayuda.sobre_borrar(vista, pregunta, panel.dias(RUNS))
    if propia:
        return 200, {"ok": True, "texto": propia, "modelo": "", "segundos": 0}
    if not EXPLICAR_LOCK.acquire(blocking=False):
        return 429, {"ok": False, "reason": "Ya hay otra pregunta en marcha, inténtalo dentro de un momento."}
    try:
        if vista == "vigilancia":
            datos = ayuda.contexto_vigilancia(el_vigia().resumen(fecha))
        elif vista == "puertas":
            datos = ayuda.contexto_puertas(el_vigia().puertas.resumen())
        else:
            datos = ayuda.contexto(vista, panel.dia(RUNS, nombre), panel.dias(RUNS),
                                   normal.calcular(normal.historial(RUNS, nombre)).get("rechazos_min"))
        estado = llm_state()
        if not estado["available"]:
            return 200, {"ok": False,
                         "reason": "No hay ningún modelo local encendido: arranca Strata y vuelve a preguntar."}
        t0 = time.time()
        modelo = estado["model"] or "local"

        def preguntar(m):
            return _llm_post("/chat/completions", {
                "model": m,
                "messages": ayuda.mensajes(vista, pregunta, datos),
                "temperature": 0.2, "max_tokens": LLM_MAX_TOKENS, "stream": False,
                "chat_template_kwargs": {"enable_thinking": False},
            })
        try:
            r = preguntar(modelo)
        except Exception as e:  # noqa: BLE001
            if LLM_FIJO:
                return 200, {"ok": False, "reason": "El modelo local dio un error: %s." % e}
            otros = buscar_motor(saltar=LLM_URL)     # relevo: otro motor, una sola vez
            if not otros:
                return 200, {"ok": False, "reason": "El modelo local dio un error: %s." % e}
            modelo = LLM_MODEL or otros[0]
            try:
                r = preguntar(modelo)
            except Exception as e:  # noqa: BLE001
                return 200, {"ok": False, "reason": "El modelo local dio un error: %s." % e}
        try:
            texto = sin_pensar(str(r["choices"][0]["message"]["content"] or ""))
        except Exception:  # noqa: BLE001
            texto = ""
        if not texto:
            return 200, {"ok": False, "reason": "El modelo respondió vacío; prueba con otra pregunta."}
        return 200, {"ok": True, "texto": texto, "modelo": r.get("model") or estado["model"],
                     "segundos": round(time.time() - t0, 1)}
    finally:
        EXPLICAR_LOCK.release()





def snapshot():
    """Historico sin repetidos: si dos pasadas tienen la misma huella, manda la mas reciente."""
    todas = [r for r in (summarize(d) for d in day_dirs()) if r]
    # agrupa por huella y se queda con la carpeta de nombre canonico (el mas corto):
    # si hay "2026-12-12" y "2026-12-12-copia", sobrevive la primera
    grupos, repetidas = {}, []
    for r in todas:
        h = r.get("fingerprint") or r["dir"]
        previo = grupos.get(h)
        if previo is None:
            grupos[h] = r
            continue
        canonico, otro = (r, previo) if len(r["dir"]) < len(previo["dir"]) else (previo, r)
        grupos[h] = canonico
        repetidas.append({"dir": otro["dir"], "igual_a": canonico["dir"]})
    runs = sorted(grupos.values(), key=lambda r: r["dir"], reverse=True)
    peso = sum(directorio_peso(d) for d in day_dirs())
    return {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "root": str(ROOT),
        "runs": runs,
        "count": len(runs),
        "raw_count": len(todas),
        "duplicates": repetidas,
        "disk_mb": round(peso / 1e6, 2),
        "task": task_info(),
        "running": lock_alive(),
    }


_TASK_CACHE = {"ts": 0.0, "data": None}


NETWATCH = ("127.0.0.1", 8790)
_NETWATCH_CACHE = {"ts": 0.0, "vivo": False}


def netwatch_vivo(ttl=10.0):
    """Si la hermana AI NetWatch esta encendida. Solo se conecta y cierra, sin pedir
    nada; el resultado se guarda ttl segundos para no tocar el 8790 en cada recarga."""
    now = time.time()
    if (now - _NETWATCH_CACHE["ts"]) < ttl:
        return _NETWATCH_CACHE["vivo"]
    vivo = False
    try:
        sock = socket.create_connection(NETWATCH, 0.3)
        sock.close()
        vivo = True
    except OSError:
        vivo = False
    _NETWATCH_CACHE["ts"] = now
    _NETWATCH_CACHE["vivo"] = vivo
    return vivo


def task_info(ttl=60.0):
    """Estado de la tarea programada, cacheado: preguntar cada 30 s creaba un proceso por refresco."""
    now = time.time()
    if _TASK_CACHE["data"] is not None and (now - _TASK_CACHE["ts"]) < ttl:
        return _TASK_CACHE["data"]
    if os.name != "nt":
        try:
            r = run_hidden(["systemctl", "--user", "show", "atalaya-captura.timer", "-p", "ActiveState", "-p", "NextElapseUSecRealtime"])
            txt = (r.stdout or b"").decode("utf-8", "replace")
            cuando = re.search(r"NextElapseUSecRealtime=\S* ?(\d{4})-(\d\d)-(\d\d) (\d\d:\d\d:\d\d)", txt)
            data = {"exists": "ActiveState=active" in txt, "state": "", "next": "%s/%s/%s %s" % (cuando[3], cuando[2], cuando[1], cuando[4]) if cuando else ""}
        except Exception:  # noqa: BLE001
            data = {"exists": False, "state": "", "next": ""}
        _TASK_CACHE.update(ts=now, data=data)
        return data
    try:
        out = run_hidden(["schtasks", "/query", "/tn", "NetWatch diario", "/fo", "LIST"])
        txt = (out.stdout or b"").decode("cp850", "replace")
        estado = re.search(r"(Estado|Status):\s*(.+)", txt)
        prox = re.search(r"(pr.?xima ejecuci.?n|next run time)\s*:\s*(.*)", txt, re.I)
        proxima = prox.group(2).strip() if prox else ""
        if proxima.upper() in ("N/A", "NA", "-", "NONE", "NINGUNA"):
            proxima = ""
        data = {"exists": out.returncode == 0,
                "state": (estado.group(2).strip() if estado else ""),
                "next": proxima}
    except Exception:  # noqa: BLE001
        data = {"exists": False, "state": "", "next": ""}
    _TASK_CACHE["ts"] = now
    _TASK_CACHE["data"] = data
    return data


def start_run(payload):
    """Lanza run_daily.ps1 en segundo plano. Una sola pasada a la vez."""
    if lock_alive():
        return {"started": False, "reason": "Ya hay una pasada en marcha."}
    if not RUN_LOCK.acquire(blocking=False):
        return {"started": False, "reason": "Ya hay una pasada en marcha."}
    try:
        day = (payload or {}).get("day") or time.strftime("%Y-%m-%d") + "-manual"
        if not dia_valido(day):
            return {"started": False, "reason": "Fecha invalida."}
        LOCK.write_text(day, encoding="utf-8")
        cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
               "-File", str(ROOT / "run_daily.ps1"), "-Day", day]
        if os.name != "nt":
            cmd = [sys.executable, str(ROOT / "captura.py"), "--day", day]
        subprocess.Popen(cmd, cwd=str(ROOT), creationflags=CREATE_NO_WINDOW,
                         startupinfo=STARTUPINFO, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"started": True, "day": day}
    finally:
        RUN_LOCK.release()


class Handler(SimpleHTTPRequestHandler):
    server_version = "Atalaya/1.0"

    def log_message(self, fmt, *args):  # silencio: solo interesa el panel
        pass

    HOST_RE = re.compile(r"^(127\.0\.0\.1|localhost|\[::1\])(?::(\d+))?$")
    CSP = ("default-src 'self'; script-src 'self'; "
           "style-src 'self'; img-src 'self' data:; font-src 'self'; "
           "connect-src 'self'; base-uri 'none'; form-action 'none'; "
           "frame-ancestors 'none'")
    # Unica pagina y unicos ficheros que se sirven: todo lo demas es 404.
    FICHOS = {
        "/estilo.css": "text/css; charset=utf-8",
        "/app.js": "text/javascript; charset=utf-8",
        "/fuentes/plex-400.woff2": "font/woff2",
        "/fuentes/plex-500.woff2": "font/woff2",
        "/fuentes/plex-600.woff2": "font/woff2",
    }
    # Iconos: la pagina los pide, el servidor los sirve desde el repo.
    ICONOS = {
        "/favicon.svg": (ROOT / "assets" / "atalaya.svg", "image/svg+xml"),
        "/icon.svg": (ROOT / "assets" / "atalaya.svg", "image/svg+xml"),
        "/favicon.ico": (ROOT / "favicon.ico", "image/x-icon"),
        "/apple-touch-icon.png": (ROOT / "assets" / "atalaya-256.png", "image/png"),
    }

    def end_headers(self):
        """Cabeceras de seguridad en TODAS las respuestas, incluidas las de error.

        No sniffa el tipo de contenido y bloquea incrustar el panel en otra pagina.
        """
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", self.CSP)
        SimpleHTTPRequestHandler.end_headers(self)

    def _host_ok(self):
        """Solo vale un Host local y con el puerto real de este servidor.

        Evita que otra web u otro puerto usen el panel para lanzar pasadas.
        """
        host = (self.headers.get("Host") or "").strip().lower()
        m = self.HOST_RE.match(host)
        if not m:
            return False
        port = m.group(2)
        return port is None or int(port) == self.server.server_address[1]

    def _json(self, payload, code=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cuerpo(self):
        """JSON del cuerpo; None si no es un objeto JSON válido."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:  # noqa: BLE001
            return None
        return data if isinstance(data, dict) else None

    def _file(self, path, ctype, download=False, name=None):
        try:
            data = Path(path).read_bytes()
        except Exception:  # noqa: BLE001
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(data)))
        if download:
            self.send_header("Content-Disposition",
                             'attachment; filename="%s"' % (name or Path(path).name))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._host_ok():
            return self._json({"error": "host no permitido"}, 403)
        u = urlparse(self.path)
        if u.path == "/":
            return self._file(WEB / "index.html", "text/html; charset=utf-8")
        if u.path in self.FICHOS:
            return self._file(WEB / u.path[1:], self.FICHOS[u.path])
        if u.path in self.ICONOS:
            ruta, tipo = self.ICONOS[u.path]
            return self._file(ruta, tipo)
        if u.path == "/api/summary":
            return self._json(snapshot())
        if u.path == "/api/panel":
            nombre = (parse_qs(u.query).get("dia") or [""])[0]
            if nombre:
                if not dia_valido(nombre) or not (RUNS / nombre).is_dir():
                    return self._json({"error": "dia desconocido"}, 404)
            else:
                nombre = next((d.name for d in day_dirs() if (d / "metrics.json").exists()), None)
            pasado = panel.dia(RUNS, nombre) if nombre else None
            peso = sum(directorio_peso(d) for d in day_dirs())
            return self._json({
                "dia": pasado,
                "dias": panel.dias(RUNS),
                "normal_min": normal.calcular(normal.historial(RUNS, nombre)).get("rechazos_min") if nombre else None,
                "tarea": task_info(),
                "corriendo": lock_alive(),
                "disco_mb": round(peso / 1e6, 1),
                "generado": time.strftime("%Y-%m-%d %H:%M:%S"),
                "papelera": papelera.estado(RUNS),
                "version": informe.VERSION,
                "netwatch": netwatch_vivo(),
                "vigia": pendientes_del_vigia(),
                "copia": copia.estado(RUNS),
            })
        if u.path == "/api/puertas":
            return self._json(el_vigia().puertas.pedir())
        if u.path == "/api/copia":
            return self._json(copia.estado(RUNS))
        if u.path == "/api/vigilancia":
            fecha = (parse_qs(u.query).get("fecha") or [""])[0]
            if fecha and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", fecha):
                return self._json({"error": "fecha no valida"}, 400)
            r = el_vigia().resumen(fecha)
            r["normales"] = decisiones.leer(RUNS)
            r["arranque"] = arranque.activo()
            return self._json(r)
        if u.path.startswith("/api/day/"):
            name = u.path.rsplit("/", 1)[-1]
            d = RUNS / name
            if not (d.is_dir() and dia_valido(name)):
                return self._json({"error": "dia desconocido"}, 404)
            return self._json({"metrics": read_json(d / "metrics.json"),
                               "diff": read_json(d / "diff.json"),
                               "border": read_json(d / "border.json"),
                               "selfcheck": read_text(d / "selfcheck.txt"),
                               "alerta": read_text(d / "alerta_5_lineas.txt")})
        if u.path.startswith("/download/"):
            return self._download(u.path[len("/download/"):])
        if u.path == "/api/llm":
            return self._json(llm_state())
        if u.path == "/api/run/status":
            vivo = lock_alive()
            return self._json({"running": vivo,
                               "day": read_text(LOCK).strip() if vivo else None})
        self.send_error(404)

    ALLOWED_DOWNLOADS = re.compile(
        r"^(informe_ejecutivo_[\w.-]+\.(pdf|md)|alerta_5_lineas\.txt|"
        r"metrics\.json|diff\.json|border\.json|selfcheck\.txt)$")

    def _download(self, rel):
        """Sirve un fichero del dia, solo con nombres de la lista blanca y sin salir de runs/."""
        parts = [p for p in rel.split("/") if p]
        if len(parts) != 2:
            return self._json({"error": "ruta no valida"}, 404)
        day, fname = parts
        if not dia_valido(day) or not self.ALLOWED_DOWNLOADS.match(fname):
            return self._json({"error": "no permitido"}, 403)
        base = (RUNS / day).resolve()
        target = (base / fname).resolve()
        if base.parent != RUNS.resolve() or target.parent != base or not target.exists():
            return self._json({"error": "no existe"}, 404)
        ctype = ("application/pdf" if fname.endswith(".pdf") else
                 "application/json" if fname.endswith(".json") else "text/plain; charset=utf-8")
        mime = "application/octet-stream" if fname.endswith(".pdf") else ctype
        return self._file(target, mime, download=True, name="%s-%s" % (day, fname))

    def do_POST(self):
        # Primero se mira QUIEN llama y CON QUE, antes de leer el cuerpo o tocar nada.
        if not self._host_ok():
            return self._json({"error": "host no permitido"}, 403)
        origin = self.headers.get("Origin")
        if origin and origin != "http://" + (self.headers.get("Host") or "").strip():
            return self._json({"error": "origen no permitido"}, 403)
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self._json({"error": "se espera application/json"}, 415)
        u = urlparse(self.path)
        if u.path == "/api/maintain":
            # compacta y poda a mano: borra capturas crudas y lo sobrante de dias viejos
            try:
                p = run_hidden([sys.executable, str(ROOT / "retention.py"),
                                "--runs", str(RUNS)], timeout=180)
                return self._json({"ok": True,
                                   "output": (p.stdout or b"").decode("utf-8", "replace")[-1500:]})
            except Exception as e:  # noqa: BLE001
                return self._json({"ok": False, "reason": "Error: %s." % e}, 500)
        if u.path in ("/api/borrar", "/api/recuperar", "/api/vaciar"):
            if lock_alive():
                return self._json({"ok": False, "reason": "Hay una captura en marcha."}, 409)
            payload = self._cuerpo()
            if payload is None:
                return self._json({"ok": False, "reason": "El cuerpo no es un objeto JSON."}, 400)
            funcion = {"/api/borrar": papelera.borrar, "/api/recuperar": papelera.recuperar,
                       "/api/vaciar": papelera.vaciar}[u.path]
            try:
                if u.path == "/api/vaciar":
                    resultado = funcion(RUNS)
                else:
                    resultado = funcion(RUNS, payload.get("dirs"))
            except ValueError as e:
                return self._json({"ok": False, "reason": "Error: %s." % e}, 400)
            except Exception as e:  # noqa: BLE001
                return self._json({"ok": False, "reason": "No se pudo mover nada: %s." % e}, 500)
            return self._json({"ok": not resultado["fallidas"],
                               "hechas": resultado["hechas"], "fallidas": resultado["fallidas"]})
        if u.path in ("/api/normal", "/api/normal/quitar", "/api/vigilancia/ajustes", "/api/vigilancia/probar",
                      "/api/puertas/mirar", "/api/copia", "/api/copia/ahora"):
            payload = self._cuerpo()
            if payload is None:
                return self._json({"ok": False, "reason": "El cuerpo no es un objeto JSON."}, 400)
            try:
                if u.path == "/api/normal":
                    return self._json({"ok": True, "normales": decisiones.poner(RUNS, payload.get("items"))})
                if u.path == "/api/normal/quitar":
                    return self._json({"ok": True, "normales": decisiones.quitar(RUNS, payload.get("items"))})
                if u.path == "/api/puertas/mirar":
                    return self._json(dict(el_vigia().puertas.pedir(forzar=True), ok=True))
                if u.path == "/api/copia":
                    copia.elegir(RUNS, payload.get("destino"))
                    return self._json(dict(copia.estado(RUNS), ok=True))
                if u.path == "/api/copia/ahora":
                    return self._json(dict(copia.hacer(RUNS), ok=True))
                if u.path == "/api/vigilancia/probar":
                    ok = vigia.notificar("Atalaya: aviso de prueba", "Así te avisará si pasa algo serio. Pulsa para abrir la vigilancia.")
                    return self._json({"ok": ok, "reason": "" if ok else "Windows no ha dejado mostrar el aviso."})
                if not payload or any(k not in ("avisos", "arranque") or not isinstance(v, bool) for k, v in payload.items()):
                    raise ValueError("ajuste no válido")
                if "avisos" in payload:
                    el_vigia().ajustar(payload["avisos"])
                if "arranque" in payload:
                    arranque.poner(payload["arranque"])
                return self._json({"ok": True})
            except ValueError as e:
                return self._json({"ok": False, "reason": str(e)[:1].upper() + str(e)[1:] + "."}, 400)
            except Exception as e:  # noqa: BLE001
                return self._json({"ok": False, "reason": "No se pudo guardar: %s." % e}, 500)
        if u.path == "/api/explicar":
            payload = self._cuerpo()
            if payload is None:
                return self._json({"ok": False, "reason": "El cuerpo no es un objeto JSON."}, 400)
            codigo, respuesta = explicar(payload)
            return self._json(respuesta, codigo)
        if u.path == "/api/verdict":
            payload = self._cuerpo() or {}
            nombre = (payload or {}).get("day") or ""
            if nombre and not dia_valido(nombre):
                return self._json({"ok": False, "reason": "Fecha invalida."}, 400)
            if not nombre:
                dias = day_dirs()
                if not dias:
                    return self._json({"ok": False, "reason": "No hay pasadas."}, 404)
                nombre = dias[0].name
            d = RUNS / nombre
            if not d.is_dir():
                return self._json({"ok": False, "reason": "Dia desconocido."}, 404)
            return self._json(verdict(d))
        if u.path != "/api/run":
            return self._json({"error": "no encontrado"}, 404)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(n) or b"{}")
        except Exception:  # noqa: BLE001
            payload = {}
        return self._json(start_run(payload))


def ya_abierta(url):
    """True si en esa direccion ya contesta una Atalaya: abrirla dos veces solo enseña la primera."""
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url + "api/copia", timeout=2) as r:
            return r.status == 200 and "destino" in json.loads(r.read())
    except Exception:  # noqa: BLE001
        return False


def main():
    ap = argparse.ArgumentParser(description="Panel local de Atalaya")
    ap.add_argument("--port", type=int, default=8780)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--open", action="store_true")
    ap.add_argument("--sin-vigia", action="store_true", help="solo el panel, sin vigilancia continua")
    args = ap.parse_args()

    RUNS.mkdir(exist_ok=True)
    url = "http://%s:%d/" % (args.host, args.port)
    if ya_abierta(url):
        print("Atalaya ya está abierta en %s" % url)
        if args.open:
            webbrowser.open(url)
        return
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print("Atalaya en %s  (Ctrl+C para parar)" % url)
    if not args.sin_vigia:
        el_vigia().arrancar()
    if args.open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nparada")
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Atalaya con datos inventados, para verla sin capturar nada:  python demo.py

No mira la red de este equipo, no escribe en runs/ y no toca la Atalaya de verdad: usa una carpeta temporal y el
puerto 8781. Los programas, dominios y direcciones son de ejemplo (rangos reservados para documentacion).
"""
import argparse
import datetime
import json
import random
import sys
import tempfile
import threading
import time
import webbrowser
from contextlib import closing
from pathlib import Path

import arranque
import atalaya
import informe
import puertas
import vigia

DESTINOS = [  # programa, dominio, clase, sale, entra, puerto
    ("navegador", "www.example.com", "esperado", 91000, 1260000, 443), ("navegador", "video.example.net", "esperado", 38000, 940000, 443),
    ("correo", "imap.example.org", "esperado", 12000, 86000, 993), ("asistente", "api.anthropic.com", "esperado", 214000, 51000, 443),
    ("editor", "actualizaciones.example.com", "esperado", 6000, 22000, 443), ("copias", "almacen.example.net", "revisar", 5400000, 41000, 8443),
    ("tailscaled", "derp1.tailscale.com", "esperado", 25000, 11000, 443), ("musica", "cdn.example.org", "esperado", 8000, 310000, 443),
    ("reloj", "", "menor", 90, 90, 123), ("mensajes", "chat.example.com", "esperado", 7000, 9000, 443), ("nube", "sync.example.com", "esperado", 44000, 12000, 443)]
SERVICIOS = [(5432, 30), (8191, 46), (5037, 2)]
DETECTORES = [("destinos externos", "ok", ""), ("procesos puente", "ok", ""), ("rechazos", "ok", ""), ("puertos en escucha", "ok", "62 en escucha; 0 fuera de loopback nunca vistos en 14 dias"),
              ("abuso en localhost", "ok", ""), ("higiene: sondeo a puertos cerrados", "warn", ""), ("higiene: fallback IPv6", "ok", ""), ("higiene: ventana TCP", "ok", "")]


def pasada(runs, dia, hay_raro, caido, azar):
    d = runs / dia
    d.mkdir()
    rechazos = {5432: int(45 * azar.uniform(.9, 1.1)), 5037: 3, 8191: int(69 * azar.uniform(.9, 1.1)) if caido else 0}
    total = sum(rechazos.values())
    hallazgos = {"higiene: sondeo a puertos cerrados": [{"ports": [{"port": 5037, "syn": 3}]}], "rechazos": [{"refusals": total, "por_minuto": round(total / 1.5, 1), "normal": 34.0}]}
    m = {"day": dia, "window_s": 90, "frames": 9000 + azar.randrange(900), "bytes": 1, "tcp": {"syn": 600, "refusals": total}, "loopback_only": {"refusals": total},
         "detectors": [{"name": n, "status": e, "note": t, "findings": hallazgos.get(n, [])} for n, e, t in DETECTORES], "http": {}, "fingerprint": dia,
         "ports": [{"port": p, "syn": r + 12 * (p == 5432), "refusals": r, "synack": 12 * (p == 5432)} for p, r in rechazos.items() if r],
         "services": [{"port": 8080, "conns": 14, "down": 3400000}, {"port": 8089, "conns": 22, "down": 910000}, {"port": 9222, "conns": 6, "down": 120000}],
         "normal": {"dias": 14, "rechazos_min": 34.0}}
    (d / "metrics.json").write_text(json.dumps(m), encoding="utf-8")
    dests = [{"ip": "203.0.113.%d" % (10 + i), "port": puerto, "class": c, "proc": p, "bytes_out": int(s * azar.uniform(.7, 1.3)), "bytes_in": int(e * azar.uniform(.7, 1.3)),
              "sni": [n] if n else [], "hosts": [], "dns": [], "local_ports": [50000 + i]} for i, (p, n, c, s, e, puerto) in enumerate(DESTINOS) if c != "revisar" or hay_raro]
    (d / "border.json").write_text(json.dumps({"packets": 4000, "seconds": 90, "destinations": dests}), encoding="utf-8")
    (d / "selfcheck.txt").write_text("TODO CUADRA\n", encoding="utf-8")


def poner_vigilancia(v, hoy, azar):
    base = int(time.mktime(hoy.timetuple()))
    horas = range(8, max(9, min(24, time.localtime().tm_hour + 1)))
    with closing(v.db()) as db, db:
        for atras in range(4, -1, -1):
            dia = str(hoy - datetime.timedelta(days=atras))
            for h in (range(8, 23) if atras else horas):
                if h == 14:
                    continue
                t = base - atras * 86400 + h * 3600
                db.execute("insert or replace into latido values(?,?,?)", (dia, h, 720))
                for i, (p, n, c, *_r, puerto) in enumerate(DESTINOS):
                    for k in range(azar.randint(0, 9 if p == "navegador" else 2)):
                        nombre = n if k == 0 else "%s%d.example.com" % (p[:4], k)
                        if p == "copias" and atras:
                            continue
                        db.execute("insert or ignore into visto values(?,?,?,?,?,?,?,?,?,?)", (dia, h, p, "198.51.100.%d" % (i * 20 + k), puerto, "sale", nombre or "", t + 60, t + 3300, azar.randint(5, 600)))
        ahora = time.time()
        v.apuntar(db, str(hoy), ahora - 2400, {"tipo": "fuga", "programa": "modelo-local", "destino": "telemetria.example.net", "puerto": 443,
                                               "texto": "modelo-local atiende dentro de tu equipo, pero se ha conectado con telemetria.example.net."})


def poner_puertas():
    def p(programa, puerto, que, *alcance, clave="", reglas=(), sitio=""):
        return {"programa": programa, "puerto": puerto, "que": que, "alcance": list(alcance), "clave": clave, "reglas": list(reglas), "sitio": sitio, "ipv6": False}
    return {"cerradas": 21, "tailscale": {"aparatos": 4, "ajenos": 0, "viejos": ["tableta-antigua"]}, "redes": [{"nombre": "Wi-Fi", "publica": True}],
            "puertas": [p("web-demo", 8901, "Publicado con Cloudflare", "internet", sitio="demo.example.com"),
                        p("svchost", 3389, "Escritorio remoto", "red", "tailscale", clave="Pide usuario de Windows", reglas=["Escritorio remoto (TCP de entrada)"]),
                        p("modelo-local", 8094, "Modelo de IA", "tailscale", clave="No pide clave", reglas=["Tailscale-In"]),
                        p("syncthing", 22000, "Syncthing, sincronizar archivos", "tailscale"), p("postgres", 5432, "PostgreSQL", "tailscale"),
                        p("System", 445, "Archivos compartidos de Windows", "tailscale", clave="Pide usuario de Windows")]}


def preparar(carpeta):
    """Deja la demostracion lista en esa carpeta y apunta Atalaya a ella."""
    runs, azar, hoy = Path(carpeta), random.Random(7), datetime.date.today()
    for atras in range(13, -1, -1):
        pasada(runs, str(hoy - datetime.timedelta(days=atras)), hay_raro=atras == 0, caido=atras <= 2, azar=azar)
    v = vigia.Vigia(runs, avisar=lambda *a: True)
    poner_vigilancia(v, hoy, azar)
    v.puertas = puertas.Puertas(runs, mirar=poner_puertas)
    v.puertas.mirar()
    v.reloj = lambda: setattr(v, "ultima", time.time()) or time.time()       # el vigia de la demostracion siempre esta «vivo»
    for x in range(14):
        informe.generar(runs, str(hoy - datetime.timedelta(days=x)), pdf=False)
    atalaya.RUNS, atalaya.LOCK = runs, runs / ".run.lock"
    atalaya._VIGIAS = {str(runs): v}
    atalaya.start_run = lambda *a: {"started": False, "reason": "En la demostración no se captura nada."}
    manana = hoy + datetime.timedelta(days=1)
    atalaya.task_info = lambda *a, **k: {"exists": True, "state": "", "next": manana.strftime("%d/%m/%Y 10:14:36")}
    atalaya.netwatch_vivo = lambda *a, **k: False
    arranque.activo, arranque.poner = lambda: False, lambda si: False
    vigia.notificar = lambda *a, **k: True


def main():
    ap = argparse.ArgumentParser(description="Atalaya con datos inventados")
    ap.add_argument("--port", type=int, default=8781)
    ap.add_argument("--sin-navegador", action="store_true")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="atalaya-demo-", ignore_cleanup_errors=True) as d:
        preparar(d)
        s = atalaya.ThreadingHTTPServer(("127.0.0.1", a.port), atalaya.Handler)
        url = "http://127.0.0.1:%d/" % s.server_address[1]
        print("Demostración en %s  (Ctrl+C para parar)" % url)
        if not a.sin_navegador:
            threading.Timer(0.8, lambda: webbrowser.open(url)).start()
        try:
            s.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            s.server_close()


if __name__ == "__main__":
    sys.exit(main())

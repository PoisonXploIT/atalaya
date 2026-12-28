"""Tanda 22: puertas abiertas, etiqueta de IA y copia de seguridad. Equipos y nombres inventados."""
import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import atalaya  # noqa: E402
import ayuda  # noqa: E402
import conexiones  # noqa: E402
import copia  # noqa: E402
import decisiones  # noqa: E402
import nombres  # noqa: E402
import panel  # noqa: E402
import puertas  # noqa: E402
import vigia  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402

WIFI = {"nombre": "Wi-Fi", "categoria": 0, "ips": ["192.168.1.10"]}
TS = {"nombre": "Tailscale", "categoria": 1, "ips": ["100.64.0.5"]}


def regla(**k):
    return dict({"n": "r", "permite": True, "puertos": "*", "desde": "*", "local": "*", "perfiles": 7, "programa": "", "servicio": ""}, **k)


def eq(*reglas, **k):
    return dict({"perfiles": [{"bit": b, "encendido": True, "bloquea": True, "todo": False} for b in (1, 2, 4)], "reglas": list(reglas), "redes": [WIFI, TS],
                 "servicios": [], "rutas": [{"pid": 1, "ruta": r"C:\x\app.exe"}]}, **k)


def oye(puerto, en="0.0.0.0", pid=1):
    return conexiones.Conexion(en, puerto, "0.0.0.0", 0, "ESCUCHA", pid)


def ver(filas, equipo, ts=None, tuneles=(), progs=None, clave=lambda d, p: ""):
    r = puertas.calcular(filas, progs or {1: "app", 2: "tailscaled", 3: "modelo"}, equipo, ts, list(tuneles), clave)
    return {(p["programa"], p["puerto"]): p["alcance"] for p in r["puertas"]}, r


class Cortafuegos(unittest.TestCase):
    def alcance(self, *reglas, **k):
        return ver([oye(9000)], eq(*reglas, **k))[0].get(("app", 9000), [])

    def test_sin_permiso_nadie_llega(self):
        v, r = ver([oye(9000), oye(9001, "127.0.0.1")], eq())
        self.assertEqual((v, r["cerradas"]), ({}, 1))

    def test_cada_red_con_su_perfil(self):
        self.assertEqual(self.alcance(regla(perfiles=4)), ["red"])
        self.assertEqual(self.alcance(regla(perfiles=2)), ["tailscale"])
        self.assertEqual(self.alcance(regla(perfiles=1)), [])

    def test_puerto_programa_y_servicio(self):
        self.assertEqual(self.alcance(regla(puertos="80,8000-9100")), ["red", "tailscale"])
        self.assertEqual(self.alcance(regla(puertos="80")), [])
        self.assertEqual(self.alcance(regla(programa="c:/X/App.exe")), ["red", "tailscale"])
        self.assertEqual(self.alcance(regla(programa=r"C:\otro\app.exe")), [])
        self.assertEqual(self.alcance(regla(servicio="spooler")), [])
        self.assertEqual(self.alcance(regla(servicio="Spooler"), servicios=[{"pid": 1, "nombre": "spooler", "ruta": ""}]), ["red", "tailscale"])

    def test_las_apps_de_la_tienda_no_abren_todo(self):
        """Dicen «cualquier puerto, cualquier programa», pero solo valen para esa app. Sin esto, todo parecia abierto."""
        base = "v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Name=Tienda|"
        self.assertIsNone(puertas.leer_regla(base + "PFN=Ejemplo.Tienda_abc|LUOwn=S-1-5-21-1|Edge=TRUE|"))
        self.assertEqual(self.alcance(puertas.leer_regla(base)), ["red"])

    def test_lee_las_reglas_del_registro(self):
        r = puertas.leer_regla(r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|Profile=Public|LPort=80|LPort2_10=5000-5010|App=%SystemRoot%\system32\svchost.exe"
                               r"|Svc=TermService|RA4=LocalSubnet|RA6=LocalSubnet|LA4=100.64.0.5|Name=Una|")
        self.assertEqual((r["permite"], r["puertos"], r["perfiles"], r["servicio"], r["desde"], r["local"]),
                         (True, "80,5000-5010", 6, "TermService", "LocalSubnet,LocalSubnet", "100.64.0.5"))
        for no in ("Dir=Out|Active=TRUE", "Dir=In|Active=FALSE", "Dir=In|Active=TRUE|Protocol=17", "Dir=In|Active=TRUE|Security=Authenticate", "Dir=In|Active=TRUE|App=System|TTK2_27=UPnP"):
            self.assertIsNone(puertas.leer_regla("v2.33|Action=Allow|%s|Name=x|" % no))

    def test_dice_que_regla_la_abre(self):
        r = ver([oye(9000)], eq(regla(n="Mi regla", perfiles=4)))[1]
        self.assertEqual(r["puertas"][0]["reglas"], ["Mi regla"])

    def test_bloquear_manda(self):
        self.assertEqual(self.alcance(regla(), regla(permite=False, perfiles=4)), ["tailscale"])

    def test_desde_y_hacia(self):
        self.assertEqual(self.alcance(regla(desde="LocalSubnet")), ["red"])
        self.assertEqual(self.alcance(regla(local="100.64.0.5/255.255.255.255")), ["tailscale"])
        self.assertEqual(self.alcance(regla(local="100.64.0.50/255.255.255.255")), [])

    def test_limitada_a_tailscale(self):
        """Asi quedo el escritorio remoto: la Wi-Fi no llega ni cuando Windows la trata como red privada."""
        casa = dict(WIFI, categoria=1)
        self.assertEqual(self.alcance(regla(desde="100.64.0.0/255.192.0.0,fd7a:115c:a1e0::/48"), redes=[casa, TS]), ["tailscale"])
        self.assertEqual(self.alcance(regla(desde="192.168.1.0/24"), redes=[casa, TS]), ["red", "tailscale"])

    def test_cortafuegos_apagado(self):
        e = eq()
        e["perfiles"][2]["encendido"] = False
        self.assertEqual(ver([oye(9000)], e)[0], {("app", 9000): ["red"]})

    def test_si_no_se_sabe_se_dice(self):
        """Nunca «nadie puede llegar» sin haber podido leerlo."""
        self.assertEqual(ver([oye(9000)], {"redes": [WIFI]})[0], {("app", 9000): ["quiza"]})
        self.assertEqual(ver([oye(9000)], {})[0], {("app", 9000): ["quiza"]})
        with mock.patch.object(puertas.os, "name", "nt"), mock.patch.object(puertas, "equipo", dict):
            with self.assertRaisesRegex(OSError, "cortafuegos"):
                puertas.Puertas.mirar_equipo()


class Tuneles(t4.Base):
    def test_tailscale_publica(self):
        ts = {"publica": {443: {"a": 8080, "internet": False, "nombre": "pc.ejemplo.ts.net"}, 8443: {"a": 8081, "internet": True, "nombre": "pc.ejemplo.ts.net"}}}
        v, r = ver([oye(443, "100.64.0.5", 2), oye(8443, "100.64.0.5", 2), oye(37000, "100.64.0.5", 2), oye(8080, "127.0.0.1", 3)], eq(), ts)
        self.assertEqual(v, {("modelo", 443): ["tailscale"], ("un programa apagado", 8443): ["internet"]})
        self.assertEqual(r["cerradas"], 1, "los puertos internos de Tailscale no se cuentan como puertas")

    def test_cloudflare(self):
        (self.runs / "config.yml").write_text("tunnel: x\ningress:\n  - hostname: web.ejemplo.com\n    service: http://127.0.0.1:8901\n"
                                              "  - hostname: otro.ejemplo.com\n    service: http://192.168.1.4:80\n  - service: http_status:404\n", encoding="utf-8")
        t = puertas.cloudflare([self.runs])
        self.assertEqual(t, [{"nombre": "web.ejemplo.com", "a": 8901}])
        v, r = ver([oye(8901, "127.0.0.1")], eq(), tuneles=t)
        self.assertEqual((v, r["puertas"][0]["sitio"]), ({("app", 8901): ["internet"]}, "web.ejemplo.com"))

    def test_estado_de_tailscale(self):
        s = {"Self": {"UserID": 1}, "Peer": {"a": {"UserID": 1, "Online": True}, "b": {"UserID": 2, "Online": True},
                                             "c": {"UserID": 1, "HostName": "viejo", "LastSeen": "2026-01-01T00:00:00Z"}}}
        with mock.patch.object(puertas, "_tailscale", lambda *o: s if o[0] == "status" else {}):
            r = puertas.tailscale(1798400000)
        self.assertEqual((r["aparatos"], r["ajenos"], r["viejos"]), (3, 1, ["viejo"]))


class Clave(unittest.TestCase):
    def servidor(self, codigo, cuerpo=b"{}"):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(codigo)
                self.end_headers()
                self.wfile.write(cuerpo)

            def log_message(self, *a):
                pass
        s = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        return s.server_address[1]

    def test_solo_afirma_lo_que_ha_visto(self):
        with mock.patch.object(puertas, "NO_HTTP", set()):
            for codigo, cuerpo, esperado in ((200, b'{"data": []}', "No pide clave"), (401, b"", "Pide clave"), (200, b"<html>", ""), (404, b"", "")):
                p = self.servidor(codigo, cuerpo)
                if p < 49152:
                    self.assertEqual(puertas.pide_clave("127.0.0.1", p), esperado)
        self.assertIn("usuario", puertas.pide_clave("127.0.0.1", 3389))


class Pantalla(t4.Base):
    def setUp(self):
        super().setUp()
        self.datos = {"puertas": [], "cerradas": 3, "tailscale": None, "redes": []}
        self.p = puertas.Puertas(self.runs, mirar=lambda: self.datos)

    def puerta(self, puerto, *alcance, **k):
        return dict({"programa": "app", "puerto": puerto, "que": "", "alcance": list(alcance), "clave": "", "sitio": "", "ipv6": False}, **k)

    def test_que_hay_que_revisar(self):
        self.datos["puertas"] = [self.puerta(1, "tailscale"), self.puerta(2, "tailscale", clave="No pide clave"), self.puerta(3, "red"), self.puerta(4, "internet")]
        self.p.mirar()
        self.assertEqual([(p["puerto"], bool(p["nivel"])) for p in self.p.resumen()["puertas"]], [(4, True), (3, True), (2, True), (1, False)])
        decisiones.poner(self.runs, [self.p.resumen()["puertas"][0]["item"]])
        x = next(p for p in self.p.resumen()["puertas"] if p["puerto"] == 4)
        self.assertEqual((x["normal"], x["nivel"]), (True, ""))
        self.assertIn("puerto 3", ayuda.contexto_puertas(self.p.resumen()))

    def test_al_modelo_no_se_le_dice_solo_tailscale_si_tambien_llega_la_wifi(self):
        self.datos["puertas"] = [self.puerta(3389, "red", "tailscale"), self.puerta(8094, "tailscale")]
        self.p.mirar()
        a, b = [x for x in ayuda.contexto_puertas(self.p.resumen()).splitlines() if x.startswith("app, puerto")]
        self.assertTrue("Wi-Fi" in a and "solo" not in a, a)
        self.assertIn("solo desde sus aparatos de Tailscale (NO desde la Wi-Fi", b)

    def test_una_puerta_nueva_avisa_una_vez(self):
        avisos = []
        v = vigia.Vigia(self.runs, avisar=lambda a, b: avisos.append(b) or True)
        v.puertas = self.p
        self.datos["puertas"] = [self.puerta(1, "red")]
        self.assertEqual(v.revisar_puertas(), [], "la primera vez se aprende, no se avisa")
        self.datos["puertas"] = [self.puerta(1, "red"), self.puerta(2, "red"), self.puerta(3, "tailscale")]
        self.assertEqual([a["puerto"] for a in v.revisar_puertas()], [2])
        self.datos["puertas"] = []
        v.revisar_puertas()
        self.datos["puertas"] = [self.puerta(2, "red")]
        self.assertEqual((v.revisar_puertas(), len(avisos)), ([], 1), "abrir y cerrar la misma no repite")


class IA(t4.Base):
    def test_etiqueta(self):
        for n, si in (("Anthropic", 1), ("api.openai.com", 1), ("OpenAI, L.L.C.", 1), ("openaix.example", 0), ("notx.ai", 0), ("Google", 0), (None, 0)):
            self.assertEqual(nombres.es_ia(n), bool(si), n)
        self.pasada("2026-03-10", [t4.destino("192.0.2.1", hosts=["api.anthropic.com"]), t4.destino("192.0.2.2")])
        self.assertEqual(sorted(d["ia"] for d in panel.dia(self.runs, "2026-03-10")["destinos"]), [False, True])


class Copia(t4.Base):
    def setUp(self):
        super().setUp()
        self.raiz, self.disco = self.runs / "x" / "app", self.runs / "x" / "usb"
        self.datos = self.raiz / "runs"
        for d in (self.datos / "_vigia", self.disco, self.raiz / "__pycache__"):
            d.mkdir(parents=True)
        (self.raiz / "atalaya.py").write_text("print(1)", encoding="utf-8")
        (self.raiz / "__pycache__" / "a.pyc").write_bytes(b"x")
        (self.datos / "_normal.json").write_text("{}", encoding="utf-8")
        self.t = 1798400000
        vigia.Vigia(self.datos).db().close()

    def hacer(self):
        return copia.hacer(self.datos, self.raiz, lambda: self.t)

    def test_copia_y_recupera(self):
        copia.elegir(self.datos, str(self.disco))
        r = self.hacer()
        with zipfile.ZipFile(self.disco / r["fichero"]) as z:
            n = set(z.namelist())
        self.assertLessEqual({"atalaya.py", "runs/_normal.json", "runs/_vigia/vigia.db", "COPIA.json", "LEEME.txt"}, n)
        self.assertFalse(any("pycache" in x or x.endswith(".lock") for x in n))
        nueva = self.runs / "nueva"
        copia.restaurar(self.disco / r["fichero"], nueva)
        self.assertEqual((nueva / "atalaya.py").read_text(encoding="utf-8"), "print(1)")
        self.assertEqual(vigia.Vigia(nueva / "runs").resumen()["programas"], [])
        with self.assertRaises(ValueError):
            copia.restaurar(self.disco / r["fichero"], nueva)

    def test_una_copia_danada_se_nota(self):
        copia.elegir(self.datos, str(self.disco))
        f = self.disco / self.hacer()["fichero"]
        self.assertTrue(copia.comprobar(f))
        with zipfile.ZipFile(f, "a") as z:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                z.writestr("atalaya.py", "otra cosa")
        self.assertFalse(copia.comprobar(f))

    def test_si_falla_no_deja_restos_y_se_dice(self):
        copia.elegir(self.datos, str(self.disco))
        with mock.patch.object(copia, "comprobar", lambda f: False), self.assertRaises(OSError):
            self.hacer()
        self.assertEqual(list(self.disco.iterdir()), [])
        self.assertIn("leer bien", copia.estado(self.datos)["error"])
        self.hacer()
        self.assertEqual(copia.estado(self.datos)["error"], "")

    def test_guarda_las_ultimas_y_no_toca_lo_demas(self):
        copia.elegir(self.datos, str(self.disco))
        (self.disco / "foto.zip").write_bytes(b"mia")
        for _ in range(copia.GUARDAR + 3):
            self.hacer()
            self.t += 1
        self.assertEqual((copia.estado(self.datos)["cuantas"], (self.disco / "foto.zip").exists()), (copia.GUARDAR, True))

    def test_una_al_dia_y_sin_disco_no_protesta(self):
        self.assertIsNone(copia.si_toca(self.datos))
        copia.elegir(self.datos, str(self.disco))
        de_verdad = copia.hacer
        with mock.patch.object(copia, "hacer", lambda r, reloj: de_verdad(r, self.raiz, reloj)):
            self.assertTrue(copia.si_toca(self.datos, lambda: self.t))
            self.assertIsNone(copia.si_toca(self.datos, lambda: self.t + 60))
            self.disco.rename(self.runs / "desconectado")
            self.assertIsNone(copia.si_toca(self.datos, lambda: self.t + 90000))
        self.assertFalse(copia.estado(self.datos)["conectado"])
        with self.assertRaises(ValueError):
            self.hacer()

    def test_destinos_que_no_valen(self):
        with mock.patch.object(copia, "RAIZ", self.raiz):
            for malo in ("", None, "relativa", str(self.runs / "no-existe"), str(self.raiz), str(self.datos)):
                with self.assertRaises(ValueError, msg=repr(malo)):
                    copia.elegir(self.datos, malo)


class Servidor(t4.Base):
    def test_rutas(self):
        v = vigia.Vigia(self.runs)
        v.puertas = puertas.Puertas(self.runs, mirar=lambda: {"puertas": [], "cerradas": 1, "tailscale": None, "redes": []})
        for n, x in (("RUNS", self.runs), ("LOCK", self.runs / ".l"), ("_VIGIAS", {str(self.runs): v}), ("netwatch_vivo", lambda: False)):
            p = mock.patch.object(atalaya, n, x)
            p.start()
            self.addCleanup(p.stop)
        s = atalaya.ThreadingHTTPServer(("127.0.0.1", 0), atalaya.Handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)

        def pide(ruta, cuerpo=None):
            r = urllib.request.Request("http://127.0.0.1:%d%s" % (s.server_address[1], ruta), None if cuerpo is None else json.dumps(cuerpo).encode(), {"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(r, timeout=10) as f:
                    return f.status, json.load(f)
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, json.load(e)
        self.assertEqual(pide("/api/puertas")[0], 200)
        self.assertTrue(pide("/api/puertas/mirar", {})[1]["ok"])
        self.assertEqual(pide("/api/copia", {"destino": "no-vale"})[0], 400)
        self.assertEqual(pide("/api/copia/ahora", {})[0], 400)
        self.assertEqual(pide("/api/panel")[1]["copia"]["destino"], "")


if __name__ == "__main__":
    unittest.main()

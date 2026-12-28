"""Tanda 5: la pagina de verdad, abierta en Chrome sin ventana contra un servidor de prueba. Datos inventados."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import atalaya  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402

CHROME = next((c for c in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                           r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                           r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                           shutil.which("google-chrome") or "", shutil.which("chromium") or "") if c and os.path.exists(c)), None)
MALO = '<img src=x onerror=alert(1)>'


class Dom(HTMLParser):
    """Arbol minimo: suficiente para mirar textos, atributos y si algo esta oculto."""
    SUELTOS = {"meta", "link", "br", "img", "input"}

    def __init__(self, html):
        super().__init__()
        self.nodos, self.pila = [], []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        n = {"tag": tag, "at": dict(attrs), "txt": [], "padres": list(self.pila)}
        self.nodos.append(n)
        if tag not in self.SUELTOS:
            self.pila.append(n)

    def handle_startendtag(self, tag, attrs):
        self.nodos.append({"tag": tag, "at": dict(attrs), "txt": [], "padres": list(self.pila)})

    def handle_endtag(self, tag):
        while any(n["tag"] == tag for n in self.pila):
            if self.pila.pop()["tag"] == tag:
                break

    def handle_data(self, d):
        for n in self.pila:
            n["txt"].append(d)

    def id(self, i):
        return next(n for n in self.nodos if n["at"].get("id") == i)

    def texto(self, i):
        return re.sub(r"\s+", " ", "".join(self.id(i)["txt"])).strip()

    def oculto(self, i):
        n = self.id(i)
        return any("hidden" in x["at"] for x in n["padres"] + [n])

    def dentro(self, i, tag):
        p = self.id(i)
        return [n for n in self.nodos if n["tag"] == tag and any(x is p for x in n["padres"])]


def txt(n):
    return re.sub(r"\s+", " ", "".join(n["txt"])).strip()


@unittest.skipUnless(CHROME, "hace falta Chrome o Edge")
class Pagina(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.runs = Path(cls.tmp.name) / "runs"
        cls.runs.mkdir()
        b = t4.Base()
        b.runs = cls.runs
        for i in range(1, 5):
            b.pasada("2026-01-0%d" % i, [], rechazos=40)
        b.pasada("2026-01-06", [t4.destino("203.0.113.24", "local", "llama-server", 2_100_000, 18_400)])
        b.pasada("2026-01-07", [t4.destino("192.0.2.1", proc=MALO, sni=[MALO])],
                 [t4.det("rechazos", "warn", MALO)])
        ds = [t4.destino("192.0.2.%d" % i, proc="chrome", sale=5000 - i, entra=0, sni=["sitio%02d.example" % i]) for i in range(40)]
        ds += [t4.destino("192.0.2.99", "menor", "discord", 1500, 2_400_000)]
        b.pasada("2026-01-08", ds, [t4.det("rechazos", "warn", "99,0 por minuto; lo normal son 40,0 (5 dias)"),
                                    t4.det("procesos puente", "ok")], rechazos=99,
                 ports=[{"port": 81, "syn": 9, "refusals": 9}],
                 ficheros=["informe_ejecutivo_dia2026-01-08.pdf", "informe_ejecutivo_dia2026-01-08.md"])
        cls.parches = [mock.patch.object(atalaya, "RUNS", cls.runs), mock.patch.object(atalaya, "LOCK", cls.runs / ".run.lock"),
                       mock.patch.object(atalaya, "task_info", lambda *a, **k: {"exists": True, "next": "25/12/2026 14:14:36"})]
        for p in cls.parches:
            p.start()
        cls.srv = atalaya.ThreadingHTTPServer(("127.0.0.1", 0), atalaya.Handler)
        cls.url = "http://127.0.0.1:%d/" % cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.cache = {}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        for p in cls.parches:
            p.stop()
        cls.tmp.cleanup()

    def ver(self, ruta="", tam="1440,900", fresco=False):
        if fresco or (ruta, tam) not in self.cache:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as perfil:
                r = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-first-run", "--no-sandbox", "--user-data-dir=" + perfil,
                                    "--window-size=" + tam, "--virtual-time-budget=9000", "--dump-dom", self.url + ruta],
                                   capture_output=True, timeout=90)
            self.cache[(ruta, tam)] = Dom(r.stdout.decode("utf-8", "replace"))
        return self.cache[(ruta, tam)]

    # --- Hoy
    def test_portada(self):
        d = self.ver()
        self.assertEqual(d.texto("titulo"), "Nada sin explicar cruzó la frontera")
        self.assertEqual(d.texto("cuando"), "Captura del 8 de enero")
        self.assertEqual([d.oculto("v-" + v) for v in ("hoy", "frontera", "equipo", "historial")], [False, True, True, True])
        self.assertEqual(d.texto("aviso"), "Próxima captura: el 25 de diciembre, a una hora variable")
        self.assertTrue(d.oculto("error") and d.oculto("sin-datos"))
        self.assertEqual([txt(n) for n in d.dentro("cifras", "dd")], ["0", "41", "60 s"])

    def test_quien_cruzo(self):
        d = self.ver()
        filas = d.dentro("procesos", "a")
        self.assertEqual(filas[0]["at"]["aria-label"], "discord: salió 2 KB, entró 2,4 MB")
        self.assertEqual(filas[1]["at"]["aria-label"], "chrome: salió 199 KB, entró 0 B")
        self.assertIn("programa=chrome", filas[1]["at"]["href"])
        self.assertTrue(all("width" in i["at"].get("style", "") for i in d.dentro("procesos", "i")))

    def test_que_mirar(self):
        d = self.ver()
        self.assertIn("Más rechazos de lo normal", d.texto("mirar"))
        self.assertIn("#/equipo", d.dentro("mirar", "a")[0]["at"]["href"])
        self.assertEqual(d.texto("mas"), "Ver todas las comprobaciones")

    def test_grafica(self):
        d = self.ver()
        dias = [n for n in d.dentro("grafica", "a")]
        self.assertEqual([txt(n) for n in dias][-1], "998")                     # 99 rechazos, dia 8
        self.assertEqual(len(dias), 7)
        self.assertIn("alto", dias[-1]["at"]["class"])
        self.assertEqual(dias[-1]["at"].get("aria-current"), "true")
        self.assertIn("–5", d.texto("grafica"))                                 # el dia 5 no hubo captura
        self.assertIn("Normal: 40", d.texto("grafica"))

    def test_dia_ciego(self):
        d = self.ver("#/hoy?dia=2026-01-03")
        self.assertEqual(d.texto("titulo"), "Este día no se pudo mirar Internet")
        self.assertFalse(d.oculto("sin-datos"))
        self.assertTrue(d.oculto("con-datos"))
        self.assertIn("dia=2026-01-03", next(n for n in d.nodos if n["at"].get("data-vista") == "equipo")["at"]["href"])

    def test_alarma(self):
        d = self.ver("#/hoy?dia=2026-01-06")
        self.assertIn("alarma", d.id("titulo")["at"]["class"])
        self.assertIn("alarma", d.dentro("procesos", "a")[0]["at"]["class"])
        self.assertIn("alarma", d.dentro("mirar", "a")[0]["at"]["class"])

    # --- Frontera
    def test_paginas(self):
        d = self.ver("#/frontera")
        n = len(d.dentro("fr-filas", "tr"))
        self.assertTrue(8 <= n <= 16, n)
        self.assertEqual(d.texto("fr-rango"), "1 a %d de 41" % n)
        self.assertIn("disabled", d.id("fr-antes")["at"])
        self.assertNotIn("disabled", d.id("fr-despues")["at"])
        e = self.ver("#/frontera?pag=2")
        self.assertTrue(e.texto("fr-rango").startswith("%d a " % (n + 1)))
        self.assertNotIn("disabled", e.id("fr-antes")["at"])
        z = self.ver("#/frontera?pag=99")
        self.assertTrue(z.texto("fr-rango").endswith("a 41 de 41"))
        self.assertIn("disabled", z.id("fr-despues")["at"])

    def test_menos_filas_en_ventana_baja(self):
        alta, baja = (len(self.ver("#/frontera", t).dentro("fr-filas", "tr")) for t in ("1440,1100", "1440,800"))
        self.assertGreater(alta, baja)

    def test_filtros(self):
        d = self.ver("#/frontera?tipo=Poco%20volumen")
        self.assertEqual(d.texto("fr-rango"), "1 a 1 de 1")
        self.assertEqual([txt(n) for n in d.dentro("fr-filtros", "button") if n["at"]["aria-pressed"] == "true"], ["Poco volumen"])
        d = self.ver("#/frontera?programa=discord")
        self.assertEqual(d.texto("fr-rango"), "1 a 1 de 1")
        self.assertIn("Programa: discord", d.texto("fr-filtros"))
        self.assertEqual(self.ver("#/frontera").texto("fr-resumen"), "Captura del 8 de enero. 41 destinos: 1 de poco volumen, 40 de uso normal.")

    # --- Equipo e historial
    def test_equipo(self):
        d = self.ver("#/equipo")
        self.assertIn("Rechazos", d.texto("checks"))
        self.assertEqual([(txt(n), n["at"].get("class", "")) for n in d.dentro("checks", "strong")], [("Sin novedad", ""), ("Revisar", "aviso")])
        self.assertIn("81Apagado99", d.texto("puertos"))
        self.assertIn("Nada en esta captura.", d.texto("servicios"))

    def test_historial(self):
        d = self.ver("#/historial")
        self.assertIn("7 capturas guardadas desde el 1 de enero", d.texto("hi-resumen"))
        filas = [txt(n) for n in d.dentro("hi-filas", "tr")]
        self.assertEqual(filas[0], "8 de enero60 s99,041 destinosPDFTexto")
        self.assertIn("Sin datos", filas[-1])
        bajar = [n["at"]["href"] for n in d.dentro("hi-filas", "a") if "download" in n["at"]]
        self.assertEqual(bajar[0], "/download/2026-01-08/informe_ejecutivo_dia2026-01-08.pdf")

    # --- lo que no puede pasar
    def test_nombres_de_la_red_no_son_html(self):
        for v in ("hoy", "frontera", "equipo"):
            d = self.ver("#/%s?dia=2026-01-07" % v)
            self.assertEqual([n for n in d.nodos if n["tag"] == "img"], [], v)
            self.assertIn(MALO, "".join(d.id("v-" + v)["txt"]))

    def test_ruta_rara_va_a_hoy(self):
        self.assertFalse(self.ver("#/loquesea").oculto("v-hoy"))

    def test_capturando(self):
        lock = self.runs / ".run.lock"
        lock.write_text("x", encoding="utf-8")
        try:
            d = self.ver("", "1440,901", fresco=True)
        finally:
            lock.unlink()
        self.assertEqual(d.texto("capturar"), "Capturando")
        self.assertIn("disabled", d.id("capturar")["at"])
        self.assertIn("Vigilando", d.texto("aviso"))


class Codigo(unittest.TestCase):
    def test_app_js_sin_html_a_mano(self):
        js = (RAIZ / "web" / "app.js").read_text(encoding="utf-8")
        for malo in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "http://", "https://"):
            self.assertNotIn(malo, js.replace("http://www.w3.org/2000/svg", ""), malo)

    def test_pagina_sin_nada_en_linea(self):
        html = (RAIZ / "web" / "index.html").read_text(encoding="utf-8")
        self.assertNotRegex(html, r"<style|\sstyle=|\son\w+=|<script>|https?://")


class Estaticos(t4.t2.Servidor):
    def test_ficheros_propios(self):
        for ruta, tipo in (("/", "text/html"), ("/estilo.css", "text/css"), ("/app.js", "text/javascript"), ("/fuentes/plex-400.woff2", "font/woff2"),
                           ("/fuentes/plex-500.woff2", "font/woff2"), ("/fuentes/plex-600.woff2", "font/woff2")):
            r, d = self.pedir("GET", ruta)
            self.assertEqual(r.status, 200, ruta)
            self.assertTrue(r.getheader("Content-Type").startswith(tipo), ruta)
            self.assertTrue(d)
            self.assertEqual(r.getheader("Cache-Control"), "no-cache", ruta)
        for ruta in ("/fuentes/../atalaya.py", "/fuentes/otra.woff2", "/index.html.bak"):
            self.assertEqual(self.pedir("GET", ruta)[0].status, 404, ruta)

    def test_politica_sin_codigo_en_linea(self):
        csp = self.pedir("GET", "/")[0].getheader("Content-Security-Policy")
        self.assertNotIn("unsafe", csp)
        for x in ("script-src 'self'", "style-src 'self'", "font-src 'self'"):
            self.assertIn(x, csp)


if __name__ == "__main__":
    unittest.main()

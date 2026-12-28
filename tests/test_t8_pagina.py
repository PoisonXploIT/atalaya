"""Tanda 8: ayuda en todas las pantallas, borrar de verdad y la grafica nueva. Pulsa los botones en Chrome. Datos inventados."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import atalaya  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402
import test_t5_pagina as t5  # noqa: E402
import test_t7_servidor as t7  # noqa: E402

txt = t5.txt
# Un robot que pulsa por orden lo que se le pida en ?pulsa=selector|selector. Solo existe en la copia de prueba.
ROBOT = """
;(async function () {
  const pasos = new URLSearchParams(location.search).get("pulsa");
  if (!pasos) return;
  const espera = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };
  // Primero, que la pagina tenga ya sus datos: en un equipo lento se pulsaba antes de tiempo.
  for (let i = 0; i < 60 && !document.getElementById("version").textContent; i++) await espera(100);
  for (const p of pasos.split("|")) {
    let e = null;
    for (let i = 0; i < 60 && !e; i++) {
      await espera(100);
      e = Array.from(document.querySelectorAll(p.split("~")[0])).find(function (x) { return !x.disabled && x.getClientRects().length && (!p.split("~")[1] || x.textContent.trim().indexOf(p.split("~")[1]) === 0); });
    }
    if (!e) { document.body.setAttribute("data-robot", "no encuentra " + p); return; }
    e.click();
    await espera(400);
  }
  document.body.setAttribute("data-robot", "hecho");
})();
"""


@unittest.skipUnless(t5.CHROME, "hace falta Chrome o Edge")
class Pagina8(unittest.TestCase):
    ver = t5.Pagina.ver

    def setUp(self):
        t = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(t.cleanup)
        self.runs, web = Path(t.name) / "runs", Path(t.name) / "web"
        self.runs.mkdir()
        shutil.copytree(RAIZ / "web", web)
        with open(web / "app.js", "a", encoding="utf-8") as f:
            f.write(ROBOT)
        b = t4.Base()
        b.runs = self.runs
        for i in range(1, 5):
            b.pasada("2026-01-0%d" % i, [t4.destino("192.0.2.1")], rechazos=35, ports=t7.puertos(p5432=30, p8105=5))
        for i in range(5, 9):
            b.pasada("2026-01-0%d" % i, [t4.destino("192.0.2.1")], [t4.det("rechazos", "ok")], rechazos=85,
                     ports=t7.puertos(p8191=50, p5432=30, p8105=5))
        b.pasada("2026-01-08-manual_uno", [t4.destino("192.0.2.1")], rechazos=85, ports=t7.puertos(p8191=50, p5432=30, p8105=5))
        b.pasada("2026-01-08-manual_dos", None)
        self.preguntas = []

        def explicar(p):
            self.preguntas.append(p)
            return 200, {"ok": True, "texto": "Todo bien. " + t5.MALO, "modelo": "qwen", "segundos": 11.2}
        for p in (mock.patch.object(atalaya, "RUNS", self.runs), mock.patch.object(atalaya, "LOCK", self.runs / ".run.lock"),
                  mock.patch.object(atalaya, "WEB", web), mock.patch.object(atalaya, "explicar", explicar),
                  mock.patch.object(atalaya, "task_info", lambda *a, **k: {"exists": True, "next": "25/12/2026 14:14:36"})):
            p.start()
            self.addCleanup(p.stop)
        self.srv = atalaya.ThreadingHTTPServer(("127.0.0.1", 0), atalaya.Handler)
        self.url = "http://127.0.0.1:%d/" % self.srv.server_address[1]
        t5.threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.cache = {}

    def pulsar(self, pasos, ruta):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as perfil:
            r = subprocess.run([t5.CHROME, "--headless=new", "--disable-gpu", "--no-first-run", "--no-sandbox", "--user-data-dir=" + perfil,
                                "--window-size=1440,900", "--virtual-time-budget=20000", "--dump-dom",
                                self.url + "?pulsa=" + quote("|".join(pasos), safe="") + ruta], capture_output=True, timeout=120)
        d = t5.Dom(r.stdout.decode("utf-8", "replace"))
        cuerpo = next(n for n in d.nodos if n["tag"] == "body")
        self.assertEqual(cuerpo["at"].get("data-robot"), "hecho")
        return d

    def carpetas(self):
        return sorted(p.name for p in self.runs.iterdir() if p.is_dir() and p.name[0] == "2")

    # --- Ayuda
    def test_ayuda_en_cada_pantalla(self):
        for vista, titulo in (("hoy", "Hoy"), ("frontera", "Frontera"), ("equipo", "Equipo"), ("historial", "Historial")):
            with self.subTest(vista):
                d = self.pulsar(["#preguntar", "#ay-sugeridas button"], "#/%s?dia=2026-01-07" % vista)
                self.assertIn("open", d.id("ayuda")["at"])
                self.assertEqual(d.texto("ay-titulo"), "Ayuda: " + titulo)
                self.assertEqual([n["at"]["data-ayuda"] for n in d.dentro("ayuda", "dl") if "hidden" not in n["at"]], [vista])
                self.assertEqual(len(d.dentro("ay-sugeridas", "button")), 2)
                p = self.preguntas[-1]
                self.assertEqual((p["vista"], p["dia"]), (vista, "2026-01-07"))
                self.assertEqual(p["pregunta"], txt(d.dentro("ay-sugeridas", "button")[0]))
                self.assertIn(p["pregunta"], d.texto("ay-respuesta"))
                self.assertIn(t5.MALO, d.texto("ay-respuesta"))            # sale como texto, no como imagen
                self.assertEqual(d.dentro("ay-respuesta", "img"), [])
                self.assertEqual(d.texto("ay-pie"), "Lo escribe qwen en tu equipo y puede equivocarse. Tardó 11,2 s.")
                self.assertNotIn("disabled", d.id("ay-enviar")["at"])

    def test_preguntar_por_algo_concreto(self):
        for ruta, donde, trozo in (("#/hoy", "#ri-partes .pregunta", "MongoDB de Splunk (puerto 8191)"), ("#/frontera", "#fr-filas .pregunta", "¿Qué es "),
                                   ("#/equipo?dia=2026-01-08", "#checks .pregunta", "¿Qué significa «")):
            with self.subTest(ruta):
                d = self.pulsar([donde], ruta)
                self.assertIn("open", d.id("ayuda")["at"])
                self.assertIn(trozo, self.preguntas[-1]["pregunta"])

    def test_si_el_modelo_no_esta_se_dice(self):
        with mock.patch.object(atalaya, "explicar", lambda p: (200, {"ok": False, "reason": "El modelo local no responde."})):
            d = self.pulsar(["#preguntar", "#ay-sugeridas button"], "#/hoy")
        self.assertTrue(d.texto("ay-respuesta").endswith("El modelo local no responde."))
        self.assertEqual(d.texto("ay-pie"), "")

    # --- Borrar
    def test_borrar_y_deshacer(self):
        antes = self.carpetas()
        d = self.pulsar(["#hi-elegir button~Pruebas", "#borrar"], "#/historial")
        self.assertIn("¿Borrar 2 capturas?", d.texto("ventana"))
        self.assertNotIn("normal en tu equipo", d.texto("ventana"))        # las pruebas no cuentan para lo normal
        self.assertEqual(self.carpetas(), antes)                           # sin confirmar no se toca nada
        d = self.pulsar(["#hi-elegir button~Pruebas", "#borrar", "#ven-aceptar"], "#/historial")
        self.assertEqual(self.carpetas(), antes[:-2])
        self.assertIn("2 capturas en la papelera", d.texto("ventana"))
        self.assertEqual(d.texto("papelera"), "Papelera (2)")
        self.assertFalse(d.oculto("papelera"))
        self.assertEqual(len(d.dentro("hi-filas", "tr")), 8)
        self.pulsar(["#papelera", "#ven-aceptar"], "#/historial")
        self.assertEqual(self.carpetas(), antes)

    def test_avisa_si_quedan_pocas_diarias(self):
        d = self.pulsar(["#hi-filas tr:nth-child(4) input", "#borrar"], "#/historial")
        self.assertIn("¿Borrar 1 captura?", d.texto("ventana"))
        self.assertNotIn("Quedar", d.texto("ventana"))                     # quedan 7
        d = self.pulsar(["#hi-todas", "#borrar"], "#/historial")
        self.assertIn("Quedarían 0 capturas diarias.", d.texto("ventana"))

    def test_vaciar_pide_confirmacion(self):
        self.pulsar(["#hi-elegir button~Sin datos", "#borrar", "#ven-aceptar"], "#/historial")
        self.assertEqual(len(list((self.runs / "_papelera").iterdir())), 1)
        d = self.pulsar(["#papelera", "#ventana button~Vaciar para siempre"], "#/historial")
        self.assertIn("No se pueden recuperar.", d.texto("ventana"))
        self.assertEqual(len(list((self.runs / "_papelera").iterdir())), 1)
        d = self.pulsar(["#papelera", "#ventana button~Vaciar para siempre", "#ven-aceptar"], "#/historial")
        self.assertEqual(list((self.runs / "_papelera").iterdir()), [])
        self.assertTrue(d.oculto("papelera"))

    # --- Grafica
    def test_grafica_por_servicio(self):
        d = self.ver("#/hoy?dia=2026-01-08")
        dias = d.dentro("grafica", "a")
        self.assertEqual(len(dias), 8)

        def trozos(n):
            return {x["at"]["class"]: float(re.search(r"height: ?([\d.]+)%", x["at"]["style"]).group(1)) for x in d.nodos if x["tag"] == "i" and n in x["padres"]}
        hoy, viejo = trozos(dias[-1]), trozos(dias[0])
        self.assertEqual((sorted(hoy), sorted(viejo)), (["s1", "s2", "s3"], ["s1", "s3"]))
        self.assertAlmostEqual(hoy["s1"] / hoy["s2"], 30 / 50, delta=0.02)     # PostgreSQL de Splunk suma mas en la ventana: tono 1
        self.assertAlmostEqual(hoy["s2"] / hoy["s3"], 10, delta=0.3)
        self.assertIn("MongoDB de Splunk 50", dias[-1]["at"]["title"])
        self.assertIn("Avisa: 70", d.texto("grafica"))
        self.assertIn("Normal: 35", d.texto("grafica"))
        self.assertEqual(d.texto("ri-frase"), "85 por minuto: más del doble de lo normal (35). MongoDB de Splunk falla desde el 5 de enero; antes no.")

    def test_quien_no_contesta(self):
        d = self.ver("#/hoy?dia=2026-01-08")
        self.assertEqual(d.texto("ri-titulo"), "Quién no contesta el 8 de enero")
        self.assertEqual([txt(n) for n in d.dentro("ri-partes", "li")],
                         ["MongoDB de Splunk50Nuevo: desde el 5 de enero", "PostgreSQL de Splunk30Como siempre", "Puerto 81055Como siempre"])
        self.assertEqual([n["at"]["class"] for n in d.dentro("ri-partes", "i")], ["s2", "s1", "s3"])

    def test_no_quedan_restos(self):
        js = (RAIZ / "web" / "app.js").read_text(encoding="utf-8")
        for viejo in ("limpiarCapturas", "async function leer(", "/api/verdict", "/api/maintain", "leyenda", "innerHTML"):
            self.assertNotIn(viejo, js)


if __name__ == "__main__":
    unittest.main()

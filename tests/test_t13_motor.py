"""Tanda 13: si se cambia de modelo local, la ayuda lo encuentra sola. Motores de mentira."""
import json
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import atalaya  # noqa: E402
import panel  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402


class Motor(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, x):
        b = json.dumps(x).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self.server.miradas += 1
        time.sleep(self.server.tarda)
        self._json({"data": [{"id": self.server.nombre}] if self.server.nombre else []})

    def do_POST(self):
        if self.server.roto:
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.server.pedido = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self._json({"model": self.server.nombre, "choices": [{"message": {"content": self.server.texto}}]})


class Buscar(t4.Base):
    def setUp(self):
        super().setUp()
        self.motores = []
        for p in (mock.patch.object(atalaya, "LLM_FIJO", ""), mock.patch.object(atalaya, "LLM_URL", "http://127.0.0.1:1/v1"),
                  mock.patch.object(atalaya, "LLM_PUERTOS", (1,)), mock.patch.object(atalaya, "RUNS", self.runs)):
            p.start()
            self.addCleanup(p.stop)

    def motor(self, nombre, tarda=0.0, texto="Hola."):
        s = ThreadingHTTPServer(("127.0.0.1", 0), Motor)
        s.nombre, s.tarda, s.texto, s.miradas, s.pedido, s.roto = nombre, tarda, texto, 0, None, False
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.motores.append(s)
        return s

    def puertos(self, *extra):
        atalaya.LLM_PUERTOS = tuple(extra) + tuple(s.server_address[1] for s in self.motores)

    def test_los_puertos_de_siempre(self):
        texto = (RAIZ / "atalaya.py").read_text(encoding="utf-8")
        self.assertIn("LLM_PUERTOS = (8080, 8094, 8087, 8081, 8099, 8104, 8105, 11434, 1234)", texto)

    def test_encuentra_el_que_esta_encendido(self):
        self.motor("")                      # contesta, pero sin modelos: no vale
        b = self.motor("qwen4")
        self.puertos(1)
        e = atalaya.llm_state()
        self.assertEqual((e["available"], e["model"]), (True, "qwen4"))
        self.assertEqual(atalaya.LLM_URL, "http://127.0.0.1:%d/v1" % b.server_address[1])

    def test_el_orden_manda_y_el_ultimo_se_recuerda(self):
        a, b = self.motor("uno", tarda=0.3), self.motor("dos")
        self.puertos()
        self.assertEqual(atalaya.llm_state()["model"], "uno")
        antes = b.miradas
        self.assertEqual(atalaya.llm_state()["model"], "uno")
        self.assertEqual(b.miradas, antes)          # ya sabe cual es: no molesta a los demas
        a.nombre = ""                               # se apaga y se enciende el otro
        self.assertEqual(atalaya.llm_state()["model"], "dos")

    def test_todos_a_la_vez(self):
        for i in range(5):
            self.motor("" if i < 4 else "ultimo", tarda=0.5)
        self.puertos()
        t = time.time()
        self.assertEqual(atalaya.llm_state()["model"], "ultimo")
        self.assertLess(time.time() - t, 1.8)

    def test_ninguno(self):
        self.puertos(1)
        self.assertFalse(atalaya.llm_state()["available"])
        self.pasada("2026-01-05", [t4.destino("192.0.2.1")])
        c, r = atalaya.explicar({"vista": "hoy"})
        self.assertEqual((c, r["reason"]), (200, "No hay ningún modelo local encendido: arranca Strata y vuelve a preguntar."))

    def test_si_se_fija_uno_no_se_busca(self):
        b = self.motor("otro")
        self.puertos()
        with mock.patch.object(atalaya, "LLM_FIJO", "http://127.0.0.1:1/v1"):
            self.assertFalse(atalaya.llm_state()["available"])
        self.assertEqual(b.miradas, 0)

    def test_pregunta_al_que_encuentra_y_sin_razonamientos(self):
        b = self.motor("qwen4", texto="<think>a ver\nqué digo</think>\n\nTodo bien.")
        self.puertos(1)
        self.pasada("2026-01-05", [t4.destino("192.0.2.1")])
        c, r = atalaya.explicar({"vista": "hoy", "pregunta": "¿Qué tal?"})
        self.assertEqual((c, r["ok"], r["texto"], r["modelo"]), (200, True, "Todo bien.", "qwen4"))
        self.assertEqual(b.pedido["chat_template_kwargs"], {"enable_thinking": False})
        b.texto = "<think>me quedo a medias"
        self.assertEqual(atalaya.explicar({"vista": "hoy"})[1]["reason"], "El modelo respondió vacío; prueba con otra pregunta.")
        b.texto = "sobra</think>Vale."
        self.assertEqual(atalaya.explicar({"vista": "hoy"})[1]["texto"], "Vale.")

    def test_relevo_si_el_primero_falla(self):
        a, b = self.motor("uno"), self.motor("dos", texto="Contesto yo.")
        a.roto = True
        self.puertos()
        self.pasada("2026-01-05", [t4.destino("192.0.2.1")])
        r = atalaya.explicar({"vista": "hoy"})[1]
        self.assertEqual((r["ok"], r["texto"], r["modelo"], b.pedido["model"]), (True, "Contesto yo.", "dos", "dos"))
        b.roto = True                               # fallan los dos: se dice y no se queda dando vueltas
        r = atalaya.explicar({"vista": "hoy"})[1]
        self.assertFalse(r["ok"])
        self.assertTrue(r["reason"].startswith("El modelo local dio un error"))
        a.roto = b.roto = False
        self.assertTrue(atalaya.explicar({"vista": "hoy"})[1]["ok"])      # y el candado quedo suelto

    def test_los_motores_tienen_nombre(self):
        self.assertEqual((panel._nombre_puerto(8087), panel._nombre_puerto(8094)), ("Motor de IA (8087)", "Motor de IA (8094)"))


if __name__ == "__main__":
    unittest.main()

"""Tanda 2: panel seguro y veraz. Levanta el servidor en un puerto libre con pasadas inventadas."""
import http.client
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import analyze_watch as aw  # noqa: E402
import atalaya  # noqa: E402
import retention  # noqa: E402

DIA = "2026-01-02"


def pasada(runs, dia, border):
    d = runs / dia
    d.mkdir()
    (d / "metrics.json").write_text(json.dumps({
        "day": dia, "window_s": 90, "frames": len(dia), "bytes": 1000, "scope": "loopback+external",
        "tcp": {"syn": 10, "synack": 8, "refusals": 2}, "fingerprint": dia}), encoding="utf-8")
    if border is not None:
        (d / "border.json").write_text(json.dumps(border), encoding="utf-8")


class Servidor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.runs = Path(tmp.name) / "runs"
        self.runs.mkdir()
        self.popen = mock.Mock()
        self.oculto = mock.Mock(return_value=mock.Mock(stdout=b"hecho", returncode=0))
        for p in (mock.patch.object(atalaya, "RUNS", self.runs),
                  mock.patch.object(atalaya, "LOCK", self.runs / ".run.lock"),
                  mock.patch.object(atalaya, "task_info", lambda *a, **k: {"exists": False}),
                  mock.patch.object(atalaya, "run_hidden", self.oculto),
                  mock.patch.object(atalaya, "verdict", lambda d: {"ok": True, "dir": d.name}),
                  mock.patch.object(atalaya.subprocess, "Popen", self.popen)):
            p.start()
            self.addCleanup(p.stop)
        self.srv = atalaya.ThreadingHTTPServer(("127.0.0.1", 0), atalaya.Handler)
        self.puerto = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def pedir(self, metodo, ruta, cuerpo=None, **cab):
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        cabeceras = {k.replace("_", "-"): v for k, v in cab.items()}
        c.request(metodo, ruta, body=cuerpo, headers=cabeceras)
        r = c.getresponse()
        datos = r.read()
        c.close()
        return r, datos

    def post(self, ruta, obj, **cab):
        cab.setdefault("Content_Type", "application/json")
        return self.pedir("POST", ruta, json.dumps(obj), **cab)

    # --- quien puede llamar
    def test_host_ajeno_rechazado(self):
        self.assertEqual(self.pedir("GET", "/api/summary", Host="malo.example")[0].status, 403)
        self.assertEqual(self.post("/api/run", {}, Host="malo.example")[0].status, 403)
        self.popen.assert_not_called()

    def test_hosts_propios_valen(self):
        for h in ("127.0.0.1:%d", "localhost:%d", "[::1]:%d"):
            self.assertEqual(self.pedir("GET", "/api/summary", Host=h % self.puerto)[0].status, 200, h)

    def test_origen_ajeno_no_lanza_nada(self):
        for o in ("https://malo.example", "null", "http://127.0.0.1:1"):
            for ruta in ("/api/run", "/api/maintain", "/api/verdict"):
                self.assertEqual(self.post(ruta, {}, Origin=o)[0].status, 403, (o, ruta))
        self.popen.assert_not_called()
        self.oculto.assert_not_called()

    def test_post_solo_json(self):
        """Un formulario de otra web puede mandar text/plain sin permiso previo."""
        self.assertEqual(self.post("/api/run", {}, Content_Type="text/plain")[0].status, 415)
        self.popen.assert_not_called()

    def test_el_panel_si_puede(self):
        r, d = self.post("/api/run", {}, Origin="http://127.0.0.1:%d" % self.puerto,
                         Content_Type="application/json; charset=utf-8")
        self.assertEqual(r.status, 200)
        self.assertTrue(json.loads(d)["started"])
        self.popen.assert_called_once()

    # --- nombres de pasada
    def test_dia_con_ruta_rechazado(self):
        for dia in ("2026-01-02/../../fuera", "2026-01-02\\..\\fuera", "2026-01-02 -Seconds 9",
                    "2026-01-02\n", "2026-01-02.."):
            r, d = self.post("/api/run", {"day": dia})
            self.assertFalse(json.loads(d).get("started"), dia)
        self.popen.assert_not_called()

    def test_dia_con_sufijo_vale(self):
        r, d = self.post("/api/run", {"day": "2026-01-02-manual"})
        self.assertTrue(json.loads(d)["started"])

    def test_verdict_no_sale_de_runs(self):
        (self.runs.parent / "fuera").mkdir()
        pasada(self.runs, DIA, None)
        r, d = self.post("/api/verdict", {"day": DIA + "/../../fuera"})
        self.assertNotEqual(json.loads(d).get("dir"), "fuera")
        self.assertIn(r.status, (400, 404))

    # --- cabeceras
    def test_cabeceras_de_seguridad(self):
        for ruta in ("/", "/api/summary"):
            r, _ = self.pedir("GET", ruta)
            self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff", ruta)
            csp = r.getheader("Content-Security-Policy") or ""
            for trozo in ("default-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"):
                self.assertIn(trozo, csp, ruta)

    # --- lo que cuenta el resumen
    def test_estado_de_la_frontera(self):
        pasada(self.runs, "2026-01-01", None)
        pasada(self.runs, "2026-01-02", {"packets": 0, "destinations": []})
        pasada(self.runs, "2026-01-03", {
            "packets": 9, "flags": [], "destinations": [{"ip": "192.0.2.1"}],
            "policy": {"alerts": [{"severity": "alta"}, {"severity": "media"}, {"severity": "media"}]}})
        _, d = self.pedir("GET", "/api/summary")
        b = {r["dir"]: r["border"] for r in json.loads(d)["runs"]}
        self.assertEqual(b["2026-01-01"]["estado"], "sin_captura")
        self.assertEqual(b["2026-01-02"]["estado"], "ciega")
        self.assertEqual(b["2026-01-03"]["estado"], "ok")
        self.assertEqual(b["2026-01-03"]["alertas"], {"alta": 1, "media": 2})


class Motor(unittest.TestCase):
    def puente(self, nombre, puerto):
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "s.csv")
            with open(f, "w", encoding="utf-8") as fh:
                fh.write("ts,proto,local_addr,local_port,remote_addr,remote_port,state,pid\n"
                         "0,tcp,127.0.0.1,1,127.0.0.1,8080,ESTABLISHED,10\n"
                         "0,tcp,192.168.1.5,2,8.8.8.8,%d,ESTABLISHED,10\n" % puerto)
            m = {"public_destinations": [], "scope": "loopback", "ports": [], "services": [], "flows": [],
                 "http": {"401_403": 0}, "tcp": {"refusals": 0, "zerowindow": 0, "windowfull": 0},
                 "ipv6_fallback": {"seconds_lost": 0, "slow_cycles": 0, "cycles": 0, "by_port": {}}}
            det = aw.detect(m, None, {"available": False}, {10: {"name": nombre}}, f)
        return next(d for d in det if d["name"] == "procesos puente")

    def test_notificaciones_de_google_en_navegador_no_son_alta(self):
        for p in (5228, 5229, 5230):
            d = self.puente("chrome.exe", p)
            self.assertEqual((d["status"], d["findings"][0]["severity"]), ("ok", "baja"))

    def test_ese_puerto_en_otro_proceso_si_es_alta(self):
        self.assertEqual(self.puente("python.exe", 5228)["status"], "alert")

    def test_otro_puerto_raro_en_navegador_sigue_siendo_alta(self):
        self.assertEqual(self.puente("chrome.exe", 4444)["status"], "alert")

    def test_el_log_del_censo_se_limpia(self):
        self.assertIn("collect_run.log", retention.CRUDO)


if __name__ == "__main__":
    unittest.main()

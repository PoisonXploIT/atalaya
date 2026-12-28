"""Tanda 25: el instalador. Todo en carpetas temporales; no crea accesos, tareas ni registro."""
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))


def carga(nombre):
    s = importlib.util.spec_from_file_location("inst_" + nombre, RAIZ / "instalador" / (nombre + ".py"))
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


construir, instalar = carga("construir"), carga("instalar")


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(t.cleanup)
        self.t = Path(t.name).resolve()
        for n, datos in construir.ficheros().items():
            f = self.t / "dentro" / n
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(datos)
        self.d, self.hechos = self.t / "mi atalaya", []
        for n, v in (("APP", self.t / "dentro" / "app"), ("AQUI", self.t / "dentro" / "instalador"), ("en_marcha", lambda: None), ("de_la_tarea", lambda: ""),
                     ("accesos", lambda d, e: self.hechos.append("accesos")), ("programar", lambda d: self.hechos.append("tarea")), ("parar", lambda d: self.hechos.append("parar")),
                     ("abrir", lambda d: self.hechos.append("abrir") or True), ("quitar_accesos", lambda d: None), ("desprogramar", lambda d: None)):
            p = mock.patch.object(instalar, n, v)
            p.start()
            self.addCleanup(p.stop)

    def poner(self, **o):
        return instalar.instalar(dict({"destino": str(self.d)}, **o))


class Instalar(Base):
    def test_lleva_todo_lo_que_hace_falta(self):
        dentro = set(construir.ficheros())
        for f in RAIZ.glob("*.py"):
            self.assertIn("app/" + f.name, dentro)
        for f in ("app/web/app.js", "app/web/fuentes/plex-400.woff2", "app/assets/atalaya.svg", "app/run_daily.ps1", "app/Atalaya.vbs", "instalador/web/index.html"):
            self.assertIn(f, dentro)
        self.assertFalse([f for f in dentro if "runs" in f or "tests" in f or "pycache" in f])

    def test_instala_y_quita_sin_dejar_nada_ni_tocar_los_datos(self):
        self.assertEqual(self.poner(), [])
        self.assertEqual(self.hechos, ["accesos", "tarea", "abrir"])
        self.assertTrue((self.d / "atalaya.py").exists() and (self.d / "instalador" / "instalar.py").exists())
        self.assertEqual(instalar.version(self.d), instalar.version(instalar.APP))
        (self.d / "runs" / "dato.txt").write_text("mio", encoding="utf-8")
        (self.d / "nota mia.txt").write_text("mia", encoding="utf-8")
        instalar.quitar(self.d)
        self.assertEqual(sorted(x.relative_to(self.d).as_posix() for x in self.d.rglob("*") if x.is_file()), ["nota mia.txt", "runs/dato.txt"])

    def test_quitar_con_datos(self):
        self.poner()
        instalar.quitar(self.d, True)
        self.assertFalse(self.d.exists())

    def test_actualizar_conserva_datos_y_quita_lo_viejo(self):
        self.poner()
        (self.d / "runs" / "dato.txt").write_text("mio", encoding="utf-8")
        (self.d / "antiguo.py").write_text("", encoding="utf-8")
        m = json.loads((self.d / instalar.MARCA).read_text(encoding="utf-8"))
        m["ficheros"] += ["antiguo.py", "../fuera.txt"]
        (self.d / instalar.MARCA).write_text(json.dumps(m), encoding="utf-8")
        (self.t / "fuera.txt").write_text("no tocar", encoding="utf-8")
        self.hechos.clear()
        self.poner()
        self.assertEqual(self.hechos[0], "parar")
        self.assertEqual(((self.d / "runs" / "dato.txt").read_text(encoding="utf-8"), (self.d / "antiguo.py").exists(), (self.t / "fuera.txt").exists()), ("mio", False, True))
        self.assertTrue((self.d / "runs" / "_anterior" / "atalaya.py").exists())

    def test_copia_y_recuperacion(self):
        (self.t / "usb").mkdir()
        self.poner(copia=str(self.t / "usb"))
        (self.d / "runs" / "2026-01-01").mkdir()
        (self.d / "runs" / "2026-01-01" / "metrics.json").write_text("{}", encoding="utf-8")
        instalar._de(self.d, "import copia,pathlib as p;copia.hacer(p.Path(sys.argv[1])/'runs')")
        z = next((self.t / "usb").glob("*.zip"))
        nueva = self.t / "nueva"
        self.poner(destino=str(nueva), recuperar=str(z))
        self.assertTrue((nueva / "runs" / "2026-01-01" / "metrics.json").exists())
        with self.assertRaises(ValueError):
            self.poner(recuperar=str(z))

    def test_carpetas_que_no_valen(self):
        otra = self.t / "documentos"
        otra.mkdir()
        (otra / "a.txt").write_text("a", encoding="utf-8")
        for malo in ("relativa", "", str(otra), str(otra / "a.txt")):
            with self.assertRaises(ValueError, msg=malo):
                instalar.mirar_destino(malo)
        self.assertEqual((otra / "a.txt").read_text(encoding="utf-8"), "a")
        with self.assertRaises(ValueError):
            self.poner(copia=str(self.t / "no-existe"))
        self.assertFalse(self.d.exists(), "si algo no vale, no se deja nada a medias")

    def test_no_cambia_la_tarea_de_otra(self):
        with mock.patch.object(instalar, "de_la_tarea", lambda: str(self.t / "otra")):
            avisos = self.poner()
        self.assertNotIn("tarea", self.hechos)
        self.assertIn("otra Atalaya", avisos[0])

    def test_un_acceso_que_falla_no_para(self):
        def falla(*a):
            raise OSError("sin escritorio")
        with mock.patch.object(instalar, "accesos", falla):
            self.assertIn("sin escritorio", self.poner()[0])
        self.assertIn("abrir", self.hechos)


class Asistente(Base):
    def setUp(self):
        super().setUp()
        self.a = instalar.Asistente("instalar", self.d)
        import threading
        threading.Thread(target=self.a.servidor.serve_forever, daemon=True).start()
        self.addCleanup(self.a.servidor.server_close)
        self.addCleanup(self.a.servidor.shutdown)
        self.u = "http://127.0.0.1:%d" % self.a.servidor.server_address[1]

    def pide(self, ruta, cuerpo=None, **cab):
        cab = {k.replace("_", "-"): v for k, v in dict({"X_Llave": self.a.llave}, **cab).items()}
        r = urllib.request.Request(self.u + ruta, None if cuerpo is None else json.dumps(cuerpo).encode(), cab)
        try:
            with urllib.request.urlopen(r, timeout=20) as f:
                return f.status, f.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read()

    def test_solo_obedece_a_su_pagina(self):
        self.assertEqual(self.pide("/api/instalar", {}, X_Llave="otra")[0], 403)
        self.assertEqual(self.pide("/api/instalar", {}, Origin="https://ajeno.example")[0], 403)
        self.assertEqual(self.pide("/", Host="ajeno.example")[0], 403)
        for ruta in ("/instalar.py", "/../instalar.py", "/web/index.html"):
            self.assertEqual(self.pide(ruta)[0], 404)
        self.assertEqual(self.hechos, [])

    def test_de_punta_a_punta(self):
        for ruta in ("/", "/asistente.css", "/asistente.js", "/logo.svg", "/plex-400.woff2"):
            self.assertEqual(self.pide(ruta)[0], 200, ruta)
        self.assertEqual(json.loads(self.pide("/api/equipo", {})[1])["nueva"], instalar.version(instalar.APP))
        self.assertEqual(self.pide("/api/instalar", {"destino": "mal"})[0], 400)
        self.assertEqual(self.pide("/api/instalar", {"destino": str(self.d), "arranque": False})[0], 200)
        for _ in range(100):
            e = json.loads(self.pide("/api/estado", {})[1])
            if e["fin"]:
                break
            time.sleep(0.1)
        self.assertEqual((e["error"], e["avisos"], e["pasos"][-1]), ("", [], "Abriendo Atalaya"))


@unittest.skipIf(os.name == "nt", "el .run es de Linux")
class EnLinux(unittest.TestCase):
    def test_el_run_se_abre_y_nota_si_esta_roto(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.run"
            bueno = construir.linux(construir.ficheros())
            f.write_bytes(bueno)
            self.assertIn("Instala Atalaya", subprocess.run(["sh", str(f), "--help"], capture_output=True, text=True).stdout)
            f.write_bytes(bueno[:-1000])
            r = subprocess.run(["sh", str(f), "--help"], capture_output=True, text=True)
            self.assertEqual((r.returncode, "danado" in r.stderr), (1, True))


if __name__ == "__main__":
    unittest.main()

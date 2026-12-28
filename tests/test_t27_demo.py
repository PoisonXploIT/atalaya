"""La demostracion se sostiene sola y no toca los datos de verdad."""
import json
import subprocess
import sys
import unittest
import urllib.request
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent


class Demo(unittest.TestCase):
    def test_arranca_y_ensena_datos_inventados(self):
        antes = (RAIZ / "runs").exists()
        p = subprocess.Popen([sys.executable, "-B", str(RAIZ / "demo.py"), "--sin-navegador", "--port", "0"], cwd=str(RAIZ), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=dict(__import__("os").environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8"))
        try:
            url = p.stdout.readline().decode("utf-8", "replace").split("en ")[1].split()[0]

            def pide(ruta):
                with urllib.request.urlopen(url + ruta, timeout=20) as r:
                    return json.load(r)
            d = pide("api/panel")
            self.assertEqual((len(d["dias"]), d["dia"]["estado"]), (14, "revisar"))
            self.assertTrue(pide("api/vigilancia")["vivo"])
            self.assertEqual(len(pide("api/puertas")["puertas"]), 6)
        finally:
            p.terminate()
            p.wait(10)
            p.stdout.close()
        self.assertEqual((RAIZ / "runs").exists(), antes)


if __name__ == "__main__":
    unittest.main()

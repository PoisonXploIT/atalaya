"""Correcciones de la revision de la tanda 4. Datos inventados."""
import subprocess
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import panel  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402


class Correcciones(t4.Base):
    def test_un_dia_ciego_no_dice_cero_destinos(self):
        v = self.pasada("2026-01-05", [], ventana=89.8)
        self.assertEqual(v["cifras"], [{"valor": "Sin datos", "que": "de Internet"}, {"valor": "90 s", "que": "vigilados"}])
        self.assertEqual(v["mirar"][0]["por"], "La captura de Internet no grabó ni una trama.")
        v = self.pasada("2026-01-06", None)
        self.assertEqual(v["mirar"][0]["por"], "Esta pasada no incluyó captura de Internet.")

    def test_segundos_redondeados(self):
        v = self.pasada("2026-01-05", [t4.destino("192.0.2.1", proc="a")], ventana=89.8)
        self.assertEqual(v["cifras"][2]["valor"], "90 s")
        self.assertTrue(v["texto"].startswith("En los 90 s vigilados"))
        self.assertEqual(panel.dias(self.runs)[0]["ventana_s"], 90)

    def test_sin_explicar_cuenta_todos_los_destinos(self):
        ds = [t4.destino("192.0.2.%d" % i, proc="a") for i in range(5)] + [t4.destino("192.0.2.9", "revisar", "a", sale=2500)]
        v = self.pasada("2026-01-05", ds)
        self.assertIn("hubo 6 destinos", v["texto"])
        self.assertEqual((v["mirar"][0]["que"], v["mirar"][0]["por"]),
                         ("Hay un destino sin explicar", "El de más tráfico: 192.0.2.9, con 2,5 KB enviados."))

    def test_sin_temporales_en_git(self):
        r = subprocess.run(["git", "ls-files"], cwd=RAIZ, capture_output=True, text=True)
        self.assertEqual([f for f in r.stdout.split() if "tmp" in f.lower() or "patch" in f.lower()], [])


if __name__ == "__main__":
    unittest.main()

"""Remate de la 2.0: lo que se vio al usarla en vivo."""
import sys
import unittest
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import atalaya  # noqa: E402
import panel  # noqa: E402
import test_t2_panel as t2  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402


class Iconos(t2.Servidor):
    def test_iconos(self):
        for ruta, tipo in (("/favicon.svg", "image/svg+xml"), ("/icon.svg", "image/svg+xml"),
                           ("/favicon.ico", "image/x-icon"), ("/apple-touch-icon.png", "image/png")):
            r, d = self.pedir("GET", ruta)
            self.assertEqual((r.status, r.getheader("Content-Type")), (200, tipo), ruta)
            self.assertTrue(d)


class Historial(t4.Base):
    def test_solo_carpetas_de_pasadas(self):
        self.pasada("2026-01-05", None)
        self.pasada("_test_tsv", None)
        self.pasada("state-2026-01-05", None)
        self.assertEqual([d["dir"] for d in panel.dias(self.runs)], ["2026-01-05"])

    def test_nota_de_denegados_en_claro(self):
        v = self.pasada("2026-01-05", [t4.destino("192.0.2.1")], [t4.det(
            "abuso en localhost", "no_evaluable", "solo 1 dias con la columna Info leida: hacen falta 3 para saber lo normal")])
        self.assertEqual(v["comprobaciones"][0]["por"], "Faltan días para comparar: hay 1 de 3.")


class Tarea(unittest.TestCase):
    def proxima(self, linea):
        salida = ("Carpeta: \\\r\nNombre de host: PC\r\n%s\r\nEstado: Listo\r\n" % linea).encode("cp850")
        with mock.patch.object(atalaya, "run_hidden", return_value=mock.Mock(stdout=salida, returncode=0)), \
                mock.patch.dict(atalaya._TASK_CACHE, {"ts": 0.0, "data": None}), mock.patch.object(atalaya.os, "name", "nt"):
            return atalaya.task_info(ttl=0)["next"]

    def test_proxima_captura(self):
        for etiqueta in ("Hora próxima ejecución:   ", "Próxima ejecución: ", "Next Run Time:   "):
            self.assertEqual(self.proxima(etiqueta + "25/12/2026 14:14:36"), "25/12/2026 14:14:36", etiqueta)

    def test_sin_proxima(self):
        self.assertEqual(self.proxima("Hora próxima ejecución: N/A"), "")


if __name__ == "__main__":
    unittest.main()

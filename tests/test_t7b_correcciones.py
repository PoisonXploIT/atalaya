"""Correcciones de la revision de la tanda 7. Datos inventados."""
import inspect
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import atalaya  # noqa: E402
import ayuda  # noqa: E402
import panel  # noqa: E402
import papelera  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402
import test_t7_servidor as t7  # noqa: E402


class Correcciones(t4.Base):
    def test_las_frases_van_sin_decimales(self):
        for i in range(1, 5):
            self.pasada("2026-01-0%d" % i, [], rechazos=91.3, ports=t7.puertos(p5432=30))
        v = self.pasada("2026-01-05", [t4.destino("192.0.2.1")], rechazos=88.7, ports=t7.puertos(p8191=50.7, p5432=30))
        self.assertTrue(v["rechazos"]["frase"].startswith("89 por minuto: dentro de lo normal (91)."), v["rechazos"]["frase"])
        self.assertTrue(v["mirar"][0]["por"].startswith("51 llamadas"), v["mirar"][0])

    def test_con_dos_dias_no_hay_normal(self):
        for i in range(1, 4):
            r = self.pasada("2026-01-0%d" % i, [], rechazos=30, ports=t7.puertos(p5432=30))["rechazos"]
        self.assertEqual((r["normal"], r["aviso"], r["partes"][0]["normal"], r["partes"][0]["desde"]), (None, None, None, None))

    def test_sin_datos_no_es_cero(self):
        self.pasada("2026-01-01", None)
        self.pasada("2026-01-02", [t4.destino("192.0.2.1")])
        self.pasada("2026-01-02-manual_a", [t4.destino("192.0.2.1")])
        t = ayuda.contexto("historial", panel.dia(self.runs, "2026-01-02"), panel.dias(self.runs), None)
        ciega = next(x for x in t.splitlines() if "2026-01-01" in x)
        self.assertIn("sin datos de Internet", ciega)
        self.assertNotIn("0 destinos", ciega)
        self.assertEqual(t.count("(prueba manual)"), 1)

    def test_en_frontera_no_se_habla_de_rechazos(self):
        v = self.pasada("2026-01-02", [t4.destino("192.0.2.1")], rechazos=30, ports=t7.puertos(p5432=30))
        self.assertNotIn("echazos", ayuda.contexto("frontera", v, panel.dias(self.runs), None))

    def test_varios_sufijos(self):
        self.pasada("2026-01-02-manual-b_2", [])
        self.assertEqual(papelera.borrar(self.runs, ["2026-01-02-manual-b_2"])["hechas"], ["2026-01-02-manual-b_2"])
        with self.assertRaises(ValueError):
            papelera.borrar(self.runs, ["2026-01-02-"])

    def test_sin_funcion_repetida(self):
        self.assertFalse(inspect.isfunction(getattr(atalaya, "_cuerpo", None)))



if __name__ == "__main__":
    unittest.main()

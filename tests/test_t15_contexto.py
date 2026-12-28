"""Tanda 15: al modelo se le da la cuenta hecha. Un modelo pequeño dijo que se borrasen las capturas diarias. Datos inventados."""
import json
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import ayuda  # noqa: E402
import panel  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402
import test_t7_servidor as t7  # noqa: E402


class Contexto(t4.Base):
    def historial(self, diarias, pruebas):
        for i in range(1, diarias + 1):
            self.pasada("2026-01-%02d" % i, [t4.destino("192.0.2.1")])
        for i in range(1, pruebas + 1):
            self.pasada("2026-01-01-manual_%d" % i, [t4.destino("192.0.2.1")])
        return ayuda.contexto("historial", panel.dia(self.runs, "2026-01-01"), panel.dias(self.runs), None)

    def test_solo_diarias(self):
        t = self.historial(5, 0)
        self.assertIn("De esas capturas, 5 son diarias y 0 son pruebas manuales.", t)
        self.assertIn("Conclusion: ahora mismo no conviene borrar nada.", t)
        self.assertNotIn("SE PUEDEN BORRAR", t)
        self.assertEqual(t.count("(diaria)"), 5)

    def test_con_pruebas(self):
        t = self.historial(3, 2)
        self.assertIn("SE PUEDEN BORRAR sin perder nada, porque no cuentan para lo normal: 2026-01-01-manual_2, 2026-01-01-manual_1.", t)
        self.assertIn("NO CONVIENE BORRAR ninguna diaria", t)
        self.assertNotIn("Conclusion", t)
        self.assertEqual((t.count("(diaria)"), t.count("(prueba manual)")), (3, 2))

    def test_muchas_diarias(self):
        t = self.historial(17, 0)
        self.assertIn("TAMBIEN SE PUEDEN BORRAR las diarias anteriores al 2026-01-04:", t)     # quedan del 4 al 17: 14
        self.assertNotIn("NO CONVIENE", t)
        self.assertNotIn("Conclusion", t)

    def test_que_puerto_es_cual(self):
        self.pasada("2026-01-05", [t4.destino("192.0.2.1")], rechazos=90, ports=t7.puertos(p6500=30, p8191=50, p5037=2, p8087=3))
        f = self.runs / "2026-01-05" / "metrics.json"
        m = json.loads(f.read_text(encoding="utf-8"))
        for p in m["ports"]:
            if p["port"] == 6500:
                p["syn"], p["synack"] = p["refusals"] + 9, 9
        m["ipv6_fallback"] = {"detail": [{"port": 6500, "seconds": 2.0}]}
        f.write_text(json.dumps(m), encoding="utf-8")
        d = panel.dia(self.runs, "2026-01-05")
        for vista in ("hoy", "equipo"):
            t = ayuda.contexto(vista, d, [], None)
            self.assertIn("no en la de Puerto 6500: poner 127.0.0.1 en vez de localhost.", t)
            self.assertIn("MongoDB de Splunk (puerto 8191) NO contesta: recibe 50 llamadas por minuto.", t)
            self.assertIn("Otros puertos apagados con pocas llamadas: 8087, 5037.", t)
        self.assertNotIn("Otros puertos", ayuda.contexto("frontera", d, [], None))

    def test_segundos_y_no_dias(self):
        self.pasada("2026-01-05", [t4.destino("192.0.2.1")])
        t = ayuda.contexto("frontera", panel.dia(self.runs, "2026-01-05"), [], None)
        self.assertIn("En los 60 segundos vigilados", t)

    def test_en_espanol(self):
        self.assertIn("sin palabras de otros idiomas", ayuda.SISTEMA)


if __name__ == "__main__":
    unittest.main()

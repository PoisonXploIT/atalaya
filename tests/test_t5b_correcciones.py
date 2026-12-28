"""Correcciones de la revision de la tanda 5: lo que el panel hacia mal en uso real. Datos inventados."""
import datetime
import json
import re
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import test_t4_panel_datos as t4  # noqa: E402
import test_t5_pagina as t5  # noqa: E402

txt = t5.txt


@unittest.skipUnless(t5.CHROME, "hace falta Chrome o Edge")
class Correcciones(unittest.TestCase):
    ver = t5.Pagina.ver

    @classmethod
    def setUpClass(cls):
        t5.Pagina.setUpClass.__func__(cls)
        b = t4.Base()
        b.runs = cls.runs
        # 25 dias mas
        for i in range(1, 26):
            n = (datetime.date(2026, 1, 1) - datetime.timedelta(days=i)).isoformat()
            b.pasada(n, [], rechazos=40)
        b.pasada("2026-01-08-manual", [t4.destino("203.0.113.24", "local", "llama-server", 2_100_000, 18_400)],
                 services=[{"port": 7000, "conns": 3, "total": 4_200_000, "down": 4_114_024}], rechazos=50)

    tearDownClass = classmethod(t5.Pagina.tearDownClass.__func__)

    def dias(self, d):
        return [n for n in d.nodos if "dia" in (n["at"].get("class") or "").split() and n["padres"] and n["padres"][-1]["at"].get("id") == "grafica"]

    def test_mas_de_catorce_dias(self):
        d = self.ver("#/hoy?dia=2026-01-08")
        cols = self.dias(d)
        self.assertEqual(len(cols), 14)                                        # columnas, contando los huecos
        self.assertEqual(txt(cols[-1]), "998")
        self.assertEqual(txt(cols[0]), "4026")                                 # 40 rechazos, 26 de diciembre

    def test_dia_antiguo(self):
        cols = self.dias(self.ver("#/hoy?dia=2025-12-21"))
        self.assertEqual(len(cols), 14)
        self.assertEqual([txt(c) for c in cols if c["at"].get("aria-current") == "true"], ["4021"])

    def test_diaria_y_prueba_del_mismo_dia(self):
        cols = [txt(c) for c in self.dias(self.ver("#/hoy?dia=2026-01-08-manual"))]
        self.assertEqual(cols[-2:], ["998", "508*"])

    def test_dia_sin_captura_conserva_el_hueco(self):
        d = self.ver("#/hoy?dia=2026-01-08")
        vacio = next(c for c in self.dias(d) if txt(c) == "–5")
        dentro = [n["at"].get("class", "") for n in d.nodos if any(p is vacio for p in n["padres"])]
        self.assertIn("hueco", dentro)

    def test_voz_de_la_grafica(self):
        self.assertEqual(self.dias(self.ver("#/hoy?dia=2026-01-08"))[-1]["at"].get("aria-label"), "8 de enero: 99,0 rechazos por minuto")

    def test_ver_la_ultima_captura(self):
        d = self.ver("#/hoy?dia=2026-01-03")
        self.assertEqual(d.dentro("sin-datos", "a")[0]["at"]["href"], "#/hoy")

    def test_servido_con_unidades(self):
        self.assertIn("4,1 MB", self.ver("#/equipo?dia=2026-01-08-manual").texto("servicios"))

    def test_programa_en_alarma(self):
        d = self.ver("#/hoy?dia=2026-01-08-manual")
        n = next(x for x in d.dentro("procesos", "span") if "nombre" in x["at"]["class"])
        self.assertIn("alarma", n["at"]["class"].split())


class Codigo(t4.Base):
    def test_el_dudoso_no_es_el_que_mas_sube(self):
        v = self.pasada("2026-01-05", [t4.destino("192.0.2.1", proc="a", sale=9_000_000), t4.destino("192.0.2.9", "revisar", "a", sale=2500)])
        self.assertEqual(v["mirar"][0]["por"], "El de más tráfico: 192.0.2.9, con 2,5 KB enviados.")

    def test_fechas_en_utc(self):
        """setDate local se come o repite un dia con los cambios de hora."""
        js = (RAIZ / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\.setDate\(|\.getDate\(", js))


if __name__ == "__main__":
    unittest.main()

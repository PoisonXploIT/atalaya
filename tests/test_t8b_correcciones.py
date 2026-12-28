"""Correcciones de la revision de la tanda 8: lo que se veia mal o se cerraba solo. Datos inventados."""
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import test_t4_panel_datos as t4  # noqa: E402
import test_t5_pagina as t5  # noqa: E402
import test_t7_servidor as t7  # noqa: E402

import test_t8_pagina as t8  # noqa: E402


@unittest.skipUnless(t5.CHROME, "hace falta Chrome o Edge")
class Correcciones8(unittest.TestCase):
    setUp, ver, pulsar = t8.Pagina8.setUp, t8.Pagina8.ver, t8.Pagina8.pulsar

    def test_la_banda_no_tapa_las_barras(self):
        d = self.ver("#/hoy?dia=2026-01-08")
        g = d.id("grafica")
        hijos = [n["at"]["class"].split()[0] for n in d.nodos if n["padres"] and n["padres"][-1] is g]
        self.assertEqual(hijos[0], "banda")
        self.assertEqual(hijos.count("banda"), 1)
        self.assertEqual(hijos[-2:], ["limite", "normal"])

    def test_cada_tono_en_su_sitio(self):
        """El color 1 siempre abajo: si cambia de sitio segun el dia, no se pueden comparar los dias."""
        d = self.ver("#/hoy?dia=2026-01-08")
        for a in d.dentro("grafica", "a"):
            c = [n["at"]["class"] for n in d.nodos if n["tag"] == "i" and a in n["padres"]]
            self.assertEqual(c, sorted(set(c), reverse=True))              # s3, s2, s1 y uno de cada

    def test_como_mucho_cuatro_filas(self):
        b = t4.Base()
        b.runs = self.runs
        b.pasada("2026-01-09", [t4.destino("192.0.2.1")], rechazos=100, ports=t7.puertos(p8191=50, p5432=30, p8105=9, p8081=6, p8099=5))
        d = self.ver("#/hoy?dia=2026-01-09")
        filas = [t5.txt(n) for n in d.dentro("ri-partes", "li")]
        self.assertEqual(len(filas), 4)
        self.assertEqual(filas[3], "Otros 211Puerto 8081, Puerto 8099")

    def test_intro_pregunta_y_no_cierra(self):
        """Al dar a Intro, el navegador manda al boton un clic en la posicion 0,0: no es pulsar fuera."""
        d = self.pulsar(["#preguntar", "#ay-enviar"], "#/hoy")             # campo vacio: ni pregunta ni cierra
        self.assertIn("open", d.id("ayuda")["at"])
        self.assertEqual(self.preguntas, [])

    def test_la_casilla_general_sigue_a_las_demas(self):
        """Marcar todas, quitar una y volver a marcar todas tiene que dejarlas todas."""
        d = self.pulsar(["#hi-todas", "#hi-filas tr:nth-child(2) input", "#hi-todas", "#borrar"], "#/historial")
        self.assertIn("¿Borrar 10 capturas?", d.texto("ventana"))

    def test_vaciar_dice_lo_que_hace(self):
        self.pulsar(["#hi-elegir button~Pruebas", "#borrar", "#ven-aceptar"], "#/historial")
        d = self.pulsar(["#papelera", "#ventana button~Vaciar para siempre"], "#/historial")
        self.assertIn("Se borran 2 capturas del disco, con sus informes. No se pueden recuperar.", d.texto("ventana"))


if __name__ == "__main__":
    unittest.main()

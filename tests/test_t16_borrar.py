"""Tanda 16: que se puede borrar lo calcula Atalaya, no el modelo. Datos inventados."""
import sys
import unittest
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import atalaya  # noqa: E402
import ayuda  # noqa: E402
import test_t5_pagina as t5  # noqa: E402
import test_t8_pagina as t8  # noqa: E402

FIN = " Lo que borres va a la papelera y se puede recuperar."


def dias(diarias, pruebas, peso=1500):
    return ([{"dir": "2026-01-%02d" % i, "manual": False, "bytes": 9} for i in range(diarias, 0, -1)]
            + [{"dir": "2026-01-01-manual_%d" % i, "manual": True, "bytes": peso} for i in range(pruebas)])


class Borrar(unittest.TestCase):
    P = "¿Qué capturas puedo borrar sin perder nada?"

    def r(self, *a, **k):
        return ayuda.sobre_borrar("historial", self.P, dias(*a, **k))

    def test_solo_diarias_ninguna(self):
        self.assertEqual(self.r(5, 0), "Ahora mismo, ninguna. Conserva las diarias: Atalaya aprende qué es normal con las 14 últimas "
                                       "y solo tienes 5." + FIN)

    def test_pruebas(self):
        self.assertEqual(self.r(5, 2), "Puedes borrar las 2 pruebas que lanzaste a mano (%s): no se usan para saber qué es normal en tu equipo. "
                                       "Pulsa «Pruebas» y después «Borrar». Conserva las diarias: Atalaya aprende qué es normal con las "
                                       "14 últimas y solo tienes 5." % ayuda.tamano(3000) + FIN)
        self.assertTrue(self.r(5, 1).startswith("Puedes borrar la prueba que lanzaste a mano ("))

    def test_diarias_de_sobra(self):
        self.assertEqual(self.r(17, 0), "También las 3 diarias más antiguas: Atalaya solo usa las 14 últimas.".replace("También", "Puedes borrar") + FIN)
        self.assertIn("También la diaria más antigua: ", self.r(15, 1))
        self.assertTrue(self.r(14, 0).startswith("Ahora mismo, ninguna."))

    def test_vacio(self):
        self.assertEqual(self.r(0, 0), "No hay ninguna captura guardada.")

    def test_solo_cuando_se_pregunta_eso(self):
        d = dias(5, 0)
        for p in ("¿Qué puedo eliminar?", "¿Cuáles SOBRAN?", "quiero limpiar esto", "¿Borro la del 3?"):
            self.assertTrue(ayuda.sobre_borrar("historial", p, d), p)
        for p in ("¿Cómo han ido estos días?", "", None):
            self.assertEqual(ayuda.sobre_borrar("historial", p, d), "", p)
        self.assertEqual(ayuda.sobre_borrar("hoy", self.P, d), "")


@unittest.skipUnless(t5.CHROME, "hace falta Chrome o Edge")
class Pagina16(unittest.TestCase):
    setUp, ver, pulsar = t8.Pagina8.setUp, t8.Pagina8.ver, t8.Pagina8.pulsar

    def test_sin_modelo_y_se_dice(self):
        """La pregunta sugerida no llega al modelo, aunque este apagado u ocupado."""
        def nunca(*a, **k):
            raise AssertionError("no hay que preguntar al modelo")
        with mock.patch.object(atalaya, "llm_state", nunca), mock.patch.object(atalaya, "_llm_post", nunca), \
                mock.patch.object(atalaya, "explicar", REAL):
            d = self.pulsar(["#preguntar", "#ay-sugeridas button~¿Qué capturas"], "#/historial")
        self.assertIn("Puedes borrar las 2 pruebas que lanzaste a mano", d.texto("ay-respuesta"))
        self.assertEqual(d.texto("ay-pie"), "Lo calcula Atalaya con tus capturas, sin preguntar al modelo.")


REAL = atalaya.explicar

if __name__ == "__main__":
    unittest.main()

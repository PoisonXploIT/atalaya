"""Tanda 11: un informe que se entiende, la hermana AI NetWatch a un clic y la hora sin inventar. Datos inventados."""
import json
import re
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import analyze_watch  # noqa: E402
import atalaya  # noqa: E402
import ayuda  # noqa: E402
import informe  # noqa: E402
import panel  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402
import test_t5_pagina as t5  # noqa: E402
import test_t7_servidor as t7  # noqa: E402


def lento(puerto):
    return {"ipv6_fallback": {"seconds_lost": 18.4, "slow_cycles": 9, "cycles": 9, "by_port": {str(puerto): 9},
                              "detail": [{"port": puerto, "client_port": 5000, "syns": 5, "t": 1.0, "seconds": 2.05}]}}


class Informe(t4.Base):
    def dia(self, nombre, *a, extra=None, abiertos=(), **k):
        self.pasada(nombre, *a, **k)
        f = self.runs / nombre / "metrics.json"
        m = json.loads(f.read_text(encoding="utf-8"))
        m.update(extra or {})
        for p in m["ports"]:
            if p["port"] in abiertos:
                p["syn"], p["synack"] = p.get("syn", p["refusals"]) + 9, 9
        f.write_text(json.dumps(m), encoding="utf-8")
        return panel.dia(self.runs, nombre)

    def textos(self, d):
        return dict(informe.resumen(d, informe.acciones(d)))

    def test_dia_tranquilo(self):
        for i in range(1, 5):
            d = self.dia("2026-01-0%d" % i, [t4.destino("192.0.2.1", proc="chrome", sale=2500, hosts=["a.example"])], [t4.det("rechazos", "ok")])
        self.assertEqual(informe.acciones(d), [])
        t = self.textos(d)
        self.assertEqual(t["¿Ha salido o entrado algo que no debía?"],
                         "No. En los 60 segundos vigilados, tus programas enviaron %s a 1 destino, y ninguno quedó sin explicar. "
                         "Nadie intentó entrar desde fuera." % panel.tamano(2500))
        self.assertEqual(t["¿Ha cambiado algo?"], "No. La actividad dentro del equipo es la de siempre.")
        self.assertEqual(t["¿Qué tengo que hacer?"], "Nada.")
        md = informe.markdown(d)
        self.assertTrue(md.startswith("# Informe de red del 4 de enero de 2026\n"))
        self.assertNotIn("Qué hacer", md.replace("¿Qué tengo que hacer?", ""))

    def test_alarma_manda(self):
        d = self.dia("2026-01-05", [t4.destino("192.0.2.9", "local", proc="llama-server", sale=9000, hosts=["x.example"]),
                                    t4.destino("192.0.2.8", "revisar", proc="raro", sale=50000)], [t4.det("higiene: fallback IPv6", "warn")])
        a = informe.acciones(d)
        self.assertEqual((a[0]["que"], a[0]["urgente"]), ("Comprueba por qué llama-server salió a Internet", True))
        self.assertEqual([x["urgente"] for x in a[1:]], [False] * (len(a) - 1))
        self.assertTrue(self.textos(d)["¿Ha salido o entrado algo que no debía?"].startswith("Sí, míralo cuanto antes. "))
        self.assertEqual(self.textos(d)["¿Qué tengo que hacer?"], "1 cosa cuanto antes. Está la primera en la lista.")

    def test_dia_ciego_no_presume(self):
        d = self.dia("2026-01-05", [], packets=0)
        self.assertEqual(d["internet"], "ciega")
        self.assertTrue(self.textos(d)["¿Ha salido o entrado algo que no debía?"].startswith("No se sabe. "))
        self.assertEqual(informe.acciones(d)[0]["que"], "Repite la captura")
        self.assertNotIn("Quién habló con Internet", informe.markdown(d).replace("quién habló", "").split("## Comprobaciones")[0].split("## Qué hacer")[0])

    def test_servicio_caido(self):
        for i in range(1, 5):
            self.dia("2026-01-0%d" % i, [t4.destino("192.0.2.1")], rechazos=35, ports=t7.puertos(p5432=35))
        d = self.dia("2026-01-05", [t4.destino("192.0.2.1")], rechazos=60, ports=t7.puertos(p5432=30, p8191=30))
        self.assertTrue(self.textos(d)["¿Ha cambiado algo?"].startswith("Sí, desde hoy: MongoDB de Splunk no contesta desde el 5 de enero."))
        d = self.dia("2026-01-06", [t4.destino("192.0.2.1")], rechazos=60, ports=t7.puertos(p5432=30, p8191=30))
        self.assertTrue(self.textos(d)["¿Ha cambiado algo?"].startswith("Nada nuevo hoy, pero sigue pendiente: MongoDB de Splunk"))
        a = informe.acciones(d)[0]
        self.assertEqual(a["que"], "Arranca MongoDB de Splunk o deja de llamarlo")
        self.assertIn("puerto 8191", a["arreglo"])

    def test_lento_por_ipv6_no_es_apagado(self):
        """Contesta: solo que antes se prueba por IPv6. Decir que esta apagado era falso."""
        d = self.dia("2026-01-05", [t4.destino("192.0.2.1")], [t4.det("higiene: fallback IPv6", "warn")], rechazos=60,
                     ports=t7.puertos(p6500=30, p8105=30), extra=lento(6500), abiertos=(6500,))
        self.assertEqual({p["puerto"]: p["ipv6"] for p in d["rechazos"]["partes"]}, {6500: True, 8105: False})
        a = next(x for x in informe.acciones(d) if "espera" in x["que"])
        self.assertEqual(a["que"], "Evita la espera al conectar con Puerto 6500")
        self.assertIn("127.0.0.1", a["arreglo"])
        self.assertIn("Puerto 6500 (puerto 6500) SI funciona", ayuda.contexto("equipo", d, [], None))
        self.assertNotIn("8105) SI", ayuda.contexto("equipo", d, [], None))

    def test_la_base_de_datos_de_splunk_no_es_tarea(self):
        """Splunk comprueba su PostgreSQL cada 10 s, primero por IPv6: no hay nada que arreglar."""
        d = self.dia("2026-01-05", [t4.destino("192.0.2.1")], [t4.det("higiene: fallback IPv6", "warn")], rechazos=30,
                     ports=t7.puertos(p5432=30), extra=lento(5432), abiertos=(5432,))
        self.assertEqual(d["comprobaciones"][0], {"nombre": "Espera por IPv6", "estado": "Sin novedad",
                                                  "por": "Solo es Splunk, que comprueba su propia base de datos. No hay que hacer nada."})
        self.assertEqual((d["mirar"], informe.acciones(d)), ([], []))
        t = ayuda.contexto("equipo", d, [], None)
        self.assertIn("PostgreSQL de Splunk (puerto 5432) SI funciona. Es la base de datos interna de Splunk", t)
        self.assertNotIn("127.0.0.1", t)

    def test_splunk_y_otro_si_es_tarea(self):
        e = lento(5432)
        e["ipv6_fallback"]["detail"] += lento(6500)["ipv6_fallback"]["detail"]
        d = self.dia("2026-01-05", [t4.destino("192.0.2.1")], [t4.det("higiene: fallback IPv6", "warn")], rechazos=60,
                     ports=t7.puertos(p5432=30, p6500=30), extra=e, abiertos=(5432, 6500))
        self.assertEqual(d["comprobaciones"][0]["estado"], "Revisar")
        self.assertEqual([a["que"] for a in informe.acciones(d)], ["Evita la espera al conectar con Puerto 6500"])

    def test_caido_desde_siempre_tambien_se_dice(self):
        """Al borrar los dias viejos no se sabe desde cuando falla, pero sigue sin contestar."""
        for i in range(1, 6):
            d = self.dia("2026-01-0%d" % i, [t4.destino("192.0.2.1")], [t4.det("rechazos", "ok")], rechazos=60,
                         ports=t7.puertos(p8191=50, p8105=10))
        self.assertEqual([(p["puerto"], p["desde"], p["caido"]) for p in d["rechazos"]["partes"]], [(8191, None, True), (8105, None, False)])
        self.assertEqual(d["mirar"][0], {"que": "MongoDB de Splunk no contesta", "por": "50 llamadas por minuto y nadie responde.",
                                         "nivel": "aviso", "ir": "equipo", "items": [{"tipo": "apagado", "puerto": 8191}]})
        a = informe.acciones(d)
        self.assertEqual([x["que"] for x in a], ["Arranca MongoDB de Splunk o deja de llamarlo"])
        self.assertIn("ya fallaba en las capturas que guardas", a[0]["pasa"])
        self.assertEqual(self.textos(d)["¿Ha cambiado algo?"],
                         "No. La actividad dentro del equipo es la de siempre. Pero MongoDB de Splunk sigue sin contestar.")

    def test_con_quien_sin_direcciones(self):
        d = self.dia("2026-01-05", [t4.destino("192.0.2.%d" % i, proc="chrome", hosts=["h%d.example" % i], sale=100 * i) for i in range(1, 6)]
                     + [t4.destino("2001:db8::1", proc="chrome"), t4.destino("192.0.2.77", proc="chrome")])
        self.assertEqual(informe.programas(d)[0]["con"], "h5.example, h4.example, h3.example, 2 más y 2 direcciones sin nombre")
        self.assertNotIn("192.0.2.", informe.markdown(d))
        self.assertNotIn("2001:db8", informe.pagina(d))

    def test_nombres_maliciosos(self):
        malo = "<img src=x>{{PIE}}|a\nb"
        d = self.dia("2026-01-05", [t4.destino("192.0.2.1", proc=malo, hosts=[malo])])
        p = informe.pagina(d)
        self.assertNotIn("<img", p)
        self.assertIn("&lt;img src=x&gt;{{PIE}}", p)
        self.assertEqual(p.count("Este día en el panel"), 1)
        self.assertIn("\\|a b", informe.markdown(d))

    def test_generar(self):
        self.dia("2026-01-05", [t4.destino("192.0.2.1")])
        base = informe.generar(self.runs, "2026-01-05", pdf=False, anexo="\nANEXO\n")
        self.assertTrue(base.endswith("informe_ejecutivo_dia2026-01-05"))
        self.assertTrue(Path(base + ".md").read_text(encoding="utf-8").endswith("ANEXO\n"))
        h = Path(base + ".html").read_text(encoding="utf-8")
        self.assertIn("Atalaya " + informe.VERSION, h)
        self.assertNotIn("{{", h)
        self.assertNotIn("NetWatch 1.0", h)
        self.assertIsNone(informe.generar(self.runs, "2026-01-09", pdf=False))

    def test_rehacer_desde_la_consola(self):
        self.dia("2026-01-04", [t4.destino("192.0.2.1")])
        self.dia("2026-01-05", [t4.destino("192.0.2.1")])
        with mock.patch.object(informe, "NAVEGADORES", []), mock.patch("builtins.print"):
            informe.main([str(self.runs)])
        self.assertEqual(len(list(self.runs.glob("*/informe_ejecutivo_*.html"))), 2)

    def test_la_regla_para_borrar_llega_al_modelo(self):
        d = self.dia("2026-01-05", [t4.destino("192.0.2.1")])
        t = ayuda.contexto("historial", d, panel.dias(self.runs), None)
        self.assertIn("no conviene borrar nada", t)

    def test_un_solo_nombre_y_una_sola_version(self):
        self.assertEqual(analyze_watch.VERSION, informe.VERSION)
        self.assertFalse(hasattr(analyze_watch, "build_pdf"))
        codigo = (RAIZ / "analyze_watch.py").read_text(encoding="utf-8")
        for viejo in ("la red sigue igual", "Generado por NetWatch", '"NetWatch %s |', "capturar tambien la interfaz fisica"):
            self.assertNotIn(viejo, codigo)


class Hermana(unittest.TestCase):
    def test_se_entera_de_si_esta_encendida(self):
        s = socket.create_server(("127.0.0.1", 0))
        with mock.patch.object(atalaya, "NETWATCH", s.getsockname()):
            self.assertTrue(atalaya.netwatch_vivo(ttl=0))
            s.close()
            self.assertFalse(atalaya.netwatch_vivo(ttl=0))
        atalaya._NETWATCH_CACHE["ts"] = 0.0


@unittest.skipUnless(t5.CHROME, "hace falta Chrome o Edge")
class Pagina11(unittest.TestCase):
    setUpClass = classmethod(t5.Pagina.setUpClass.__func__)
    tearDownClass = classmethod(t5.Pagina.tearDownClass.__func__)
    ver = t5.Pagina.ver

    def test_cabecera(self):
        for vivo in (True, False):
            with self.subTest(vivo), mock.patch.object(atalaya, "netwatch_vivo", lambda: vivo):
                self.cache = {}
                d = self.ver("#/equipo")
                self.assertEqual(d.id("netwatch")["at"]["href"], "http://127.0.0.1:8790/")
                self.assertEqual("apagado" in d.id("netwatch")["at"]["class"].split(), not vivo)
                self.assertEqual(d.texto("version"), informe.VERSION)

    def test_cuando_toca(self):
        hoy = atalaya.time.time()
        for dias, texto in ((0, "hoy"), (1, "mañana")):
            cuando = atalaya.time.strftime("%d/%m/%Y 03:04:05", atalaya.time.localtime(hoy + dias * 86400))
            with self.subTest(texto), mock.patch.object(atalaya, "task_info", lambda *a, **k: {"exists": True, "next": cuando}):
                self.cache = {}
                self.assertEqual(self.ver("#/hoy").texto("aviso"), "Próxima captura: %s, a una hora variable" % texto)


@unittest.skipUnless(t5.CHROME, "hace falta Chrome o Edge")
class Pdf(t4.Base):
    def test_pdf(self):
        self.pasada("2026-01-05", [t4.destino("192.0.2.1")])
        with mock.patch.object(informe, "NAVEGADORES", [t5.CHROME]):
            real = subprocess.run
            with mock.patch.object(informe.subprocess, "run", lambda o, **k: real([o[0], "--no-sandbox"] + o[1:], **k)):
                base = informe.generar(self.runs, "2026-01-05")
        b = Path(base + ".pdf").read_bytes()
        self.assertTrue(b.startswith(b"%PDF"))
        self.assertLessEqual(len(re.findall(rb"/Type\s*/Page\b", b)), 2)


if __name__ == "__main__":
    unittest.main()

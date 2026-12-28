"""Tanda 19: vigilancia todo el dia, avisos y «Es normal». Conexiones y nombres inventados."""
import json
import struct
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import arranque  # noqa: E402
import atalaya  # noqa: E402
import ayuda  # noqa: E402
import border_watch  # noqa: E402
import conexiones  # noqa: E402
import decisiones  # noqa: E402
import informe  # noqa: E402
import nombres  # noqa: E402
import panel  # noqa: E402
import vigia  # noqa: E402
import test_t4_panel_datos as t4  # noqa: E402

C = conexiones.Conexion
YO, FUERA, OTRO = "192.168.1.10", "203.0.113.5", "198.51.100.7"
T0 = time.mktime((2026, 3, 10, 10, 0, 0, 0, 0, -1))


def publica(addr):
    """203.0.113.x y 198.51.100.x son de ejemplo: aqui hacen de Internet."""
    return "public" if addr.startswith(("203.0.113.", "198.51.100.")) else REAL(addr)


REAL = border_watch.ipclass


class Base(t4.Base):
    def setUp(self):
        super().setUp()
        self.t, self.filas, self.avisos = T0, [], []
        self.progs = {10: "llama-server", 20: "brave", 30: "nginx", 40: "tailscaled", 50: "nuevo"}
        self.dns = {}
        p = mock.patch.object(border_watch, "ipclass", publica)
        p.start()
        self.addCleanup(p.stop)
        ips = set(border_watch.LOCAL_IPS)
        self.addCleanup(lambda: (border_watch.LOCAL_IPS.clear(), border_watch.LOCAL_IPS.update(ips)))
        self.v = vigia.Vigia(self.runs, ahora=lambda: self.filas, programas=lambda: self.progs, dns=lambda: self.dns,
                             avisar=lambda a, b: self.avisos.append((a, b)) or True, reloj=lambda: self.t)
        self.v.dueno._inverso, self.v.dueno._whois = lambda ip: "", lambda ip: {}

    def mirar(self, *filas, pasa=5):
        self.filas = list(filas)
        r = self.v.mirar()
        self.t += pasa
        return r


def sale(pid, ip=FUERA, lport=50000, estado="ABIERTA", puerto=443):
    return C(YO, lport, ip, puerto, estado, pid)


OYE_MODELO = C("127.0.0.1", 8080, "0.0.0.0", 0, "ESCUCHA", 10)
OYE_WEB = C("0.0.0.0", 443, "0.0.0.0", 0, "ESCUCHA", 30)
ENTRA = C(YO, 443, FUERA, 61000, "ABIERTA", 30)


class Lectura(unittest.TestCase):
    def test_tablas_de_windows(self):
        p = lambda n: struct.unpack("<H", struct.pack(">H", n))[0]  # noqa: E731
        b = struct.pack("<I", 1) + struct.pack("<I4sI4sII", 5, bytes([192, 168, 1, 10]), p(50000), bytes([203, 0, 113, 5]), p(443), 77)
        self.assertEqual(conexiones.leer_tabla4(b + b"\0" * 99), [C(YO, 50000, FUERA, 443, "ABIERTA", 77)])
        v6, v4 = bytes.fromhex("20010db8000000000000000000000001"), b"\0" * 10 + b"\xff\xff" + bytes([203, 0, 113, 5])
        b = struct.pack("<I", 1) + struct.pack("<16sII16sIIII", v6, 0, p(8080), v4, 0, p(443), 2, 9)
        self.assertEqual(conexiones.leer_tabla6(b), [C("2001:db8::1", 8080, FUERA, 443, "ESCUCHA", 9)])

    @unittest.skipUnless(sys.byteorder == "little", "el texto de /proc depende de la maquina")
    def test_proc(self):
        t = "cabecera\n 0: 0A01A8C0:C350 057100CB:01BB 01 0:0 0:0 0 1000 0 555 1\n"
        self.assertEqual(conexiones.leer_proc(t, {"555": 7}), [C(YO, 50000, FUERA, 443, "ABIERTA", 7)])

    def test_dns_en_cualquier_idioma(self):
        t = ("\n    api.Ejemplo.com\n    ----------------------------------------\n    Nombre de registro  . : api.ejemplo.com\n"
             "    Un registro (host). . : 203.0.113.5\n\n\n    v6.ejemplo.com\n    -----------\n    Registro AAAA . . . . : 2001:DB8::1\n")
        self.assertEqual(conexiones.nombres_dns(t), {FUERA: "api.ejemplo.com", "2001:db8::1": "v6.ejemplo.com"})
        self.assertEqual(conexiones.nombres_dns(""), {})

    def test_de_verdad_en_este_equipo(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            mio = [c for c in conexiones.ahora() if c.lport == s.getsockname()[1] and c.estado == "ESCUCHA"]
        self.assertEqual(len(mio), 1)
        self.assertIn(mio[0].pid, conexiones.programas())


class Vigilar(Base):
    def test_apunta_y_junta(self):
        self.dns = {FUERA: "www.ejemplo.com"}
        for _ in range(3):
            self.mirar(sale(20), sale(20, lport=50001))
        r = self.v.resumen()
        p = r["programas"][0]
        self.assertEqual((p["programa"], len(p["destinos"]), p["destinos"][0]["destino"]), ("brave", 1, "www.ejemplo.com"))
        self.assertEqual(r["segundos"], 15)
        self.assertEqual(p["destinos"][0]["segundos"], 15, "dos conexiones al mismo sitio a la vez no cuentan el doble")
        self.assertEqual((r["horas"][10]["contactos"], r["horas"][9]["contactos"], r["horas"][9]["vigilada"]), (1, 0, 0))
        self.assertEqual((r["avisos"], self.avisos), ([], []))

    def test_no_apunta_lo_de_dentro(self):
        self.mirar(C("127.0.0.1", 1, "127.0.0.1", 2, "ABIERTA", 20), sale(20, "192.168.1.1"), sale(20, "100.64.0.9"))
        self.assertEqual(self.v.resumen()["programas"], [])

    def test_al_cerrarse_se_recuerda_de_quien_era(self):
        self.mirar(sale(20))
        self.mirar(sale(0, estado="TERMINADA"))
        self.assertEqual([p["programa"] for p in self.v.resumen()["programas"]], ["brave"])

    def test_entrada(self):
        self.mirar(OYE_WEB, ENTRA)
        self.mirar(OYE_WEB, ENTRA)
        self.assertEqual(len(self.avisos), 1, "el mismo aviso no se repite en el dia")
        self.assertIn("entrado desde internet", self.avisos[0][0])
        a = self.v.resumen()["avisos"][0]
        self.assertEqual((a["nivel"], a["item"]), ("alarma", {"tipo": "entrada", "programa": "nginx", "puerto": 443}))

    def test_no_es_entrada(self):
        """Ni quien solo llama a la puerta, ni Tailscale, ni un aparato de casa."""
        self.mirar(OYE_WEB, ENTRA._replace(estado="RECIBIENDO"))
        self.mirar(C("0.0.0.0", 41641, "0.0.0.0", 0, "ESCUCHA", 40), C(YO, 41641, FUERA, 5000, "ABIERTA", 40))
        self.mirar(OYE_WEB, ENTRA._replace(remota="192.168.1.30"))
        self.assertEqual(self.avisos, [])

    def test_fuga(self):
        self.mirar(OYE_MODELO, sale(10))
        self.assertEqual(self.avisos, [], "espera un poco a saber el nombre")
        self.mirar(OYE_MODELO, sale(10), pasa=60)
        self.mirar(OYE_MODELO, sale(10))
        self.assertEqual(len(self.avisos), 1)
        self.assertIn("llama-server", self.avisos[0][1])

    def test_fuga_a_sitio_conocido_no_salta_ventana(self):
        self.dns = {FUERA: "cdn.huggingface.co"}
        self.mirar(OYE_MODELO, sale(10))
        self.assertEqual(self.avisos, [])
        self.assertEqual(len(self.v.resumen()["avisos"]), 1)

    def test_un_navegador_no_es_fuga(self):
        self.mirar(C("127.0.0.1", 8080, "0.0.0.0", 0, "ESCUCHA", 20), sale(20), pasa=70)
        self.mirar(C("127.0.0.1", 8080, "0.0.0.0", 0, "ESCUCHA", 20), sale(20))
        self.assertEqual(self.v.resumen()["avisos"], [])

    def test_tope_de_ventanas(self):
        for i in range(1, 12):
            self.dns = {"203.0.113.%d" % i: "x%d.raro%d.example" % (i, i)}
            self.mirar(OYE_MODELO, sale(10, "203.0.113.%d" % i), pasa=61)
        self.assertEqual(len(self.avisos), vigia.MAX_AVISOS_DIA)
        self.assertIn("no habrá más", self.avisos[-1][1])
        self.assertEqual(len(self.v.resumen()["avisos"]), 11)

    def test_avisos_apagados(self):
        self.v.ajustar(False)
        self.mirar(OYE_WEB, ENTRA)
        self.assertEqual((self.avisos, len(self.v.resumen()["avisos"])), ([], 1))

    def test_normal_calla(self):
        decisiones.poner(self.runs, [{"tipo": "entrada", "programa": "nginx", "puerto": 443}])
        self.mirar(OYE_WEB, ENTRA)
        self.assertEqual(self.v.resumen()["avisos"], [])

    def test_programa_nuevo_solo_tras_aprender(self):
        for _ in range(3):
            self.mirar(sale(20), pasa=86400)
        self.mirar(sale(20), sale(50, OTRO))
        r = self.v.resumen()
        self.assertEqual({p["programa"]: p["nuevo"] for p in r["programas"]}, {"brave": False, "nuevo": True})
        self.assertEqual((r["aprendiendo"], self.avisos), (False, []))
        self.assertTrue(self.v.resumen(r["dias"][-1])["aprendiendo"])

    def test_limpia_lo_viejo(self):
        self.mirar(sale(20), pasa=86400 * 40)
        self.mirar(sale(20))
        self.v.limpiar()
        self.assertEqual(len(self.v.resumen()["dias"]), 1)

    def test_solo_uno_vigila(self):
        self.assertTrue(self.v.unico())
        otro = vigia.Vigia(self.runs)
        self.assertFalse(otro.unico())
        self.v.cerrojo.close()

    def test_captura_fallida(self):
        import os
        self.pasada("2026-03-10", [t4.destino("192.0.2.1")])
        f = self.runs / "2026-03-10" / "metrics.json"
        os.utime(f, (T0, T0))
        self.assertIsNone(self.v.revisar_captura())
        self.t = T0 + 40 * 3600
        self.assertIn("10 de marzo", self.v.revisar_captura()["texto"])
        self.t += 86400
        self.assertIsNone(self.v.revisar_captura(), "la misma averia no avisa cada dia")
        self.assertEqual(len(self.avisos), 1)


    def test_no_se_avisa_de_si_misma(self):
        import os
        yo = os.getpid()
        for _ in range(3):
            self.mirar(C("127.0.0.1", 8780, "0.0.0.0", 0, "ESCUCHA", yo), sale(yo, puerto=43), pasa=70)
        r = self.v.resumen()
        self.assertEqual(([p["programa"] for p in r["programas"]], r["avisos"]), (["Atalaya"], []))

    def test_el_nombre_llega_despues(self):
        """Con la conexion ya cerrada, el nombre averiguado tambien se ve."""
        self.mirar(sale(20))
        self.v.dueno._inverso = lambda ip: "www.ejemplo.com"
        self.v.dueno.averiguar(self.v.dueno.cola.pop())
        self.assertEqual(self.v.resumen()["programas"][0]["destinos"][0]["destino"], "www.ejemplo.com")

    def test_si_windows_no_da_nombres_no_insiste(self):
        veces = []
        self.v._dns = lambda: veces.append(1) or {}
        for _ in range(20):
            self.mirar(sale(20), pasa=30)
        self.assertEqual(len(veces), 1)


class Nombrar(Base):
    def test_inverso_solo_si_se_confirma(self):
        with mock.patch.object(nombres.socket, "gethostbyaddr", lambda ip: ("WWW.google.com.", [], [])), \
                mock.patch.object(nombres.socket, "getaddrinfo", lambda n, p: [(2, 1, 6, "", (OTRO, 0))]):
            self.assertEqual(nombres.inverso(FUERA), "", "cualquiera puede llamarse google.com")
            self.assertEqual(nombres.inverso(OTRO), "www.google.com")

    def test_una_consulta_por_red_y_se_recuerda(self):
        pedidas = []
        n = nombres.Nombres(self.runs, lambda ip: "", lambda ip: pedidas.append(ip) or {"org": "Ejemplo, S.L."})
        n.averiguar(FUERA)
        n.averiguar("203.0.113.9")
        n.guardar()
        self.assertEqual((pedidas, nombres.Nombres(self.runs).de("203.0.113.9")), ([FUERA], "Ejemplo, S.L."))
        n.pedir(FUERA)
        self.assertEqual(n.cola, [])

    def test_el_registro_no_es_el_dueno(self):
        n = nombres.Nombres(self.runs, lambda ip: "", lambda ip: {"org": "RIPE Network Coordination Centre"})
        n.averiguar(FUERA)
        self.assertEqual(n.de(FUERA), "")

    def test_rangos_publicados(self):
        n = nombres.Nombres(self.runs)
        for ip, quien in (("2607:6bc0::10", "Anthropic"), ("2606:4700::6812:1835", "Cloudflare"), ("2600:1900:4110:86f::", "Google Cloud"),
                          ("149.154.167.92", "Telegram"), ("192.0.2.1", "")):
            self.assertEqual(n.de(ip), quien)
        n.pedir("2607:6bc0::10")
        self.assertEqual(n.cola, [], "lo conocido no se pregunta a nadie")

    def test_tope_al_dia(self):
        pedidas = []
        n = nombres.Nombres(self.runs, lambda ip: "", lambda ip: pedidas.append(ip) or {})
        with mock.patch.object(nombres, "MAX_WHOIS_DIA", 2):
            for i in range(5):
                n.averiguar("198.51.%d.1" % i)
        self.assertEqual(len(pedidas), 2)


class Notificar(unittest.TestCase):
    def test_el_texto_nunca_va_en_la_orden(self):
        malo = "'); calc; ('"
        with mock.patch.object(vigia.os, "name", "nt"), mock.patch.object(vigia.subprocess, "run") as r:
            r.return_value.stdout = b"OK\r\n"
            self.assertTrue(vigia.notificar("T", malo))
        import base64
        orden = base64.b64decode(r.call_args[0][0][-1]).decode("utf-16-le")
        self.assertNotIn("calc", orden)
        self.assertEqual(r.call_args[1]["env"]["ATALAYA_TEXTO"], malo)


class Decisiones(t4.Base):
    def test_base(self):
        for d, b in (("a.b.ejemplo.com", "ejemplo.com"), ("x.y.co.uk", "y.co.uk"), (FUERA, FUERA), ("2001:db8::1", "2001:db8::1"),
                     ("d1.cloudfront.net", "d1.cloudfront.net"), ("yo.github.io", "yo.github.io")):
            self.assertEqual(decisiones.base(d), b)

    def test_poner_y_quitar(self):
        i = {"tipo": "destino", "programa": "Curl.exe", "destino": "api.ejemplo.com"}
        decisiones.poner(self.runs, [i])
        lista = decisiones.poner(self.runs, [i])
        self.assertEqual(len(lista), 1)
        self.assertTrue(decisiones.es_normal(lista, "destino", programa="curl", destino="otra.ejemplo.com"))
        self.assertFalse(decisiones.es_normal(lista, "destino", programa="python", destino="api.ejemplo.com"))
        self.assertEqual(decisiones.quitar(self.runs, lista), [])

    def test_lo_que_no_vale(self):
        for malo in ([], None, [{}], [{"tipo": "todo"}], [{"tipo": "puerto", "programa": "x", "puerto": True}],
                     [{"tipo": "puerto", "programa": "x", "puerto": 70000}], [{"tipo": "destino", "programa": "Sin identificar", "destino": "a.com"}],
                     [{"tipo": "destino", "programa": "x", "destino": "a\nb"}], [{"tipo": "apagado", "puerto": 1}, {"tipo": "x"}]):
            with self.assertRaises(ValueError, msg=repr(malo)):
                decisiones.poner(self.runs, malo)
        self.assertEqual(decisiones.leer(self.runs), [])

    def test_fichero_roto(self):
        (self.runs / decisiones.FICHERO).write_text("{", encoding="utf-8")
        self.assertEqual(decisiones.leer(self.runs), [])

    def test_en_el_panel(self):
        self.pasada("2026-03-10", [t4.destino(FUERA, clase="revisar", proc="curl.exe", hosts=["api.ejemplo.com"]), t4.destino("192.0.2.1")])
        d = panel.dia(self.runs, "2026-03-10")
        self.assertEqual(d["estado"], "revisar")
        item = d["mirar"][0]["items"][0]
        decisiones.poner(self.runs, [item])
        d = panel.dia(self.runs, "2026-03-10")
        self.assertEqual((d["estado"], d["destinos"][-1]["tipo"] if d["destinos"][-1]["normal"] else d["destinos"][0]["tipo"]), ("tranquilo", "Normal para ti"))
        self.assertNotIn("sin explicar", json.dumps(d["mirar"]).lower())

    def test_una_marca_no_tapa_otra_alarma(self):
        self.pasada("2026-03-10", [t4.destino(FUERA, clase="local", proc="uno.exe", hosts=["a.example"]),
                                   t4.destino(OTRO, clase="local", proc="dos.exe", hosts=["b.example"])])
        decisiones.poner(self.runs, [{"tipo": "destino", "programa": "uno", "destino": "a.example"}])
        d = panel.dia(self.runs, "2026-03-10")
        self.assertEqual((d["estado"], d["cifras"][0]["valor"]), ("alarma", "1"))
        self.assertIn("dos", d["texto"])


class Servidor(Base):
    def setUp(self):
        super().setUp()
        self.pasada("2026-03-10", [t4.destino("192.0.2.1")])
        for obj, n, v in ((atalaya, "RUNS", self.runs), (atalaya, "LOCK", self.runs / ".run.lock"), (atalaya, "_VIGIAS", {str(self.runs): self.v}),
                          (atalaya, "netwatch_vivo", lambda: False), (arranque, "activo", lambda: False)):
            p = mock.patch.object(obj, n, v)
            p.start()
            self.addCleanup(p.stop)
        s = atalaya.ThreadingHTTPServer(("127.0.0.1", 0), atalaya.Handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.u = "http://127.0.0.1:%d" % s.server_address[1]

    def pide(self, ruta, cuerpo=None):
        r = urllib.request.Request(self.u + ruta, None if cuerpo is None else json.dumps(cuerpo).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=10) as f:
                return f.status, json.load(f)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.load(e)

    def test_de_punta_a_punta(self):
        self.mirar(OYE_WEB, ENTRA)
        p = self.pide("/api/panel")[1]
        self.assertEqual((len(p["vigia"]["avisos"]), p["version"]), (1, informe.VERSION))
        v = self.pide("/api/vigilancia")[1]
        self.assertEqual((len(v["avisos"]), v["normales"], v["arranque"]), (1, [], False))
        self.assertEqual(self.pide("/api/normal", {"items": [v["avisos"][0]["item"]]})[0], 200)
        self.assertEqual(self.pide("/api/panel")[1]["vigia"]["avisos"], [])
        self.assertTrue(self.pide("/api/vigilancia")[1]["avisos"][0]["normal"])
        self.pide("/api/normal/quitar", {"items": self.pide("/api/vigilancia")[1]["normales"]})
        self.assertEqual(len(self.pide("/api/panel")[1]["vigia"]["avisos"]), 1)

    def test_ajustes(self):
        self.assertEqual(self.pide("/api/vigilancia/ajustes", {"avisos": False})[0], 200)
        self.assertFalse(self.pide("/api/vigilancia")[1]["ajustes"]["avisos"])
        with mock.patch.object(arranque, "poner") as p:
            self.pide("/api/vigilancia/ajustes", {"arranque": True})
        p.assert_called_once_with(True)
        for malo in ({}, {"avisos": 1}, {"otro": True}):
            self.assertEqual(self.pide("/api/vigilancia/ajustes", malo)[0], 400)

    def test_entradas_malas(self):
        self.assertEqual(self.pide("/api/vigilancia?fecha=../x")[0], 400)
        self.assertEqual(self.pide("/api/normal", {"items": [{"tipo": "x"}]}), (400, {"ok": False, "reason": "Tipo no válido."}))

    def test_ayuda_de_la_pantalla(self):
        self.mirar(OYE_WEB, ENTRA, sale(20))
        c = ayuda.contexto_vigilancia(self.v.resumen())
        for trozo in ("brave: 1 destinos", "Avisos pendientes: 1", "nginx"):
            self.assertIn(trozo, c)
        visto = []
        with mock.patch.object(atalaya, "llm_state", lambda *a: {"available": True, "model": "m"}), \
                mock.patch.object(atalaya, "_llm_post", lambda r, b, **k: visto.append(b) or {"choices": [{"message": {"content": "Bien."}}]}):
            self.pide("/api/explicar", {"vista": "vigilancia", "pregunta": "¿algo raro?"})
        self.assertIn("«Vigilancia»", visto[0]["messages"][1]["content"])


class Informe(Base):
    def test_cuenta_el_dia_anterior(self):
        self.mirar(OYE_WEB, ENTRA, sale(20))
        self.pasada("2026-03-11", [t4.destino("192.0.2.1")])
        base = informe.generar(self.runs, "2026-03-11", pdf=False)
        t = Path(base + ".md").read_text(encoding="utf-8")
        self.assertIn("¿Y el resto del día?", t)
        self.assertIn("Hubo 1 aviso", t)
        self.pasada("2026-03-20", [t4.destino("192.0.2.1")])
        t = Path(informe.generar(self.runs, "2026-03-20", pdf=False) + ".md").read_text(encoding="utf-8")
        self.assertNotIn("resto del día?", t)


if __name__ == "__main__":
    unittest.main()

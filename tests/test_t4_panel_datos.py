"""Tanda 4: lo que el panel ensena se decide aqui, con palabras de persona. Datos inventados."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import border_watch as bw  # noqa: E402
import panel  # noqa: E402
import test_t2_panel as t2  # noqa: E402


def destino(ip, clase="esperado", proc="", sale=100, entra=50, port=443, **k):
    d = {"ip": ip, "port": port, "class": clase, "proc": proc, "bytes_out": sale, "bytes_in": entra,
         "sni": [], "hosts": [], "dns": [], "local_ports": [50000]}
    d.update(k)
    return d


def det(nombre, estado, nota="", **f):
    return {"name": nombre, "status": estado, "note": nota, "findings": [f] if f else []}


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.runs = Path(t.name)

    def pasada(self, dia, destinos=None, dets=(), ports=(), services=(), rechazos=10, nueva=True, packets=None,
               ventana=60, ficheros=()):
        d = self.runs / dia
        d.mkdir()
        m = {"day": dia, "window_s": ventana, "frames": len(dia) + rechazos, "bytes": 1,
             "tcp": {"syn": 100, "refusals": rechazos}, "loopback_only": {"refusals": rechazos},
             "detectors": list(dets), "ports": list(ports), "services": list(services), "http": {},
             "fingerprint": dia}
        if nueva:
            m["normal"] = {"dias": 5, "rechazos_min": 40.0}
        (d / "metrics.json").write_text(json.dumps(m), encoding="utf-8")
        if destinos is not None:
            (d / "border.json").write_text(json.dumps({
                "packets": len(destinos) if packets is None else packets, "destinations": destinos,
                "policy": {"alerts": [{"severity": "alta" if x["class"] in ("local", "entrante") else "media"}
                                      for x in destinos if x["class"] in ("local", "entrante", "revisar")]}}),
                encoding="utf-8")
        (d / "selfcheck.txt").write_text("TODO CUADRA", encoding="utf-8")
        for f in ficheros:
            (d / f).write_text("x", encoding="utf-8")
        return panel.dia(self.runs, dia)


class Frase(Base):
    def test_tranquilo(self):
        v = self.pasada("2026-01-05", [destino("192.0.2.1"), destino("192.0.2.2", "menor", "chrome")])
        self.assertEqual((v["estado"], v["titulo"]), ("tranquilo", "Nada sin explicar cruzó la frontera"))
        self.assertIn("2 destinos", v["texto"])
        self.assertIn("En 1 no se pudo saber qué programa fue", v["texto"])
        self.assertEqual(v["cifras"], [{"valor": "0", "que": "sin explicar"}, {"valor": "2", "que": "destinos"},
                                       {"valor": "60 s", "que": "vigilados"}])

    def test_ciega_y_sin_captura(self):
        a = self.pasada("2026-01-05", [])
        b = self.pasada("2026-01-06", None)
        for v in (a, b):
            self.assertEqual((v["estado"], v["titulo"]), ("ciega", "Este día no se pudo mirar Internet"))
            self.assertEqual(v["cifras"][0], {"valor": "Sin datos", "que": "de Internet"})
            self.assertEqual(v["mirar"][0]["nivel"], "aviso")
            self.assertEqual(v["procesos"], [])

    def test_sin_explicar(self):
        v = self.pasada("2026-01-05", [destino("192.0.2.1", "revisar", "x"), destino("192.0.2.2", "revisar", "x")])
        self.assertEqual((v["estado"], v["titulo"]), ("revisar", "Hay 2 destinos sin explicar"))
        self.assertEqual(v["cifras"][0]["valor"], "2")
        v = self.pasada("2026-01-06", [destino("192.0.2.1", "revisar", "x")])
        self.assertEqual(v["titulo"], "Hay un destino sin explicar")

    def test_fuga(self):
        v = self.pasada("2026-01-05", [destino("192.0.2.1", sale=9_000_000),
                                       destino("203.0.113.24", "local", "llama-server", 2_100_000, 18_400)])
        self.assertEqual((v["estado"], v["titulo"]), ("alarma", "Un programa local salió a Internet"))
        for t in ("llama-server", "2,1 MB", "203.0.113.24"):
            self.assertIn(t, v["texto"])
        self.assertEqual(v["mirar"][0]["nivel"], "alarma")
        self.assertEqual(v["mirar"][0]["ir"], "frontera")
        self.assertTrue(v["procesos"][0]["alarma"])                      # la alarma va la primera
        self.assertEqual(v["destinos"][0]["destino"], "203.0.113.24")

    def test_entrada(self):
        v = self.pasada("2026-01-05", [destino("203.0.113.9", "entrante", port=40000, local_ports=[3389])])
        self.assertEqual(v["titulo"], "Alguien intentó entrar desde Internet")
        self.assertIn("3389", v["texto"])
        self.assertNotIn("40000", v["texto"])

    def test_dia_que_no_existe(self):
        self.assertIsNone(panel.dia(self.runs, "2026-01-05"))


class Trafico(Base):
    def test_por_programa(self):
        ds = [destino("192.0.2.%d" % i, proc="p%d" % i, sale=1000 - i, entra=0) for i in range(10)]
        ds += [destino("192.0.2.50", proc="p0", sale=5, entra=7), destino("192.0.2.51", sale=1, entra=1)]
        v = self.pasada("2026-01-05", ds)
        p = v["procesos"]
        self.assertEqual(p[0], {"nombre": "p0", "sale": 1005, "entra": 7, "alarma": False})
        self.assertEqual(len(p), 9)
        self.assertEqual(p[-1]["nombre"], "Otros 3")
        self.assertEqual(sum(x["sale"] for x in p), sum(d["bytes_out"] for d in ds))
        self.assertEqual(sum(x["entra"] for x in p), sum(d["bytes_in"] for d in ds))

    def test_sin_identificar(self):
        v = self.pasada("2026-01-05", [destino("192.0.2.1")])
        self.assertEqual(v["procesos"][0]["nombre"], "Sin identificar")

    def test_destinos(self):
        v = self.pasada("2026-01-05", [
            destino("192.0.2.1", sni=["a.example"], proc="chrome", sale=10, entra=5),
            destino("192.0.2.2", "menor", name="b.example", sale=300, entra=0),
            destino("192.0.2.3", port=53, dns=["1.0.0.127.in-addr.arpa"], sale=1, entra=1),
            destino("192.0.2.4", "revisar", sale=1, entra=0)])
        self.assertEqual([(d["destino"], d["tipo"]) for d in v["destinos"]],
                         [("192.0.2.4", "Sin explicar"), ("b.example", "Poco volumen"),
                          ("a.example", "Uso normal"), ("Servidor DNS", "Uso normal")])
        self.assertEqual(v["destinos"][2], {"destino": "a.example", "ip": "192.0.2.1", "puerto": 443,
                                            "programa": "chrome", "tipo": "Uso normal", "item": None, "normal": False, "ia": False, "sale": 10, "entra": 5})


class Comprobaciones(Base):
    def test_nombres_y_estados(self):
        v = self.pasada("2026-01-05", [destino("192.0.2.1")], [
            det("procesos puente", "ok"), det("rechazos", "warn", "99,0 por minuto; lo normal son 40,0 (5 dias)"),
            det("abuso en localhost", "no_evaluable", "faltan dias comparables: hay 0 de 3"),
            det("higiene: sondeo a puertos cerrados", "alert", ports=[{"port": 81, "syn": 5}, {"port": 82, "syn": 7}])])
        c = {x["nombre"]: x for x in v["comprobaciones"]}
        self.assertEqual({n: x["estado"] for n, x in c.items()}, {
            "Programas que hablan dentro y fuera": "Sin novedad", "Rechazos": "Revisar",
            "Accesos denegados": "Sin datos", "Servicios apagados": "Alarma"})
        self.assertEqual(c["Servicios apagados"]["por"], "12 intentos a 2 puertos sin nadie detrás.")
        self.assertIn("faltan días comparables", c["Accesos denegados"]["por"].lower())
        self.assertTrue(all(x["por"] for x in c.values()))

    def test_frases_con_los_datos_del_detector(self):
        v = self.pasada("2026-01-05", [destino("192.0.2.1"), destino("192.0.2.2", "revisar")], [
            det("destinos externos", "warn", "2 destinos en la frontera: 0 alta, 1 media", frontera={}),
            det("rechazos", "warn", "x", refusals=9, por_minuto=175.3, normal=77.56),
            det("abuso en localhost", "ok", "x", por_minuto=2.0, normal=4.0),
            det("puertos en escucha", "ok", "96 en escucha; 0 fuera de loopback nunca vistos en 12 dias", new=[])])
        self.assertEqual([c["por"] for c in v["comprobaciones"]], [
            "2 destinos: 0 alarmas y 1 sin explicar.",
            "175,3 por minuto. Lo normal son 77,6.",
            "96 en escucha; 0 visibles desde tu red que no se habían visto en 12 días",
            "2,0 por minuto. Lo normal son 4,0."])

    def test_mirar_tres_como_mucho(self):
        ds = [det(n, "warn", "nota") for n in ("procesos puente", "puertos en escucha", "abuso en localhost",
                                                "higiene: fallback IPv6", "rechazos")]
        v = self.pasada("2026-01-05", [destino("192.0.2.1")], ds)
        self.assertEqual((len(v["mirar"]), v["mirar_mas"]), (3, 2))
        self.assertEqual(v["mirar"][0]["que"], "Un programa nuevo habla dentro y fuera")
        for m in v["mirar"]:
            self.assertEqual(set(m), {"que", "por", "nivel", "ir", "items"})

    def test_pasada_antigua_no_presume(self):
        """Antes de la tanda 3 los estados no eran fiables: no se ensenan como buenos."""
        v = self.pasada("2026-01-05", [destino("192.0.2.1")], [det("higiene: ventana TCP", "ok")], nueva=False)
        self.assertEqual([c["estado"] for c in v["comprobaciones"]], ["Sin datos"])

    def test_puertos_y_servicios(self):
        d = self.runs / "2026-01-05"
        v = self.pasada("2026-01-05", [destino("192.0.2.1")], ports=[
            {"port": 81, "syn": 9, "refusals": 9}, {"port": 5432, "syn": 9, "refusals": 4},
            {"port": 90, "syn": 3, "refusals": 0}],
            services=[{"port": 8780, "conns": 2, "total": 10, "down": 9}, {"port": 7000, "conns": 1, "total": 99, "down": 90}])
        self.assertEqual(v["puertos"], [{"puerto": 81, "servicio": "Apagado", "intentos": 9, "rechazos": 9},
                                        {"puerto": 5432, "servicio": "PostgreSQL de Splunk", "intentos": 9, "rechazos": 4}])
        self.assertEqual([(s["puerto"], s["servicio"], s["servido"]) for s in v["servicios"]],
                         [(7000, "Sin nombre", 90), (8780, "Atalaya", 9)])
        (d / "sockets_start.csv").write_text("host,proto,local_addr,local_port,remote_addr,remote_port,state,pid\n"
                                             "h,tcp,127.0.0.1,7000,0.0.0.0,0,LISTENING,12\n", encoding="utf-8")
        (d / "processes.csv").write_text("pid,name,exe_path,started,mem_kb\n12,motor.exe,,,1\n", encoding="utf-8")
        self.assertEqual(panel.dia(self.runs, "2026-01-05")["servicios"][0]["servicio"], "motor")


    def test_formato_antiguo(self):
        """Las primeras pasadas no traen todas las claves."""
        v = self.pasada("2026-01-05", [], ports=[{"port": 81}], services=[{"port": 7000, "down": 5}])
        self.assertEqual(v["servicios"], [{"puerto": 7000, "servicio": "Sin nombre", "conexiones": 0, "servido": 5}])
        self.assertEqual(v["puertos"], [])


class Clases(unittest.TestCase):
    def clase(self, **k):
        d = destino("192.0.2.1", None, **k)
        d["ratio"] = d["bytes_out"] / max(d["bytes_in"], 1)
        bw.classify([d], {}, {})
        return d["class"]

    def test_una_consulta_sin_respuesta_no_es_sospechosa(self):
        self.assertEqual(self.clase(port=53, sale=299, entra=0), "menor")
        self.assertEqual(self.clase(port=443, sale=9_999, entra=0), "menor")

    def test_subir_mucho_sin_recibir_si(self):
        self.assertEqual(self.clase(port=443, sale=10_000, entra=0), "revisar")
        self.assertEqual(self.clase(port=4444, sale=299, entra=0), "revisar")

    def test_conocidos(self):
        for h in ("claude.ai", "variations.brave.com", "beacons3.gvt2.com", "discovery.syncthing.net"):
            self.assertEqual(self.clase(sni=[h], sale=10, entra=10), "esperado", h)
        self.assertEqual(self.clase(sni=["noclaude.ai"], sale=10, entra=10), "menor")


class Historial(Base):
    def test_lista_de_dias(self):
        self.pasada("2026-01-04", [], rechazos=30, ventana=120)
        self.pasada("2026-01-05", [destino("192.0.2.1")], ficheros=["informe_ejecutivo_dia2026-01-05.pdf"])
        self.pasada("2026-01-05-manual", None)
        h = panel.dias(self.runs)
        self.assertEqual([x["dir"] for x in h], ["2026-01-05-manual", "2026-01-05", "2026-01-04"])
        self.assertLessEqual({"dir": "2026-01-05", "fecha": "2026-01-05", "manual": False, "rechazos_min": 10.0,
                                "internet": "ok", "destinos": 1, "ventana_s": 60, "control": True,
                                "pdf": "informe_ejecutivo_dia2026-01-05.pdf", "md": None}.items(), h[1].items())
        self.assertEqual((h[2]["rechazos_min"], h[2]["internet"]), (15.0, "ciega"))
        self.assertEqual((h[0]["manual"], h[0]["internet"]), (True, "sin_captura"))


class Servidor(t2.Servidor):
    """Hereda el servidor de prueba de la tanda 2 (y repite sus comprobaciones de seguridad)."""

    def test_api_panel(self):
        (self.runs / "2026-01-02").mkdir()
        (self.runs / "2026-01-02" / "metrics.json").write_text(json.dumps(
            {"day": "2026-01-02", "window_s": 60, "tcp": {"refusals": 6}}), encoding="utf-8")
        r, d = self.pedir("GET", "/api/panel")
        v = json.loads(d)
        self.assertEqual(r.status, 200)
        self.assertLessEqual({"dia", "dias", "normal_min", "tarea", "corriendo", "disco_mb", "generado"}, set(v))
        self.assertEqual(v["dia"]["dir"], "2026-01-02")
        self.assertEqual(self.pedir("GET", "/api/panel?dia=2026-01-02")[0].status, 200)
        for malo in ("2026-01-09", "..%2F..", "2026-01-02%2F.."):
            self.assertEqual(self.pedir("GET", "/api/panel?dia=" + malo)[0].status, 404, malo)

    def test_api_panel_vacio(self):
        r, d = self.pedir("GET", "/api/panel")
        self.assertEqual((r.status, json.loads(d)["dia"], json.loads(d)["dias"]), (200, None, []))


class Atribucion(unittest.TestCase):
    def test_las_muestras_ponen_nombre(self):
        """Una conexion corta no sale en el censo inicial, pero si en las muestras."""
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            (t / "s.csv").write_text("host,proto,local_addr,local_port,remote_addr,remote_port,state,pid\n"
                                     "h,tcp,192.168.1.5,1000,192.0.2.1,443,ESTABLISHED,1\n", encoding="utf-8")
            (t / "p.csv").write_text("pid,name,exe_path,started,mem_kb\n1,a.exe,,,1\n2,b.exe,,,1\n", encoding="utf-8")
            (t / "m.csv").write_text("ts,proto,local_addr,local_port,remote_addr,remote_port,state,pid\n"
                                     "0,tcp,192.168.1.5,1000,192.0.2.1,443,ESTABLISHED,2\n"
                                     "5,tcp,192.168.1.5,2000,192.0.2.2,443,ESTABLISHED,2\n"
                                     "5,tcp,192.168.1.5,3000,192.0.2.3,443,TIME_WAIT,0\n", encoding="utf-8")
            puertos, info = bw.load_proc_map(str(t / "s.csv"), str(t / "p.csv"), str(t / "m.csv"))
            self.assertEqual(puertos, {1000: "1", 2000: "2"})            # el censo manda sobre las muestras
            self.assertEqual(info["2"]["name"], "b.exe")
            self.assertEqual(bw.load_proc_map(str(t / "s.csv"), str(t / "p.csv"))[0], {1000: "1"})

    def test_la_pasada_diaria_las_usa(self):
        ps = (RAIZ / "run_daily.ps1").read_text(encoding="utf-8")
        i = ps.index("--from-tsv")
        self.assertIn("socket_samples.csv", ps[i - 700:i + 300])
        self.assertIn('"--samples"', ps[i - 700:i + 300])


if __name__ == "__main__":
    unittest.main()

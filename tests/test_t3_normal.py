"""Tanda 3: los avisos se comparan con lo normal de varios dias. Datos inventados."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import analyze_watch as aw  # noqa: E402
import border_watch as bw  # noqa: E402
import normal  # noqa: E402


def dia(runs, nombre, rechazos, ventana=60, denegados=0, info=True, puentes=(), puertos=(22,), lo=True):
    d = Path(runs) / nombre
    d.mkdir(parents=True)
    m = {"day": nombre, "window_s": ventana, "http": {"401_403": denegados},
         "tcp": {"refusals": rechazos + (500 if lo else 0)},
         "detectors": [{"name": "procesos puente", "status": "warn",
                        "findings": [{"name": p, "severity": "media"} for p in puentes]}]}
    if lo:
        m["loopback_only"] = {"refusals": rechazos}
    if info:
        m["info_frames"] = 10
    (d / "metrics.json").write_text(json.dumps(m), encoding="utf-8")
    filas = "".join("pc,tcp,0.0.0.0,%d,0.0.0.0,0,LISTENING,1\n" % p for p in puertos)
    (d / "sockets_start.csv").write_text(
        "host,proto,local_addr,local_port,remote_addr,remote_port,state,pid\n" + filas, encoding="utf-8")
    return d


def metricas(**k):
    m = {"public_destinations": [], "scope": "loopback+external", "external_frames": 9, "window_s": 60,
         "frames": 1000, "info_frames": 900, "ports": [], "services": [], "flows": [],
         "http": {"401_403": 0}, "tls": {"sni": []},
         "tcp": {"refusals": 10, "syn": 20, "zerowindow": 0, "windowfull": 0},
         "ipv6_fallback": {"seconds_lost": 0, "slow_cycles": 0, "cycles": 0, "by_port": {}}}
    m.update(k)
    return m


NORMAL = {"dias": 5, "rechazos_min": 60.0, "dias_denegados": 5, "denegados_min": 4.0,
          "puentes": ["python.exe"], "puertos": [22, 8080]}


class Historial(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.runs = Path(t.name)

    def test_solo_pasadas_diarias_y_anteriores(self):
        for n in ("2026-01-01", "2026-01-02", "2026-01-02-manual", "2026-01-03", "2026-01-04"):
            dia(self.runs, n, 10)
        (self.runs / "2026-01-00x").mkdir()
        h = normal.historial(self.runs, "2026-01-03-manual")
        self.assertEqual([m["day"] for m in h], ["2026-01-02", "2026-01-01"])

    def test_tope_de_dias(self):
        for i in range(1, 21):
            dia(self.runs, "2026-01-%02d" % i, 10)
        h = normal.historial(self.runs, "2026-01-21")
        self.assertEqual(len(h), 14)
        self.assertEqual(h[0]["day"], "2026-01-20")

    def test_fichero_roto_no_rompe(self):
        dia(self.runs, "2026-01-01", 10)
        (self.runs / "2026-01-02").mkdir()
        (self.runs / "2026-01-02" / "metrics.json").write_text("{", encoding="utf-8")
        self.assertEqual(len(normal.historial(self.runs, "2026-01-03")), 1)

    def test_mediana_por_minuto(self):
        dia(self.runs, "2026-01-01", 60, ventana=120)            # 30 por minuto
        dia(self.runs, "2026-01-02", 50)                         # 50
        dia(self.runs, "2026-01-03", 900)                        # un dia raro no arrastra lo normal
        dia(self.runs, "2026-01-04", 70, lo=False)               # formato antiguo, sin loopback_only
        n = normal.calcular(normal.historial(self.runs, "2026-01-05"))
        self.assertEqual((n["dias"], n["rechazos_min"]), (4, 60.0))

    def test_denegados_solo_con_columna_info(self):
        """Antes del 24/12 se contaban a medias: esos dias no sirven para comparar."""
        dia(self.runs, "2026-01-01", 1, denegados=100, info=False)
        dia(self.runs, "2026-01-02", 1, denegados=6)
        n = normal.calcular(normal.historial(self.runs, "2026-01-03"))
        self.assertEqual((n["dias_denegados"], n["denegados_min"]), (1, 6.0))

    def test_puentes_y_puertos_conocidos(self):
        dia(self.runs, "2026-01-01", 1, puentes=("b.exe",), puertos=(22, 80))
        dia(self.runs, "2026-01-02", 1, puentes=("a.exe", "b.exe"), puertos=(443,))
        n = normal.calcular(normal.historial(self.runs, "2026-01-03"))
        self.assertEqual((n["puentes"], n["puertos"]), (["a.exe", "b.exe"], [22, 80, 443]))

    def test_sin_historial(self):
        n = normal.calcular([])
        self.assertEqual(n, {"dias": 0, "rechazos_min": None, "dias_denegados": 0,
                             "denegados_min": None, "puentes": [], "puertos": []})


class Detectores(unittest.TestCase):
    def ver(self, nombre, m=None, norm=NORMAL, sockets=None, base=None, samples=None, procs=None):
        det = aw.detect(m or metricas(), base, sockets or {"available": False}, procs or {}, samples, norm)
        return next(d for d in det if d["name"] == nombre)

    def test_rechazos(self):
        def r(n):
            return self.ver("rechazos", metricas(tcp={"refusals": n, "syn": n, "zerowindow": 0, "windowfull": 0}))
        self.assertEqual(r(120)["status"], "ok")
        self.assertEqual(r(121)["status"], "warn")
        self.assertIn("60", r(121)["note"])

    def test_rechazos_sin_tres_dias(self):
        self.assertEqual(self.ver("rechazos", norm=dict(NORMAL, dias=2))["status"], "no_evaluable")
        self.assertEqual(self.ver("rechazos", norm=None)["status"], "no_evaluable")

    def test_denegados(self):
        def r(n, **k):
            return self.ver("abuso en localhost", metricas(http={"401_403": n}), dict(NORMAL, **k))["status"]
        self.assertEqual(r(8), "ok")
        self.assertEqual(r(9), "warn")
        self.assertEqual(r(9, dias_denegados=2), "no_evaluable")

    def test_ventana_tcp_por_proporcion(self):
        def r(n):
            return self.ver("higiene: ventana TCP",
                            metricas(tcp={"refusals": 0, "syn": 0, "zerowindow": n, "windowfull": 0}))["status"]
        self.assertEqual(r(10), "ok")       # 1 % justo
        self.assertEqual(r(11), "warn")

    def test_puertos_en_escucha(self):
        def s(*pares):
            return {"available": True, "listeners": [
                {"proto": "tcp", "addr": a, "port": p, "pid": 1} for a, p in pares]}
        v = lambda x, **k: self.ver("puertos en escucha", sockets=x, **k)
        self.assertEqual(v(s(("0.0.0.0", 22), ("0.0.0.0", 8080)))["status"], "ok")
        self.assertEqual(v(s(("127.0.0.1", 9999)))["status"], "ok")          # solo local
        self.assertEqual(v(s(("0.0.0.0", 50123)))["status"], "ok")           # efimero
        d = v(s(("0.0.0.0", 9999), ("0.0.0.0", 22)))
        self.assertEqual(d["status"], "warn")
        self.assertEqual([x["port"] for x in d["findings"][0]["new"]], [9999])
        self.assertEqual(v(s(("0.0.0.0", 22)), norm=dict(NORMAL, puertos=[]))["status"], "no_evaluable")

    def puente(self, nombre, puerto=443):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "s.csv"
            f.write_text("ts,proto,local_addr,local_port,remote_addr,remote_port,state,pid\n"
                         "0,tcp,127.0.0.1,1,127.0.0.1,8080,ESTABLISHED,10\n"
                         "0,tcp,192.168.1.5,2,8.8.8.8,%d,ESTABLISHED,10\n" % puerto, encoding="utf-8")
            return self.ver("procesos puente", samples=str(f), procs={10: {"name": nombre}})["status"]

    def test_puentes(self):
        self.assertEqual(self.puente("chrome.exe"), "ok")
        self.assertEqual(self.puente("python.exe"), "ok")        # ya visto otros dias
        self.assertEqual(self.puente("raro.exe"), "warn")        # nuevo
        self.assertEqual(self.puente("python.exe", 4444), "alert")

    def test_destinos_segun_la_frontera(self):
        def r(**f):
            return self.ver("destinos externos", metricas(public_destinations=["8.8.8.8"], frontera=f))["status"]
        self.assertEqual(r(destinos=5, alta=0, media=0), "ok")   # destinos nuevos conocidos no avisan
        self.assertEqual(r(destinos=5, alta=0, media=2), "warn")
        self.assertEqual(r(destinos=5, alta=1, media=0), "alert")


class Frontera(unittest.TestCase):
    def test_entrante_dice_el_puerto_local(self):
        rows = [{"t": 0.0, "src": "8.8.8.8", "dst": "192.168.1.5", "sp": 40000, "dp": 3389, "proto": "TCP",
                 "len": 60, "sni": "", "dns": "", "host": "", "uri": "", "code": "", "flags": "0x0002",
                 "dns_a": "", "dns_aaaa": ""}]
        dests, _, _ = bw.analyze(rows)
        alertas, _ = bw.classify(dests, {}, {})
        self.assertEqual(alertas[0]["type"], "entrante")
        self.assertIn("3389", alertas[0]["detail"])
        self.assertNotIn("40000", alertas[0]["detail"])

    def test_vecino_ipv6_no_es_internet(self):
        """Los moviles y PC de casa tienen IPv6 publica con el mismo prefijo /64 que este equipo."""
        antes = set(bw.LOCAL_IPS)
        self.addCleanup(lambda: (bw.LOCAL_IPS.clear(), bw.LOCAL_IPS.update(antes)))
        bw.LOCAL_IPS.clear()
        bw.LOCAL_IPS.update({"2a00:1450:1:2::10", "192.168.1.5"})
        self.assertEqual(bw.ipclass("2a00:1450:1:2::99"), "private")
        self.assertEqual(bw.ipclass("2a00:1450:1:3::99"), "public")
        self.assertEqual(bw.ipclass("2a00:1450:1:2::10"), "self")


class Pasada(unittest.TestCase):
    """La orden completa: Internet y loopback por separado, y las pruebas manuales no fijan lo normal."""
    COLS = ("frame.time_relative ip.src ipv6.src ip.dst ipv6.dst tcp.srcport tcp.dstport udp.srcport "
            "udp.dstport tcp.flags tcp.seq tcp.ack tcp.len frame.len _ws.col.protocol _ws.col.info "
            "http.request.uri http.response.code tls.handshake.extensions_server_name").split()

    def tsv(self, ruta, ip, puerto, n, sni=""):
        L = ["\t".join(self.COLS)]
        for i in range(n):
            L.append("\t".join([str(i), "127.0.0.1", "", ip, "", str(50000 + i), str(puerto), "", "", "0x0002",
                                "0", "0", "0", "60", "TCP", "x [SYN] Seq=0 Len=0", "", "", ""]))
            L.append("\t".join([str(i + .1), ip, "", "127.0.0.1", "", str(puerto), str(50000 + i), "", "",
                                "0x0014", "1", "1", "0", "60", "TCP", "x [RST, ACK] Seq=1 Ack=1 Win=0 Len=0",
                                "", "", sni]))
        ruta.write_text("\n".join(L) + "\n", encoding="utf-8")

    def lanzar(self, nombre):
        with tempfile.TemporaryDirectory() as t:
            runs = Path(t) / "runs"
            for i in range(1, 5):
                dia(runs, "2026-01-%02d" % i, 5)
            out = runs / nombre
            out.mkdir()
            self.tsv(out / "loopback.tsv", "127.0.0.1", 8105, 6)
            self.tsv(out / "external.tsv", "8.8.8.8", 443, 3, sni="ejemplo.org")
            (out / "border.json").write_text(json.dumps({
                "packets": 6, "destinations": [{}, {}],
                "policy": {"alerts": [{"severity": "media"}]}}), encoding="utf-8")
            base = runs / "baseline.json"
            r = subprocess.run([sys.executable, str(RAIZ / "analyze_watch.py"), "--day", nombre, "--loopback",
                                str(out / "loopback.tsv"), "--external", str(out / "external.tsv"), "--out",
                                str(out), "--baseline", str(base), "--update-baseline"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r.returncode, 0, r.stdout[-400:] + r.stderr[-400:])
            return json.loads((out / "metrics.json").read_text(encoding="utf-8")), base.exists()

    def test_por_separado(self):
        m, linea = self.lanzar("2026-01-05")
        self.assertEqual((m["tcp"]["syn"], m["tcp"]["refusals"], m["frames"]), (6, 6, 12))
        self.assertEqual([p["port"] for p in m["ports"]], [8105])
        self.assertEqual((m["externa"]["frames"], m["externa"]["syn"], m["externa"]["refusals"]), (6, 3, 3))
        self.assertEqual(m["public_destinations"], ["8.8.8.8"])
        self.assertEqual(m["tls"]["sni"], ["ejemplo.org"])
        self.assertEqual(m["normal"]["dias"], 4)
        self.assertEqual(m["frontera"], {"destinos": 2, "alta": 0, "media": 1})
        self.assertTrue(linea)

    def test_una_prueba_manual_no_cambia_la_linea_base(self):
        self.assertFalse(self.lanzar("2026-01-05-manual")[1])


if __name__ == "__main__":
    unittest.main()

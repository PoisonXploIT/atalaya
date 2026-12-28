"""Tanda 1: ningun detector puede decir "ok" si no tuvo datos que mirar.

Datos inventados (IP de documentacion), sin red y sin tshark.
    python -m unittest discover -s tests -v
"""
import csv
import os
import sys
import tempfile
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
import analyze_watch as aw  # noqa: E402

COLS = ["frame.time_relative", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport",
        "tcp.dstport", "udp.srcport", "udp.dstport", "tcp.flags", "tcp.seq", "tcp.ack",
        "tcp.len", "frame.len", "PROTO", "INFO", "http.request.uri", "http.response.code",
        "tls.handshake.extensions_server_name"]


def fila(t, sp, dp, flags, seq, ack, tlen, info, src="127.0.0.1", dst="127.0.0.1"):
    return [t, src, "", dst, "", sp, dp, "", "", flags, seq, ack, tlen, 44 + tlen, "TCP",
            info, "", "", ""]


def conversacion(flecha):
    f = flecha
    return [
        fila(0.0, 50001, 8080, "0x0002", 0, 0, 0, "50001 %s 8080 [SYN] Seq=0 Win=65535 Len=0" % f),
        fila(0.1, 8080, 50001, "0x0012", 0, 1, 0, "8080 %s 50001 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0" % f),
        fila(0.2, 50001, 8080, "0x0018", 1, 1, 100, "50001 %s 8080 [PSH, ACK] Seq=1 Ack=1 Win=255 Len=100" % f),
        fila(0.3, 8080, 50001, "0x0018", 1, 101, 900, "8080 %s 50001 [PSH, ACK] Seq=1 Ack=101 Win=255 Len=900" % f),
        fila(0.4, 50001, 8080, "0x0010", 101, 901, 0, "[TCP ZeroWindow] 50001 %s 8080 [ACK] Seq=101 Ack=901 Win=0 Len=0" % f),
        fila(0.5, 50001, 8080, "0x0010", 100, 901, 0, "[TCP Keep-Alive] 50001 %s 8080 [ACK] Seq=100 Ack=901 Win=255 Len=0" % f),
    ]


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name

    def tsv(self, filas, info="_ws.col.info", proto="_ws.col.protocol", nombre="loopback.tsv"):
        ruta = os.path.join(self.dir, nombre)
        cab = [{"PROTO": proto, "INFO": info}.get(c, c) for c in COLS]
        with open(ruta, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh, delimiter="\t")
            w.writerow(cab)
            w.writerows(filas)
        return ruta

    def metricas(self, ruta, scope="loopback"):
        fmt, rows = aw.load_capture(ruta)
        self.assertEqual(fmt, "tsv")
        return aw.compute_metrics(rows, scope, fmt)

    def muestras(self, filas):
        ruta = os.path.join(self.dir, "socket_samples.csv")
        with open(ruta, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["ts", "proto", "local_addr", "local_port", "remote_addr",
                        "remote_port", "state", "pid"])
            w.writerows(filas)
        return ruta

    def detector(self, m, nombre, samples=None):
        det = aw.detect(m, None, {"available": False}, {}, samples)
        return next(d for d in det if d["name"] == nombre)


class ColumnaInfo(Base):
    def comprobar(self, ruta):
        m = self.metricas(ruta)
        self.assertEqual(m["services"], [{"port": 8080, "conns": 1, "flows": 1, "up": 100,
                                          "down": 900, "total": 1000}])
        self.assertEqual(m["tcp"]["zerowindow"], 1)
        self.assertEqual(m["tcp"]["keepalive"], 1)
        self.assertEqual(self.detector(m, "higiene: ventana TCP")["status"], "warn")

    def test_nombre_en_minusculas(self):
        """tshark 4.4+ escribe _ws.col.info; el codigo solo leia _ws.col.Info."""
        self.comprobar(self.tsv(conversacion("\u2192")))

    def test_nombre_antiguo_sigue_valiendo(self):
        self.comprobar(self.tsv(conversacion("\u2192"), info="_ws.col.Info",
                                proto="_ws.col.Protocol"))

    def test_flecha_estropeada_se_repara(self):
        """PowerShell guarda la flecha como tres caracteres raros (UTF-8 leido como cp850)."""
        rota = "\u2192".encode("utf-8").decode("cp850")
        ruta = self.tsv(conversacion(rota))
        _, rows = aw.load_capture(ruta)
        self.assertTrue(all("\u2192" in r["info"] for r in rows))
        self.assertFalse(any(rota in r["info"] for r in rows))
        self.comprobar(ruta)

    def test_sin_columna_info_no_se_afirma_nada(self):
        m = self.metricas(self.tsv(conversacion("\u2192"), info="otra.cosa"))
        self.assertEqual(self.detector(m, "higiene: ventana TCP")["status"], "no_evaluable")


class ProcesosPuente(Base):
    def setUp(self):
        super().setUp()
        self.m = self.metricas(self.tsv(conversacion("\u2192")))

    def test_muestras_vacias(self):
        """Con solo la cabecera no se ha mirado nada: antes decia ok, 0 PID(s)."""
        d = self.detector(self.m, "procesos puente", self.muestras([]))
        self.assertEqual(d["status"], "no_evaluable")

    def test_muestras_sin_puente(self):
        s = self.muestras([[0, "tcp", "127.0.0.1", 50001, "127.0.0.1", 8080, "ESTABLISHED", 10]])
        self.assertEqual(self.detector(self.m, "procesos puente", s)["status"], "ok")

    def test_puente_por_puerto_raro(self):
        s = self.muestras([[0, "tcp", "127.0.0.1", 50001, "127.0.0.1", 8080, "ESTABLISHED", 10],
                           [0, "tcp", "192.168.1.5", 50002, "8.8.8.8", 4444, "ESTABLISHED", 10]])
        self.assertEqual(self.detector(self.m, "procesos puente", s)["status"], "alert")


class Frontera(Base):
    def test_solo_loopback(self):
        m = self.metricas(self.tsv(conversacion("\u2192")))
        self.assertEqual(self.detector(m, "destinos externos")["status"], "no_evaluable")

    def test_frontera_ciega(self):
        """Doce dias de frontera con 0 tramas salieron como ok."""
        m = self.metricas(self.tsv(conversacion("\u2192")), "loopback+external")
        m["external_frames"] = 0
        d = self.detector(m, "destinos externos")
        self.assertEqual(d["status"], "no_evaluable")
        self.assertIn("0 tramas", d["note"])

    def test_frontera_con_tramas_y_sin_ip_publica(self):
        m = self.metricas(self.tsv(conversacion("\u2192")), "loopback+external")
        m["external_frames"] = 25
        self.assertEqual(self.detector(m, "destinos externos")["status"], "ok")


if __name__ == "__main__":
    unittest.main()

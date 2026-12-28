"""Tanda 18: las respuestas de una web normal no son intentos de entrar. Datos inventados."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
import border_watch as bw  # noqa: E402

YO, WEB, OTRO = "2a00:aaaa:1:2:199d::190f", "2606:4700::6812:1835", "2606:4700::9999"


class Direcciones(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        antes = set(bw.LOCAL_IPS)
        self.addCleanup(lambda: (bw.LOCAL_IPS.clear(), bw.LOCAL_IPS.update(antes)))
        bw.LOCAL_IPS.clear()
        self.censo = self.d / "sockets_start.csv"
        self.censo.write_text("host,proto,local_addr,local_port,remote_addr,remote_port,state,pid\n"
                              "PC,tcp,%s,30502,%s,443,ESTABLISHED,7\nPC,tcp,::,443,::,0,LISTENING,4\n"
                              "PC,tcp,127.0.0.1,5432,127.0.0.1,9000,ESTABLISHED,8\nPC,tcp,fe80::1%%12,1900,,0,,4\n"
                              "PC,udp,nada,1,,,,4\n" % (YO, WEB), encoding="utf-8-sig")

    def test_salen_del_censo(self):
        self.assertEqual(bw.direcciones_del_censo(str(self.censo)), {YO, "fe80::1"})      # ni el otro extremo ni 127.0.0.1
        self.assertEqual(bw.direcciones_del_censo(str(self.d / "no_existe.csv")), set())
        self.assertEqual(bw.direcciones_del_censo(None), set())

    def analizar(self, con_censo):
        """Una visita a una web y una llamada de verdad desde fuera, con ipconfig sin contestar."""
        c = ["frame.time_relative", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "tcp.dstport", "udp.srcport",
             "udp.dstport", "frame.len", "tcp.flags", "tls.handshake.extensions_server_name", "dns.qry.name", "dns.a", "dns.aaaa"]
        def f(t, de, a, pde, pa, flags, n):
            v = dict.fromkeys(c, "")
            v.update({"frame.time_relative": str(t), "ipv6.src": de, "ipv6.dst": a, "tcp.srcport": str(pde), "tcp.dstport": str(pa),
                      "tcp.flags": flags, "frame.len": str(n)})
            return "\t".join(v[k] for k in c)
        L = ["\t".join(c), f(0.1, YO, WEB, 30502, 443, "0x0002", 86), f(0.2, WEB, YO, 443, 30502, "0x0012", 86),
             f(0.3, WEB, YO, 443, 30502, "0x0010", 90000), f(0.5, OTRO, YO, 51000, 3389, "0x0002", 86)]
        tsv = self.d / "external.tsv"
        tsv.write_text("\n".join(L) + "\n", encoding="utf-8")
        orden = ["border_watch.py", "--from-tsv", str(tsv), "--out", str(self.d), "--baseline", str(self.d / "b.json"), "--tshark", "x"]
        if con_censo:
            orden += ["--sockets", str(self.censo)]
        with mock.patch.object(sys, "argv", orden), mock.patch.object(bw, "local_addresses", set), mock.patch("builtins.print"), \
                mock.patch.object(bw, "enriquecer", lambda *a, **k: None, create=True):
            bw.main()
        b = json.loads((self.d / "border.json").read_text(encoding="utf-8"))
        return {d["ip"]: d["class"] for d in b["destinations"]}

    def test_una_web_no_es_un_intruso(self):
        r = self.analizar(True)
        self.assertNotIn(YO, r)                      # el propio equipo no es un destino
        self.assertNotEqual(r[WEB], "entrante")
        self.assertEqual(r[OTRO], "entrante")        # y un intento de verdad se sigue viendo

    def test_las_ordenes_no_heredan_la_entrada(self):
        with mock.patch.object(bw.subprocess, "run") as m:
            m.return_value.stdout = b"ok"
            bw.run(["x"])
        self.assertEqual(m.call_args.kwargs["stdin"], bw.subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()

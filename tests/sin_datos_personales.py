"""Comprueba que en el repo no hay claves, capturas ni datos de un equipo real. Se ejecuta en GitHub y antes de publicar."""
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
CLAVES = re.compile(r"sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|AIza[\w-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY|"
                    r"discord(?:app)?\.com/api/webhooks/\d+|eyJ[\w-]{30,}\.")
RUTAS = re.compile(r"(?i)[A-Z]:\\+Users\\+(?!usuario|Public|<)[\w.]+|/home/(?!usuario|<)[a-z]\w+|[\w-]+\.tail[0-9a-f]{6}\.ts\.net")
MAC = re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
IP4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Direcciones que no son de nadie en particular, y rangos publicos que nombres.py lleva a proposito
VALEN = [ipaddress.ip_network(x) for x in ("0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                           "169.254.0.0/16", "224.0.0.0/3", "8.8.8.8/32", "8.8.4.4/32", "1.1.1.1/32", "100.64.0.0/24", "1.0.0.127/32")]
CON_RANGOS = {"nombres.py", "tests/test_t19_vigia.py"}
PROHIBIDOS = (".pcap", ".pcapng", ".db", ".sqlite", ".tsv", ".env", ".zip", ".pem", ".key", ".log")


def main():
    malos = []
    for n in subprocess.run(["git", "-C", str(RAIZ), "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0"):
        if not n or n == "tests/sin_datos_personales.py":
            continue
        if n.startswith("runs/") or n.lower().endswith(PROHIBIDOS):
            malos.append("%s: este fichero no debe estar en el repo" % n)
            continue
        try:
            texto = (RAIZ / n).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for i, linea in enumerate(texto.splitlines(), 1):
            for que, patron in (("clave", CLAVES), ("ruta de un equipo", RUTAS), ("dirección física", MAC)):
                if patron.search(linea):
                    malos.append("%s:%d: parece una %s" % (n, i, que))
            for ip in IP4.findall(linea) if n not in CON_RANGOS else ():
                try:
                    if not any(ipaddress.ip_address(ip) in r for r in VALEN):
                        malos.append("%s:%d: dirección real %s" % (n, i, ip))
                except ValueError:
                    continue
    print("\n".join(malos) or "Limpio: sin claves, capturas ni datos de un equipo.")
    return bool(malos)


if __name__ == "__main__":
    sys.exit(main())

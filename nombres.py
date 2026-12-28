"""De quien es cada direccion de Internet. Trabaja en segundo plano y lo recuerda en runs/_vigia/nombres.json.

Primero el DNS inverso, solo si tambien se confirma al reves (cualquiera puede poner «google.com» en el suyo).
Si no, el dueño segun el registro publico (whois), una consulta por red y con tope al dia. Solo biblioteca estandar.
"""
import ipaddress
import json
import re
import socket
import threading
import time
from pathlib import Path

import border_watch
import decisiones

DURA, DURA_VACIO = 30 * 86400, 3 * 86400
MAX_WHOIS_DIA = 200
MAXIMO = 20000
REGISTROS = re.compile(r"(?i)\b(ripe|arin|apnic|lacnic|afrinic|iana|network coordination centre|address registr)")
# Rangos que sus dueños publican. Dan nombre sin preguntar a nadie; en IPv6 el registro casi nunca contesta algo util.
CONOCIDAS = [(ipaddress.ip_network(r), quien) for quien, rangos in {
    "Google Cloud": "2600:1900::/28",
    "Google": "2001:4860::/32 2a00:1450::/32 2607:f8b0::/32 2404:6800::/32 2800:3f0::/32 2c0f:fb50::/32",
    "Cloudflare": "2606:4700::/32 2400:cb00::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32 "
                  "104.16.0.0/13 104.24.0.0/14 162.158.0.0/15 172.64.0.0/13 188.114.96.0/20 198.41.128.0/17",
    "Amazon CloudFront": "2600:9000::/28",
    "Amazon AWS": "2600:1f00::/24 2a05:d000::/25",
    "Microsoft": "2603:1000::/24 2620:1ec::/36 2a01:111::/32",
    "Anthropic": "2607:6bc0::/48 160.79.104.0/23",
    "GitHub": "2606:50c0::/32 140.82.112.0/20 185.199.108.0/22",
    "Telegram": "149.154.160.0/20 91.108.4.0/22 91.108.8.0/22 91.108.12.0/22 91.108.16.0/22 91.108.56.0/22 2001:67c:4e8::/48 2001:b28:f23d::/48",
}.items() for r in rangos.split()]

# Proveedores de IA en la nube. Atalaya solo pone la etiqueta: el detalle (que modelo, cuanto) es cosa de AI NetWatch.
IA = ("anthropic.com", "claude.ai", "claude.com", "openai.com", "chatgpt.com", "oaiusercontent.com", "deepseek.com", "openrouter.ai", "mistral.ai", "groq.com",
      "x.ai", "grok.com", "perplexity.ai", "cohere.com", "cohere.ai", "together.ai", "together.xyz", "fireworks.ai", "moonshot.ai", "moonshot.cn", "minimax.io",
      "generativelanguage.googleapis.com", "gemini.google.com", "aistudio.google.com", "copilot.microsoft.com", "githubcopilot.com", "cursor.sh", "nousresearch.com",
      "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "z.ai", "bigmodel.cn", "replicate.com", "cerebras.ai")


def es_ia(nombre):
    n = str(nombre or "").lower().rstrip(".")
    return re.split("[ ,]", n)[0] in ("anthropic", "openai", "deepseek") or any(n == d or n.endswith("." + d) for d in IA)


def conocida(ip):
    a = ipaddress.ip_address(ip)
    return next((quien for r, quien in CONOCIDAS if a.version == r.version and a in r), "")


def conocida_o_nada(ip):
    try:
        return conocida(ip)
    except ValueError:
        return ""


def inverso(ip):
    """El nombre del DNS inverso, solo si ese nombre lleva de vuelta a la misma direccion."""
    try:
        nombre = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
        vuelta = {ipaddress.ip_address(x[4][0].split("%")[0]) for x in socket.getaddrinfo(nombre, None)}
        return nombre if "." in nombre and ipaddress.ip_address(ip) in vuelta else ""
    except (OSError, ValueError, UnicodeError):
        return ""


def red(ip):
    return str(ipaddress.ip_network("%s/%d" % (ip, 48 if ":" in ip else 24), strict=False))


class Nombres:
    def __init__(self, runs, inverso=inverso, whois=border_watch._whois, reloj=time.time):
        self.fichero, self.reloj = Path(runs) / "_vigia" / "nombres.json", reloj
        self._inverso, self._whois = inverso, whois
        self.candado, self.cola, self.sucio = threading.Lock(), [], False
        self.hay = threading.Event()
        self.hoy, self.gastadas = "", 0
        try:
            crudo = json.loads(self.fichero.read_text(encoding="utf-8"))
            self.ips, self.redes = dict(crudo["ips"]), dict(crudo["redes"])
        except (OSError, ValueError, KeyError, TypeError):
            self.ips, self.redes = {}, {}

    def _vale(self, ent):
        return bool(ent) and self.reloj() - ent[1] < (DURA if ent[0] else DURA_VACIO)

    def de(self, ip):
        """El nombre que se sabe ahora mismo, o ""."""
        return conocida(ip) or (self.ips.get(ip) or [""])[0]

    def pedir(self, ip):
        with self.candado:
            if ip not in self.cola and not conocida(ip) and not self._vale(self.ips.get(ip)):
                self.cola.append(ip)
                self.hay.set()

    def averiguar(self, ip):
        nombre = self._inverso(ip)
        if nombre.endswith(".1e100.net"):                # asi llama Google a sus servidores
            nombre = "Google"
        if not nombre:
            r = red(ip)
            if not self._vale(self.redes.get(r)):
                dia = time.strftime("%Y-%m-%d", time.localtime(self.reloj()))
                if dia != self.hoy:
                    self.hoy, self.gastadas = dia, 0
                if self.gastadas >= MAX_WHOIS_DIA:
                    return                               # se queda sin nombre hasta mañana
                self.gastadas += 1
                org = " ".join(str((self._whois(ip) or {}).get("org") or "").split())[:80]
                self.redes[r] = ["" if REGISTROS.search(org) else org, self.reloj()]
            nombre = self.redes[r][0]
        self.ips[ip] = [nombre, self.reloj()]
        self.sucio = True

    def guardar(self):
        if not self.sucio:
            return
        for d in (self.ips, self.redes):
            for k in sorted(d, key=lambda k: d[k][1])[:max(0, len(d) - MAXIMO)]:
                del d[k]
        self.fichero.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.fichero.with_suffix(".tmp")
        tmp.write_text(json.dumps({"ips": self.ips, "redes": self.redes}, ensure_ascii=False), encoding="utf-8")
        decisiones.cambiar(tmp, self.fichero)
        self.sucio = False

    def bucle(self, parar):
        """El hilo: de una en una, la mas nueva primero."""
        while not parar.is_set():
            with self.candado:
                ip = self.cola.pop() if self.cola else None
                if ip is None:
                    self.hay.clear()
            try:
                if ip is None:
                    self.guardar()
                    self.hay.wait(5)
                else:
                    self.averiguar(ip)
                    parar.wait(0.2)
            except Exception:  # noqa: BLE001 - sin nombre se ve la direccion; no merece parar
                parar.wait(1)

#!/usr/bin/env python3
"""border_watch.py - captura SOLO la frontera (local <-> internet) y resume fugas/intrusiones.

Que hace
  1. Elige la interfaz que tiene salida a internet (Wi-Fi/Ethernet/Tailscale) probandolas.
  2. Captura N segundos filtrando loopback, multicast y broadcast, y exporta solo los campos
     que hacen falta (sin payload): 5-tupla, bytes, SNI, DNS, host HTTP, codigos.
  3. Clasifica cada flujo: se queda con los que tocan una IP publica. Lo privado, CGNAT
     (Tailscale 100.64/10), link-local y multicast se descarta y se cuenta aparte.
  4. Resume por destino: bytes de subida y bajada, primera y ultima vez, SNI/DNS vistos,
     ratio de subida y beaconing (coeficiente de variacion de los intervalos).
  5. Escribe:
       external.tsv     mismo esquema que consume analyze_watch.py --external
       border.json      resumen de frontera (destinos, SNI, DNS, flags, novedades vs linea base)
       border_alerts.txt  solo lo que merece mirada
  6. Opcional: --freeze-baseline guarda border_baseline.json para comparar manana.

Uso
  python border_watch.py --seconds 90 --out runs/2026-12-13
  python border_watch.py --from-pcap captura.pcapng --out runs/2026-12-13
  python border_watch.py --seconds 90 --out runs/2026-12-13 --freeze-baseline
  python border_watch.py --seconds 90 --out runs/2026-12-13 --baseline runs/border_baseline.json

  python border_watch.py --interfaces        # lista y sale

Requiere tshark (Wireshark). Sin tshark falla con mensaje claro, no inventa nada.
"""

import argparse
import csv
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import statistics
import concurrent.futures
import subprocess

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _NO_WINDOW():
    return _CREATE_NO_WINDOW


def _STARTUP():
    if os.name != "nt":
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return si

import sys
import time
from collections import Counter, defaultdict

TSHARK_CANDIDATES = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
    "/usr/bin/tshark",
    "/usr/local/bin/tshark",
]
FIELDS = [
    "frame.time_relative", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.flags", "tcp.len", "udp.length", "frame.len", "_ws.col.Protocol",
    "tls.handshake.extensions_server_name", "dns.qry.name",
    "http.host", "http.request.uri", "http.response.code",
    "dns.a", "dns.aaaa", "dns.flags.response",
]
# OJO: el primitivo de pcap es `ip6`, no `ipv6` ("Invalid capture filter" si se escribe mal).
BORDER_BPF = "not net 127.0.0.0/8 and (ip or ip6) and not multicast and not broadcast"
IFACE_HINTS = ("wi-fi", "ethernet", "tailscale", "wlan", "eth")


# --------------------------------------------------------------------------- utilidades

def tshark_path():
    for p in TSHARK_CANDIDATES:
        if os.path.exists(p):
            return p
    found = shutil.which("tshark")
    if found:
        return found
    sys.exit("tshark no encontrado: instala Wireshark o pasa --tshark ruta")


def run(cmd, timeout=60):
    # sin entrada propia, un programa lanzado sin consola puede fallar aqui (asi arranca el panel)
    p = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                       creationflags=_NO_WINDOW(), startupinfo=_STARTUP())
    raw = p.stdout or b""
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", "replace")


LOCAL_IPS = set()

# Uso normal de la maquina: APIs de modelos en la nube, cuentas, CDNs de sistema y
# actualizaciones. Se cuentan y se muestran, pero NO son fuga ni generan alerta.
EXPECTED_SUFFIX = (
    "deepseek.com", "anthropic.com", "openai.com", "openrouter.ai", "nousresearch.com",
    "huggingface.co", "github.com", "githubusercontent.com", "google.com", "googleapis.com",
    "gstatic.com", "googleusercontent.com", "youtube.com", "microsoft.com", "windowsupdate.com",
    "claude.ai", "brave.com", "gvt2.com", "syncthing.net",
    "msftconnecttest.com", "msftncsi.com", "live.com", "office.com", "bing.com", "msedge.net",
    "cloudflare.com", "cloudflare-dns.com", "cloudflareclient.com", "discord.com", "discordapp.com",
    "discord.gg", "mozilla.org", "mozilla.net", "apple.com", "icloud.com", "amazonaws.com",
    "akamai.net", "akamaized.net", "fastly.net", "jsdelivr.net", "unpkg.com", "npmjs.org",
    "pypi.org", "pythonhosted.org", "tailscale.com", "tailscale.io", "ntp.org", "pool.ntp.org",
    "splunk.com", "railway.app", "railway.com", "steampowered.com", "steamstatic.com",
    "cloudfront.net", "akamaiedge.net", "edgekey.net", "edgesuite.net", "akamaitechnologies.com",
    "azure.com", "azurewebsites.net", "microsoftonline.com", "1e100.net", "gvt1.com",
    "fbcdn.net", "tiktokcdn.com", "bytedance.com", "alicdn.com", "ggpht.com", "ytimg.com",
    "whatsapp.net", "fbcdn.net", "instagram.com", "linkedin.com", "reddit.com", "x.com",
)

# Puertos de servicios que solo deberian existir en loopback: motores LLM locales,
# bases de datos, panel, proxies. Si uno de estos abre conexion a Internet, es fuga.
LOCAL_SERVICE_PORTS = {8080, 8899, 8790, 8791, 8799, 8780, 8191, 8200, 5432, 6432, 8089, 8095, 24289, 11434, 8000}


def local_addresses():
    """Direcciones de ESTA maquina (IPv4 e IPv6) para no confundirlas con destinos publicos."""
    ips = set()
    try:
        out = run(["ipconfig"]) if os.name == "nt" else run(["ip", "-br", "addr"])
    except Exception:  # noqa: BLE001
        out = ""
    for tok in re.findall(r"[0-9a-fA-F:]{6,}|(?:\d{1,3}\.){3}\d{1,3}", out):
        t = tok.strip(".,;()")
        try:
            ipaddress.ip_address(t)
        except ValueError:
            continue
        ips.add(t)
    return ips


def direcciones_del_censo(ruta):
    """Las direcciones propias que salen en sockets_start.csv: el lado local de cada conexion.

    Windows cambia la IPv6 publica cada poco. El 28/12/2026 ipconfig no la dio y las respuestas
    de paginas normales se contaron como intentos de entrar. El censo de la misma pasada si la tenia.
    """
    ips = set()
    try:
        with open(ruta, encoding="utf-8-sig", errors="replace", newline="") as fh:
            for fila in csv.DictReader(fh):
                t = (fila.get("local_addr") or "").strip("[]").split("%")[0]
                try:
                    ip = ipaddress.ip_address(t)
                except ValueError:
                    continue
                if not (ip.is_unspecified or ip.is_loopback or ip.is_multicast):
                    ips.add(str(ip))
    except (OSError, TypeError):
        pass
    return ips


def ipclass(addr):
    a = (addr or "").strip("[]")
    if not a:
        return "none"
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return "host"
    if a in LOCAL_IPS:
        return "self"
    if ip.is_loopback:
        return "loopback"
    if ip.version == 6:
        # Un aparato de casa (movil, portatil) tiene una IPv6 publica con el mismo
        # prefijo /64 que este equipo: comparte red, no es Internet.
        red = ipaddress.ip_network("%s/64" % ip, strict=False)
        for propia in LOCAL_IPS:
            try:
                p = ipaddress.ip_address(propia)
            except ValueError:
                continue
            if p.version == 6 and p.is_global and p != ip and (ipaddress.ip_network("%s/64" % p, strict=False) == red):
                return "private"
    if ip.is_multicast or ip.is_unspecified:
        return "multicast"
    if ip.is_link_local:
        return "linklocal"
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "cgnat"
    if ip.is_private:
        return "private"
    return "public"


def num(x):
    return format(int(x), ",").replace(",", ".")


def es(x, nd=1):
    return ("%%.%df" % nd) % x


_SNI_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _sni_valido(s):
    """SNI legitimo = nombre de dominio. Literales de IP y 'localhost' fuera."""
    s = (s or "").strip().lower().rstrip(".")
    if not s or s in ("localhost", "localhost.localdomain") or "." not in s:
        return ""
    if _SNI_IP.match(s) or ":" in s:
        return ""
    return s


# Adaptadores que NUNCA son la frontera: virtuales de hipervisor, Bluetooth, malla y
# las "Conexion de area local* N" que son Wi-Fi Direct / tuneles de Microsoft.
IFACE_EXCLUIR = ("vmware", "bluetooth", "tailscale", "loopback", "hyper-v", "vethernet",
                 "virtualbox", "wsl", "conexion de area local", "conexión de área local",
                 "docker", "zerotier", "openvpn", "wireguard", "tap-windows", "teredo",
                 "isatap", "pseudo", "kernel debug")


def interfaz_por_defecto():
    """Alias de la interfaz que lleva la ruta por defecto (la que de verdad sale a Internet).
    Se pregunta al sistema en vez de adivinar por trafico: a las 00:01 no hay trafico."""
    if os.name != "nt":
        for orden in (["ip", "route", "show", "default"], ["ip", "-6", "route", "show", "default"]):
            try:
                m = re.search(r"\bdev (\S+)", run(orden))
            except Exception:  # noqa: BLE001
                m = None
            if m:
                return m[1]
        return ""
    try:
        out = run(["powershell", "-NoProfile", "-Command",
                   "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                   "Sort-Object RouteMetric | Select-Object -First 1).InterfaceAlias"])
    except Exception:  # noqa: BLE001
        out = ""
    alias = (out or "").strip().splitlines()
    return alias[-1].strip() if alias else ""


def interfaces(tshark):
    out, cands = [], []
    for line in run([tshark, "-D"]).splitlines():
        m = re.match(r"^(\d+)\.\s+(\S+)\s+\((.*)\)\s*$", line.strip())
        if not m:
            continue
        idx, dev, name = int(m.group(1)), m.group(2), m.group(3)
        if not dev.startswith("\\Device\\NPF_"):
            continue  # ciscodump, etwdump, sshdump, wifidump...: no son capturas locales
        out.append({"index": idx, "device": dev, "name": name})
        bajo = name.lower()
        if any(h in bajo for h in IFACE_HINTS) and "loopback" not in bajo:
            if any(x in bajo for x in IFACE_EXCLUIR):
                continue  # adaptador virtual: no es por donde sale la maquina
            cands.append({"index": idx, "name": name})
    return out, cands


def probe_interface(tshark, idx, seconds=2.5):
    """Paquetes de frontera vistos en esa interfaz en una ventana corta."""
    txt = run([tshark, "-i", str(idx), "-f", BORDER_BPF, "-a", "duration:%d" % seconds,
               "-T", "fields", "-e", "ip.dst", "-e", "ipv6.dst"], timeout=seconds + 25)
    n = 0
    for line in txt.splitlines():
        dst = line.strip()
        if dst and ipclass(dst) == "public":
            n += 1
    return n


def pick_interface(tshark, forced=None):
    """Elige la interfaz de frontera POR LA RUTA POR DEFECTO, no por trafico.

    Antes se sondeaban 2,5 s por candidata y, si ninguna veia paquetes publicos (la
    maquina dormida a las 00:01), caia en "se usa la primera": eso acabo grabando en
    VMnet1 o en el adaptador Bluetooth durante 12 dias seguidos, con cero paquetes.
    """
    if forced:
        return forced
    if os.name != "nt":                      # en Linux tshark acepta el nombre tal cual
        alias = interfaz_por_defecto()
        if not alias:
            sys.exit("este equipo no tiene salida a Internet ahora mismo")
        return {"index": alias, "name": alias}
    _, cands = interfaces(tshark)
    if not cands:
        sys.exit("no hay interfaces utilizables (ni Wi-Fi ni Ethernet)")
    alias = interfaz_por_defecto().lower()
    print("  ruta por defecto: %s" % (alias or "desconocida"))
    if alias:
        for c in cands:
            if c["name"].strip().lower() == alias or alias in c["name"].strip().lower():
                print("  interfaz elegida por ruta: %d %s" % (c["index"], c["name"]))
                return c
    best, best_n = None, -1
    for c in cands:
        try:
            n = probe_interface(tshark, c["index"])
        except Exception:  # noqa: BLE001
            n = 0
        print("  sonda %-28s %d paquetes a IP publica en 2,5 s" % (c["name"][:28], n))
        if n > best_n:
            best, best_n = c, n
    if best is None or best_n <= 0:
        print("AVISO: ninguna interfaz vio trafico a IP publica; se usa la primera fisica")
        best = cands[0]
    return best


# --------------------------------------------------------------------------- captura

def _ejecutar(cmd, timeout):
    """Devuelve (codigo, stdout, stderr) en texto. Antes solo se leia stdout: un campo
    inexistente hacia que tshark saliera con error y la captura quedaba en cero filas
    sin decir nada (doce dias de frontera a ciegas por eso)."""
    p = subprocess.run(cmd, capture_output=True, timeout=timeout,
                       creationflags=_NO_WINDOW(), startupinfo=_STARTUP())
    def dec(b):
        for enc in ("utf-8", "utf-16", "latin-1"):
            try:
                return (b or b"").decode(enc)
            except UnicodeDecodeError:
                continue
        return (b or b"").decode("latin-1", "replace")
    return p.returncode, dec(p.stdout), dec(p.stderr)


def capture_tsv(tshark, iface, seconds, out_tsv):
    campos = list(FIELDS)
    print("capturando %d s en %s" % (seconds, iface))
    for intento in range(3):
        cmd = [tshark, "-i", str(iface), "-f", BORDER_BPF, "-a", "duration:%d" % seconds,
               "-T", "fields", "-E", "separator=/t", "-E", "header=y", "-E", "occurrence=f"]
        for f in campos:
            cmd += ["-e", f]
        rc, out, err = _ejecutar(cmd, timeout=seconds + 60)
        if rc == 0:
            with open(out_tsv, "w", encoding="utf-8", newline="") as fh:
                fh.write(out)
            return out_tsv
        malos = [l.strip() for l in err.splitlines() if l.strip().startswith(("quic", "dns", "tls", "http", "ip", "tcp", "udp", "frame", "_ws"))]
        if "aren't valid" in err or "not valid" in err:
            quitar = [m for m in malos if m in campos]
            if quitar:
                print("  tshark no conoce %s: se quitan y se reintenta" % ", ".join(quitar))
                campos = [f for f in campos if f not in quitar]
                continue
        print("  tshark fallo (codigo %s): %s" % (rc, (err or "").strip()[:300]))
        break
    with open(out_tsv, "w", encoding="utf-8", newline="") as fh:
        fh.write("")
    return out_tsv


def tsv_from_pcap(tshark, pcap, out_tsv):
    cmd = [tshark, "-r", pcap, "-T", "fields", "-E", "separator=/t", "-E", "header=y",
           "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    txt = run(cmd, timeout=600)
    with open(out_tsv, "w", encoding="utf-8", newline="") as fh:
        fh.write(txt)
    return out_tsv


# --------------------------------------------------------------------------- analisis

def load_rows(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh, delimiter="\t"):
            def g(*names):
                for n in names:
                    if r.get(n):
                        return r[n]
                return ""
            src = g("ip.src", "ipv6.src")
            dst = g("ip.dst", "ipv6.dst")
            if not src or not dst:
                continue
            rows.append({
                "t": float(g("frame.time_relative") or 0),
                "src": src, "dst": dst,
                "sp": int(g("tcp.srcport", "udp.srcport") or 0),
                "dp": int(g("tcp.dstport", "udp.dstport") or 0),
                "proto": g("_ws.col.Protocol", "_ws.col.protocol"),
                "len": int(float(g("frame.len") or 0)),
                "sni": _sni_valido(g("tls.handshake.extensions_server_name")),
                "dns": g("dns.qry.name"),
                "host": g("http.host"),
                "uri": g("http.request.uri"),
                "code": g("http.response.code"),
                "flags": g("tcp.flags"),
                "dns_a": g("dns.a"),
                "dns_aaaa": g("dns.aaaa"),
            })
    return rows


# Daemons de red declarados: malla (Tailscale) y tuneles (cloudflared, Syncthing). No son
# procesos que deban quedarse en local, asi que su trafico saliente es esperado.
DAEMONS_DE_RED = ("tailscaled", "tailscale", "cloudflared", "syncthing")

PROGRAMAS_INTERACTIVOS = ("brave", "chrome", "msedge", "firefox", "opera", "vivaldi", "claude",
                          "code", "teams", "discord", "slack", "steam", "spotify", "zoom",
                          "telegram", "whatsapp", "thunderbird", "outlook")


ENRICH_CACHE = "runs/enrich_cache.json"


def _reverse(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:  # noqa: BLE001
        return ""


def _whois(ip, timeout=6.0):
    """Pregunta al registro: nombre de la organización y país del rango."""
    def consulta(servidor, q):
        s = socket.create_connection((servidor, 43), timeout)
        s.settimeout(timeout)
        try:
            s.sendall((q + "\r\n").encode())
            buf = b""
            while True:
                trozo = s.recv(4096)
                if not trozo:
                    break
                buf += trozo
        finally:
            s.close()
        return buf.decode("latin-1", "replace")

    try:
        cabecera = consulta("whois.iana.org", ip)
        ref = ""
        for linea in cabecera.splitlines():
            if linea.lower().startswith("refer:"):
                ref = linea.split(":", 1)[1].strip()
                break
        # ARIN exige el prefijo "n + " para consultas por direccion; RIPE/APNIC no
        consulta_txt = ("n + " + ip) if "arin" in ref else ip
        texto = consulta(ref, consulta_txt) if ref else cabecera
        info = {}
        for linea in texto.splitlines():
            if linea.startswith(("%", "#")) or ":" not in linea:
                continue
            k, v = linea.split(":", 1)
            k, v = k.strip().lower(), v.strip()
            if v and k in ("orgname", "org-name", "organisation", "owner", "descr", "netname", "country"):
                info.setdefault(k, v)
        org = (info.get("orgname") or info.get("org-name") or info.get("organisation")
               or info.get("owner") or info.get("descr") or "")
        if org.strip().upper() in ("ARIN", "RIPE NCC", "APNIC", "LACNIC", "AFRINIC", "IANA",
                                   "RIPE", "ARIN WHOIS"):
            org = ""
        return {"org": org[:120], "netname": info.get("netname", ""), "country": info.get("country", "")}
    except Exception:  # noqa: BLE001
        return {}


def enrich(dests, cache_path=ENRICH_CACHE, limit=15):
    """Pone nombre a los destinos que la captura no pudo nombrar.

    1. DNS de la propia ventana (ya aplicado en analyze).
    2. DNS inverso del registro PTR.
    3. WHOIS del rango: organización y país.
    Cacheado en disco para no repetir consultas en cada pasada.
    """
    VERSION = 2      # sube cuando cambia el metodo: invalida lo cacheado antes
    cache = {}
    if os.path.exists(cache_path):
        try:
            cache = json.load(open(cache_path, encoding="utf-8"))
        except Exception:  # noqa: BLE001
            cache = {}
    cache = {k: v for k, v in cache.items() if isinstance(v, dict) and v.get("v") == VERSION}
    nuevas = 0
    candidatos = [d for d in dests if not (d["sni"] or d["hosts"] or d["dns"])
                  and ipclass(d["ip"]) == "public"][:limit]
    # DNS inverso en paralelo: son consultas independientes y pueden tardar
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futuros = {ex.submit(_reverse, d["ip"]): d["ip"]
                   for d in candidatos if not (cache.get(d["ip"]) or {}).get("rev")
                   and not (cache.get(d["ip"]) or {}).get("no_rev")}
        for f, ip in futuros.items():
            try:
                rev = f.result(timeout=8)
            except Exception:  # noqa: BLE001
                rev = ""
            previo = cache.get(ip) or {}
            cache[ip] = {"v": VERSION, "rev": rev, "no_rev": not rev,
                         "org": previo.get("org", ""), "country": previo.get("country", ""),
                         "netname": previo.get("netname", "")}
            nuevas += 1
    for d in candidatos:
        ent = cache.get(d["ip"]) or {"v": VERSION}
        if not ent.get("org"):
            ent.update(_whois(d["ip"]))
            ent["v"] = VERSION
            cache[d["ip"]] = ent
        nombre = ent.get("rev") or ent.get("org") or ""
        if nombre:
            d["name"] = nombre
        d["owner"] = ent.get("org", "")
        d["country"] = ent.get("country", "")
    try:
        os.makedirs(os.path.dirname(cache_path) or ".", exist_ok=True)
        with open(cache_path, "w", encoding="utf-8") as fh:
            json.dump(cache, fh, indent=1, ensure_ascii=False, sort_keys=True)
    except Exception:  # noqa: BLE001
        pass
    return len([d for d in candidatos if d.get("name")]), len(candidatos)


def load_proc_map(sockets_csv, processes_csv, samples_csv=None):
    """Devuelve ({puerto_local: pid}, {pid: {...}}).

    Del censo de sockets salen los puertos de escucha de cada PID y si alguno esta expuesto
    fuera de loopback; de processes.csv, el nombre. Con eso se decide si un PID es un
    servicio que solo juega en local y por tanto no deberia hablar con Internet.
    """
    names = {}
    if processes_csv and os.path.exists(processes_csv):
        with open(processes_csv, newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                names[r.get("pid", "")] = r.get("name", "")
    portmap, pinfo = {}, {}
    if not sockets_csv or not os.path.exists(sockets_csv):
        return portmap, pinfo
    with open(sockets_csv, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            pid = (r.get("pid") or "").strip()
            lp = (r.get("local_port") or "").strip()
            if not lp.isdigit() or not pid:
                continue
            portmap[int(lp)] = pid
            ent = pinfo.setdefault(pid, {"name": names.get(pid, ""), "listen": set(),
                                         "expuesto": False, "publico": False})
            addr = (r.get("local_addr") or "").strip()
            if (r.get("state") or "").upper().startswith("LISTEN"):
                ent["listen"].add(int(lp))
                if addr and addr not in ("127.0.0.1", "::1", "localhost", "0.0.0.0", "::"):
                    ent["expuesto"] = True
                elif addr in ("0.0.0.0", "::"):
                    ent["expuesto"] = True
            else:
                rem = (r.get("remote_addr") or "").strip()
                if rem and not (rem.startswith("127.") or rem in ("::1", "0.0.0.0")):
                    ent["publico"] = True
    # Las muestras aportan las conexiones cortas que el censo no llega a ver.
    # El censo manda si hay choque, y el PID 0 (sin proceso) no cuenta.
    if samples_csv and os.path.exists(samples_csv):
        with open(samples_csv, newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                pid = (r.get("pid") or "").strip()
                lp = (r.get("local_port") or "").strip()
                if not lp.isdigit() or not pid or pid == "0":
                    continue
                port = int(lp)
                if port in portmap:
                    continue
                portmap[port] = pid
                ent = pinfo.setdefault(pid, {"name": names.get(pid, ""), "listen": set(),
                                             "expuesto": False, "publico": False})
                rem = (r.get("remote_addr") or "").strip()
                if rem and not (rem.startswith("127.") or rem in ("::1", "0.0.0.0")):
                    ent["publico"] = True
    return portmap, pinfo


def _es_servicio_local(pid, pinfo):
    """PID que solo deberia vivir en loopback: escucha en un puerto de servicio local
    y no es un cliente interactivo (esos tambien abren puertos efimeros en localhost)."""
    ent = (pinfo or {}).get(str(pid))
    if not ent:
        return False, ""
    nombre = (ent["name"] or "").lower().replace(".exe", "")
    if any(nombre.startswith(x) for x in PROGRAMAS_INTERACTIVOS):
        return False, nombre
    if not (ent["listen"] & LOCAL_SERVICE_PORTS):
        return False, nombre
    return True, nombre


def _is_expected(hosts):
    for h in hosts:
        h = (h or "").lower().strip(".")
        if any(h == d or h.endswith("." + d) for d in EXPECTED_SUFFIX):
            return True
    return False


def classify(dests, portmap, pinfo):
    """Marca cada destino y devuelve solo lo que merece mirada.

    esperado   uso normal: API de modelos en la nube, CDN y telemetria conocida
    local      FUGA: un proceso que solo escucha en loopback (motor LLM local, base de
               datos, panel) aparece hablando con una IP publica
    entrante   INTRUSION: una IP publica inicia la conexion contra esta maquina
    revisar    destino publico sin explicacion: ni esperado, ni local, ni en la linea base
    """
    alerts, tally = [], defaultdict(int)
    for d in dests:
        hosts = ((d.get("sni") or []) + (d.get("hosts") or []) + (d.get("dns") or [])
                 + ([d["name"]] if d.get("name") else []))
        pid = None
        for lp in d.get("local_ports") or []:
            if lp in portmap:
                pid = portmap[lp]
                break
        local, nombre = _es_servicio_local(pid, pinfo) if pid else (False, "")
        d["proc"], d["pid"] = nombre, pid
        if local:
            d["class"] = "local"
            alerts.append({"severity": "alta", "type": "fuga_local",
                           "detail": "%s (pid %s) sale a %s:%s%s - %s B arriba, %s B abajo"
                                     % (nombre or "servicio local", pid, d["ip"], d["port"],
                                        (" [" + ",".join(hosts[:2]) + "]") if hosts else "",
                                        num(d["bytes_out"]), num(d["bytes_in"]))})
        elif d.get("syn_fuera"):
            d["class"] = "entrante"
            puerto_local = (d.get("local_ports") or [d["port"]])[0]
            alerts.append({"severity": "alta", "type": "entrante",
                           "detail": "%d intento(s) de conexion desde %s al puerto %s local%s"
                                     % (d["syn_fuera"], d["ip"], puerto_local,
                                        (" [" + ",".join(hosts[:2]) + "]") if hosts else "")})
        elif _is_expected(hosts) or (nombre or "").lower().split(".")[0] in DAEMONS_DE_RED:
            d["class"] = "esperado"
        else:
            total = d["bytes_out"] + d["bytes_in"]
            habitual = d["port"] in (0, 443, 80, 123, 53, 853, 3478, 41641, 41642, 5228, 5229,
                                     5230, 7844, 19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309)
            # Pocas decenas de kilobytes por un puerto normal no son exfiltracion,
            # aunque la proporcion subir/down parezca rara (la respuesta no siempre llega).
            poco = d["bytes_out"] < 10_000
            # puerto 0 = ICMP/ICMPv6: no es un servicio, es diagnostico de red
            # sin nombre, poco volumen y por un puerto normal: ruido de fondo, se cuenta y ya
            # DNS a un resolutor publico: la respuesta suele venir de otra IP y el ratio
            # de bytes se dispara; si el volumen es minimo es ruido normal, no exfiltracion
            solo_dns = d["port"] == 53 and total < 1_000_000
            if (total < 1_000_000 and habitual and ((d.get("ratio") or 0) < 10 or poco)) or solo_dns:
                d["class"] = "menor"
            else:
                d["class"] = "revisar"
                alerts.append({"severity": "media", "type": "sin_explicar",
                               "detail": "%s:%s%s - %s B fuera, %s B dentro"
                                         % (d["ip"], d["port"],
                                            (" [" + ",".join(hosts[:2]) + "]") if hosts else "",
                                            num(d["bytes_out"]), num(d["bytes_in"]))})
        tally[d["class"]] += 1
    alerts.sort(key=lambda a: (a["severity"] != "alta", a["type"]))
    return alerts, dict(tally)


def analyze(rows):
    border = defaultdict(lambda: {"out": 0, "in": 0, "pkts": 0, "t0": 1e18, "t1": 0.0, "t": [],
                                  "sni": set(), "dns": set(), "hosts": set(), "codes": Counter(),
                                  "proto": "", "lports": Counter(), "syn_out": 0,
                                  "syn_in": 0, "local_ip": ""})
    counts = Counter()
    dns_seen = set()
    starts = defaultdict(list)      # (ip, puerto) -> instantes de inicio de conexion
    seen5 = set()
    for r in rows:
        cs, cd = ipclass(r["src"]), ipclass(r["dst"])
        # direccion: quien es publico manda; si ambos, el destino
        if cd == "public":
            key = ("out", r["dst"], r["dp"], r["proto"])
            f = border[key]
            f["out"] += r["len"]
        elif cs == "public":
            key = ("in", r["src"], r["sp"], r["proto"])
            f = border[key]
            f["in"] += r["len"]
        else:
            counts["%s->%s" % (cs, cd)] += 1
            continue
        f["pkts"] += 1
        # puerto local del flujo y quien hablo primero: asi se sabe si la conexion la inicio
        # esta maquina o una IP publica, sin depender de las flags TCP en el TSV
        f["lports"][r["sp"] if cd == "public" else r["dp"]] += 1
        f["local_ip"] = r["dst"] if cd == "public" else r["src"]
        intente = (r.get("flags") or "").lower()
        es_syn = False
        if intente.startswith("0x"):
            try:
                fl = int(intente, 16)
                es_syn = bool(fl & 0x02) and not (fl & 0x10)   # SYN sin ACK
            except ValueError:
                es_syn = False
        if es_syn:
            if cs == "public":
                f["syn_in"] += 1
            else:
                f["syn_out"] += 1
        f["t0"] = min(f["t0"], r["t"])
        f["t1"] = max(f["t1"], r["t"])
        f["proto"] = f["proto"] or r["proto"]
        if r["sni"]:
            f["sni"].add(r["sni"])
        if r["dns"]:
            f["dns"].add(r["dns"])
            dns_seen.add(r["dns"])
        if r["host"]:
            f["hosts"].add(r["host"])
        if r["code"]:
            f["codes"][r["code"]] += 1
        f["t"].append(r["t"])
        k5 = (r["src"], r["sp"], r["dst"], r["dp"])
        if k5 not in seen5:
            seen5.add(k5)
            starts[(r["dst"] if cd == "public" else r["src"],
                    r["dp"] if cd == "public" else r["sp"])].append(r["t"])
    # casar IP con el nombre que se pregunto por DNS en la misma ventana (respuestas A/AAAA)
    dnsmap = {}
    for r in rows:
        if r.get("dns_a") and r.get("dns") and not r["dns"].endswith("."):
            dnsmap.setdefault(r["dns_a"].strip(), r["dns"].strip())
        elif r.get("dns_aaaa") and r.get("dns"):
            dnsmap.setdefault(r["dns_aaaa"].strip(), r["dns"].strip())

    flows = []
    for (direction, ip, port, proto), f in border.items():
        ivs = sorted(f["t"])
        st = sorted(starts.get((ip, port)) or [])
        gaps = [b - a for a, b in zip(st, st[1:]) if b - a > 0]
        mean_gap = statistics.mean(gaps) if gaps else 0
        # solo es beaconing si los ARRANQUES de conexion se repiten con cadencia regular:
        # rafagas de paquetes del mismo flujo no cuentan (eso es trafico, no una baliza).
        cv = None
        if len(gaps) >= 4 and mean_gap >= 1.0:
            cv = statistics.pstdev(gaps) / mean_gap
        flows.append({
            "ip": ip, "port": port, "proto": proto, "direction": direction,
            "packets": f["pkts"], "bytes_out": f["out"], "bytes_in": f["in"],
            "t0": round(f["t0"], 3), "t1": round(f["t1"], 3),
            "sni": sorted(f["sni"]), "dns": sorted(f["dns"]), "hosts": sorted(f["hosts"]),
            "codes": dict(sorted(f["codes"].items())),
            "beacon_cv": round(cv, 3) if cv is not None else None,
            "beacon_events": len(st),
            "mean_interval_s": round(mean_gap, 2) if gaps else None,
            "local_ports": [p for p, _ in f["lports"].most_common(4)],
            "syn_fuera": f["syn_in"],
            "local_ip": f["local_ip"],
        })
    # fusiona las dos direcciones del mismo destino
    merged = {}
    for f in flows:
        k = (f["ip"], f["port"])
        m = merged.setdefault(k, {"ip": f["ip"], "port": f["port"], "proto": f["proto"],
                                  "bytes_out": 0, "bytes_in": 0, "packets": 0,
                                  "t0": 9e18, "t1": 0.0, "sni": set(), "dns": set(),
                                  "hosts": set(), "codes": Counter(), "beacon_cv": None,
                                  "beacon_events": 0, "lports": Counter(),
                                  "syn_fuera": 0, "local_ip": ""})
        m["bytes_out"] += f["bytes_out"]
        m["bytes_in"] += f["bytes_in"]
        m["packets"] += f["packets"]
        m["t0"] = min(m["t0"], f["t0"])
        m["t1"] = max(m["t1"], f["t1"])
        m["sni"] |= set(f["sni"])
        m["dns"] |= set(f["dns"])
        m["hosts"] |= set(f["hosts"])
        m["codes"].update(f["codes"])
        m["lports"].update(dict.fromkeys(f["local_ports"], 1))
        m["syn_fuera"] += f["syn_fuera"]
        m["local_ip"] = m["local_ip"] or f["local_ip"]
        if f["beacon_cv"] is not None:
            m["beacon_cv"] = f["beacon_cv"]
            m["beacon_events"] = f["beacon_events"]
    dests = []
    for m in merged.values():
        m["sni"] = sorted(m["sni"])
        m["dns"] = sorted(m["dns"])
        m["hosts"] = sorted(m["hosts"])
        m["codes"] = dict(sorted(m["codes"].items()))
        m["t0"] = round(m["t0"], 3)
        m["t1"] = round(m["t1"], 3)
        m["ratio"] = round(m["bytes_out"] / max(m["bytes_in"], 1), 2)
        m["local_ports"] = [p for p, _ in m.pop("lports").most_common(4)]
        dests.append(m)
    dests.sort(key=lambda d: -(d["bytes_out"] + d["bytes_in"]))
    for d in dests:
        if not (d["sni"] or d["hosts"] or d["dns"]) and d["ip"] in dnsmap:
            d["dns"] = [dnsmap[d["ip"]]]
    return dests, counts, sorted(dns_seen)


def flags_of(dests):
    out = []
    for d in dests:
        if d.get("class") == "esperado":
            continue        # subir un contexto grande a la API del modelo no es una fuga
        if d["bytes_out"] > 2 * max(d["bytes_in"], 1) and d["bytes_out"] > 100_000:
            out.append({"type": "subida_sospechosa", "ip": d["ip"], "port": d["port"],
                        "bytes_out": d["bytes_out"], "bytes_in": d["bytes_in"],
                        "detail": "sube %s B y baja %s B" % (num(d["bytes_out"]), num(d["bytes_in"]))})
        if (d["beacon_cv"] is not None and d["beacon_cv"] < 0.15 and d["beacon_events"] >= 5
                and (d.get("mean_interval_s") or 0) >= 5):
            out.append({"type": "beaconing", "ip": d["ip"], "port": d["port"],
                        "cv": d["beacon_cv"], "events": d["beacon_events"],
                        "detail": "CV %s con %d eventos" % (d["beacon_cv"], d["beacon_events"])})
        if d["port"] not in (443, 80, 853, 22, 5223, 123, 53, 3478, 41641, 41642) \
                and d["bytes_out"] + d["bytes_in"] > 20_000:
            out.append({"type": "puerto_no_habitual", "ip": d["ip"], "port": d["port"],
                        "detail": "%s B por el puerto %d" % (num(d["bytes_out"] + d["bytes_in"]), d["port"])})
    return out


def compare(border, base_path):
    if not base_path or not os.path.exists(base_path):
        return {"available": False, "reason": "sin linea base de frontera"}
    base = json.load(open(base_path, encoding="utf-8"))
    known_ip = {(d["ip"], d["port"]) for d in base.get("destinations", [])}
    known_sni = set(base.get("sni", []))
    known_dns = set(base.get("dns", []))
    new_ip = [d for d in border["destinations"] if (d["ip"], d["port"]) not in known_ip]
    new_sni = sorted(set(border["sni"]) - known_sni)
    new_dns = sorted(set(border["dns"]) - known_dns)
    return {"available": True, "baseline_day": base.get("day"),
            "new_destinations": new_ip[:25], "new_sni": new_sni, "new_dns": new_dns,
            "counts": {"destinations_new": len(new_ip), "sni_new": len(new_sni),
                       "dns_new": len(new_dns)}}


def write_alerts(path, border, diff):
    L = []
    if not border["destinations"]:
        L.append("Frontera: sin trafico a IP publica en la ventana")
    else:
        L.append("Frontera: %d destino(s) publicos, %s B arriba y %s B abajo"
                 % (len(border["destinations"]), num(border["total_out"]), num(border["total_in"])))
    pol = border.get("policy") or {}
    altas = [a for a in pol.get("alerts", []) if a["severity"] == "alta"]
    medias = [a for a in pol.get("alerts", []) if a["severity"] != "alta"]
    for a in altas[:6]:
        L.append("  ALTA   %-14s %s" % (a["type"], a["detail"]))
    for a in medias[:4]:
        L.append("  media  %-14s %s" % (a["type"], a["detail"]))
    cnt = pol.get("counts") or {}
    anon = sum(d["bytes_out"] + d["bytes_in"] for d in border["destinations"]
               if d.get("class") == "menor")
    if cnt.get("menor"):
        L.append("  sin nombre: %d destino(s) pequeños y anonimos, %s B en total"
                 % (cnt["menor"], num(anon)))
    exp = pol.get("expected") or {}
    if exp.get("destinations"):
        L.append("  uso normal: %d destino(s), %s B arriba (API de modelos, CDN, telemetria)"
                 % (exp["destinations"], num(exp["bytes_out"])))
    for f in border["flags"][:3]:
        L.append("  %-20s %s:%s - %s" % (f["type"], f["ip"], f["port"], f["detail"]))
    if diff.get("available"):
        if diff["counts"]["destinations_new"] or diff["counts"]["sni_new"]:
            L.append("Nuevo respecto a ayer: %d destino(s), %d SNI, %d DNS"
                     % (diff["counts"]["destinations_new"], diff["counts"]["sni_new"],
                        diff["counts"]["dns_new"]))
        else:
            L.append("Sin destinos ni SNI nuevos respecto a la linea base")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    return L


def main():
    ap = argparse.ArgumentParser(description="Captura y resumen de la frontera local-internet")
    ap.add_argument("--seconds", type=int, default=90)
    ap.add_argument("--out", required=False, help="directorio de salida")
    ap.add_argument("--iface", help="indice o nombre de interfaz (por defecto, la que tenga salida)")
    ap.add_argument("--from-pcap", help="analiza un pcap ya capturado en vez de capturar")
    ap.add_argument("--from-tsv", help="analiza un TSV ya extraido (reanalisis sin volver a capturar)")
    ap.add_argument("--sockets", help="sockets_start.csv de la pasada, para saber que proceso sale")
    ap.add_argument("--processes", help="processes.csv de la pasada")
    ap.add_argument("--samples", help="socket_samples.csv de la pasada, para poner nombre a las conexiones cortas")
    ap.add_argument("--baseline", default="runs/border_baseline.json")
    ap.add_argument("--freeze-baseline", action="store_true")
    ap.add_argument("--tshark", default=None)
    ap.add_argument("--interfaces", action="store_true")
    args = ap.parse_args()

    ts = args.tshark or tshark_path()
    LOCAL_IPS.update(local_addresses())
    LOCAL_IPS.update(direcciones_del_censo(args.sockets))
    print("direcciones propias: %d (%s...)" % (len(LOCAL_IPS),
          ", ".join(sorted(LOCAL_IPS)[:3])))
    if args.interfaces:
        out, cands = interfaces(ts)
        for i in out:
            print("%2d  %-34s %s" % (i["index"], i["name"][:34], i["device"]))
        print("\ncandidatas de frontera: %s" % ", ".join(c["name"] for c in cands))
        return

    if not args.out:
        sys.exit("hace falta --out")
    os.makedirs(args.out, exist_ok=True)

    heredado = {}
    previo = os.path.join(args.out, "border.json")
    if args.from_tsv and os.path.exists(previo):
        try:
            heredado = json.load(open(previo, encoding="utf-8"))
        except Exception:  # noqa: BLE001
            heredado = {}

    if args.from_tsv:
        tsv = args.from_tsv
        # el reanalisis no captura: conserva la interfaz y las cifras de la captura original
        # (antes escribia aqui el nombre de la carpeta del dia)
        iface_name = heredado.get("interface") or "external.tsv"
    elif args.from_pcap:
        tsv = tsv_from_pcap(ts, args.from_pcap, os.path.join(args.out, "external.tsv"))
        iface_name = os.path.basename(args.from_pcap)
    else:
        iface = args.iface
        if iface and not str(iface).isdigit():
            _, cands = interfaces(ts)
            hit = next((c for c in cands if iface.lower() in c["name"].lower()), None)
            if not hit:
                sys.exit("interfaz %r no encontrada; usa --interfaces" % iface)
            iface = hit["index"]
        iface_nombre = ""
        if not iface:
            elegida = pick_interface(ts)
            iface, iface_nombre = elegida["index"], elegida.get("name", "")
        tsv = capture_tsv(ts, iface, args.seconds, os.path.join(args.out, "external.tsv"))
        iface_name = ("%s (%s)" % (iface_nombre, iface)) if iface_nombre else str(iface)
        # si en 90 s no ha visto un solo paquete hacia Internet y no era la interfaz
        # de la ruta por defecto, se repite alli antes de dar la ventana por vacia
        if not load_rows(tsv):
            alias = interfaz_por_defecto().lower()
            alt = None
            if alias:
                _, cands = interfaces(ts)
                alt = next((c for c in cands if c["name"].strip().lower() == alias), None)
            if alt and str(alt["index"]) != str(iface):
                print("  sin paquetes en %s; se reintenta en %s (%s)" % (
                    iface_name, alt["name"], alt["index"]))
                iface = alt["index"]
                iface_name = "%s (%s)" % (alt["name"], iface)
                tsv = capture_tsv(ts, iface, args.seconds, os.path.join(args.out, "external.tsv"))

    rows = load_rows(tsv)
    if not rows:
        # una ventana sin trafico hacia Internet no es un fallo: es una respuesta valida
        border = {"tool": "border_watch", "interface": iface_name,
                  "seconds": round(float(args.seconds), 2) if not heredado else heredado.get("seconds", 0),
                  "packets": 0, "bytes_total": 0, "destroyed_non_border": {},
                  "total_out": 0, "total_in": 0, "destinations": [], "sni": [], "dns": [],
                  "flags": [], "policy": {"alerts": [], "counts": {},
                                          "expected": {"bytes_out": 0, "bytes_in": 0,
                                                       "destinations": 0}},
                  "scope_note": "ventana sin paquetes hacia IP publica; nada que clasificar"}
        with open(os.path.join(args.out, "border.json"), "w", encoding="utf-8") as fh:
            json.dump(border, fh, indent=2, ensure_ascii=False)
        with open(os.path.join(args.out, "border_alerts.txt"), "w", encoding="utf-8") as fh:
            fh.write("Frontera: sin trafico hacia IP publica en la ventana\n")
        print("Frontera: sin trafico hacia IP publica en la ventana (nada que clasificar)")
        return
    dests, counts, dns = analyze(rows)
    total_out = sum(d["bytes_out"] for d in dests)
    total_in = sum(d["bytes_in"] for d in dests)
    border = {
        "tool": "border_watch",
        "interface": heredado.get("interface") or iface_name,
        "capture_seconds": heredado.get("capture_seconds") or heredado.get("seconds"),
        "seconds": round(max(r["t"] for r in rows), 2),
        "packets": len(rows),
        "bytes_total": sum(r["len"] for r in rows),
        "destroyed_non_border": dict(sorted(counts.items())),
        "total_out": total_out,
        "total_in": total_in,
        "destinations": dests[:200],
        "sni": sorted({s for d in dests for s in d["sni"]}),
        "dns": dns,
        "flags": flags_of(dests),
        "policy": {},
        "scope_note": "solo trafico con un extremo en IP publica; el contenido va cifrado y no se lee",
    }
    # clasificacion: que es uso normal, que es un proceso local saliendo y que es una entrada
    resueltos, candidatos = enrich(dests, cache_path=os.path.join(os.path.dirname(args.out) or ".", "enrich_cache.json"))
    if candidatos:
        print("nombres resueltos: %d de %d destinos sin nombre" % (resueltos, candidatos))
    portmap, _pinfo = load_proc_map(args.sockets, args.processes, args.samples)
    pol_alerts, pol_counts = classify(dests, portmap, _pinfo) if dests else ([], {})
    esperado_out = sum(d["bytes_out"] for d in dests if d.get("class") == "esperado")
    esperado_in = sum(d["bytes_in"] for d in dests if d.get("class") == "esperado")
    border["destinations"] = dests[:200]
    border["flags"] = flags_of(dests)      # ya con la clase puesta: no marca lo esperado
    border["policy"] = {
        "alerts": pol_alerts,
        "counts": pol_counts,
        "expected": {"bytes_out": esperado_out, "bytes_in": esperado_in,
                     "destinations": pol_counts.get("esperado", 0)},
        "rule": "esperado = API de modelos/CDN/telemetria conocida; local = proceso que solo "
                "escucha en loopback y sale; entrante = la conexion la inicia una IP publica",
    }
    diff = compare(border, args.baseline)
    border["diff"] = diff

    with open(os.path.join(args.out, "border.json"), "w", encoding="utf-8") as fh:
        json.dump(border, fh, indent=2, ensure_ascii=False)
    alerts = write_alerts(os.path.join(args.out, "border_alerts.txt"), border, diff)
    if args.freeze_baseline:
        base = {"day": time.strftime("%Y-%m-%d"), "destinations": dests,
                "sni": border["sni"], "dns": border["dns"]}
        with open(args.baseline, "w", encoding="utf-8") as fh:
            json.dump(base, fh, indent=2, ensure_ascii=False)
        print("linea base de frontera congelada en %s" % args.baseline)

    print("\n".join(alerts))
    print("\nclasificacion: %s" % (border["policy"].get("counts") or {}))
    print("\ntop destinos:")
    for d in dests[:8]:
        etiqueta = (",".join(d["sni"] or d["hosts"] or d["dns"]) or d.get("name")
                    or d.get("owner") or "")
        print("  %-24s :%-5s %-6s out %9s B  in %9s B  x%s  %s"
              % (d["ip"][:24], d["port"], (d["proto"] or "?")[:6], num(d["bytes_out"]),
                 num(d["bytes_in"]), d["ratio"], (d.get("class", "") + " " + etiqueta)[:46]))
    print("\nno frontera (descartado): %s" % dict(sorted(counts.items())))


if __name__ == "__main__":
    main()

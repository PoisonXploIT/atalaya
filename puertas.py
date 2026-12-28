"""Las puertas abiertas de este equipo: que programas aceptan conexiones, quien puede llegar a cada una y si piden clave.

Que un puerto este abierto no quiere decir que se pueda llegar: se cruza con el cortafuegos de Windows, Tailscale y los
tuneles de Cloudflare. Solo lee; no cambia nada. Solo biblioteca estandar.
"""
import base64
import http.client
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path

import border_watch
import conexiones
import decisiones

SIN_VENTANA = 0x08000000 if os.name == "nt" else 0
CADUCA = 3600
VIEJO = 90 * 86400
TIENE_CLAVE = {22: "Pide usuario", 139: "Pide usuario de Windows", 445: "Pide usuario de Windows", 3389: "Pide usuario de Windows"}
# Aqui no se llama para probar: no hablan HTTP y solo ensuciaria sus registros.
NO_HTTP = {21, 22, 25, 53, 135, 139, 445, 902, 912, 3306, 3389, 5040, 5357, 5432, 5433, 5434, 5435, 6379, 6432, 7680, 8089, 8191, 9997, 9999, 22000, 27017}
QUE_ES = {135: "Llamadas internas de Windows", 139: "Archivos compartidos de Windows", 445: "Archivos compartidos de Windows", 3389: "Escritorio remoto",
          5040: "Windows, entre tus aparatos", 5357: "Windows, buscar aparatos en la red", 7680: "Actualizaciones de Windows compartidas", 22: "Acceso por SSH",
          902: "VMware", 912: "VMware", 8088: "Splunk, recogida de datos", 8089: "Splunk, gestión", 9997: "Splunk, recepción", 9999: "Splunk",
          8191: "MongoDB de Splunk", 5432: "PostgreSQL de Splunk", 6432: "PgBouncer de Splunk", 22000: "Syncthing, sincronizar archivos"}
WINDOWS = {"system", "svchost", "lsass", "services", "wininit", "spoolsv"}

PS = r"""$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue'
$f=New-Object -ComObject HNetCfg.FwPolicy2;$r=@{}
$r.perfiles=@(1,2,4|%{@{bit=$_;encendido=[bool]$f.FirewallEnabled($_);bloquea=($f.DefaultInboundAction($_) -eq 0);todo=[bool]$f.BlockAllInboundTraffic($_)}})
$r.redes=@(Get-NetConnectionProfile|%{$i=$_.InterfaceIndex;@{nombre=$_.InterfaceAlias;categoria=[int]$_.NetworkCategory;ips=@(Get-NetIPAddress -InterfaceIndex $i|%{"$($_.IPAddress)"})}})
$r.servicios=@(Get-CimInstance Win32_Service -Filter 'ProcessId>0'|%{@{pid=$_.ProcessId;nombre=$_.Name;ruta="$($_.PathName)"}})
$r.rutas=@(Get-CimInstance Win32_Process|?{$_.ExecutablePath}|%{@{pid=$_.ProcessId;ruta=$_.ExecutablePath}})
[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false
$r|ConvertTo-Json -Depth 5 -Compress"""


def _run(orden, espera=60):
    try:
        return subprocess.run(orden, capture_output=True, timeout=espera, stdin=subprocess.DEVNULL, creationflags=SIN_VENTANA).stdout or b""
    except (OSError, subprocess.SubprocessError):
        return b""


def _json(b):
    try:
        return json.loads(b.decode("utf-8-sig", "replace") or "null")
    except ValueError:
        return None


RAMAS = (r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules", r"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules",
         r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\FirewallRules")


def leer_regla(texto):
    """Una regla de entrada TCP tal como la guarda Windows en el registro, o None si no viene al caso.

    Se lee de ahi porque es el unico sitio donde se ve de que app es (PFN): las reglas de apps de la Tienda dicen
    «cualquier puerto, cualquier programa», pero solo valen para esa app. Tomarlas al pie de la letra abria todo.
    """
    d = {}
    for trozo in str(texto).split("|"):
        k, igual, v = trozo.partition("=")
        if igual:
            d.setdefault(k, []).append(v)
    uno = lambda k: d.get(k, [""])[0]  # noqa: E731
    if uno("Active").upper() != "TRUE" or uno("Dir") != "In" or uno("Protocol") not in ("", "6", "256"):
        return None
    # De una app de la Tienda, solo para equipos autenticados, o solo para Wi-Fi Direct (imprimir, pantalla inalambrica)
    if "PFN" in d or "AppPkgId" in d or "Security" in d or any(k.startswith("TTK") for k in d):
        return None
    junta = lambda *p: ",".join(v for k in d for v in d[k] if k.startswith(p))  # noqa: E731
    perfiles = sum({"Domain": 1, "Private": 2, "Public": 4}.get(p, 0) for p in set(d.get("Profile", []))) or 7
    return {"n": uno("Name"), "permite": uno("Action") == "Allow", "puertos": junta("LPort"), "desde": junta("RA4", "RA6"), "local": junta("LA4", "LA6"),
            "perfiles": perfiles, "programa": uno("App"), "servicio": uno("Svc")}


def reglas_del_registro():
    import ctypes
    import winreg
    out = []
    for n, rama in enumerate(RAMAS):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rama) as k:
                textos = [winreg.EnumValue(k, i)[1] for i in range(winreg.QueryInfoKey(k)[1])]
        except OSError:
            if n == 0:
                raise OSError("no se pudo leer el cortafuegos de Windows") from None
            continue                                          # las de empresa casi nunca existen
        out += [r for r in map(leer_regla, textos) if r]
    for r in out:
        if r["n"].startswith("@"):                            # nombre guardado como «@FirewallAPI.dll,-28502»
            b = ctypes.create_unicode_buffer(512)
            r["n"] = b.value if ctypes.windll.shlwapi.SHLoadIndirectString(r["n"], b, 512, None) == 0 and b.value else "Regla de Windows"
    return out


def equipo():
    """Cortafuegos, redes y rutas de los programas. En Linux, solo las redes: leer su cortafuegos pide administrador."""
    if os.name == "nt":
        eq = _json(_run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode(PS.encode("utf-16-le")).decode()], 90)) or {}
        return dict(eq, reglas=reglas_del_registro()) if eq else eq
    redes = [{"nombre": i.get("ifname", ""), "categoria": None, "ips": [a.get("local", "") for a in i.get("addr_info", [])]}
             for i in _json(_run(["ip", "-j", "addr"])) or [] if i.get("ifname") != "lo"]
    return {"redes": redes}


def _tailscale(*orden):
    for exe in ([r"C:\Program Files\Tailscale\tailscale.exe"] if os.name == "nt" else []) + ["tailscale"]:
        r = _json(_run([exe, *orden], 15))
        if r is not None:
            return r
    return None


def tailscale(ahora):
    """Quien hay en tu Tailscale y que publica este equipo por el."""
    s = _tailscale("status", "--json")
    if not isinstance(s, dict) or not s.get("Self"):
        return None
    yo, otros = s["Self"].get("UserID"), list((s.get("Peer") or {}).values())
    viejos = []
    for p in otros:
        visto = re.match(r"(\d{4})-(\d\d)-(\d\d)", str(p.get("LastSeen") or ""))
        if not p.get("Online") and visto and int(visto[1]) > 2000 and ahora - time.mktime((int(visto[1]), int(visto[2]), int(visto[3]), 0, 0, 0, 0, 0, -1)) > VIEJO:
            viejos.append(str(p.get("HostName") or "")[:40])
    serve = _tailscale("serve", "status", "--json") or {}
    publica = {}
    for sitio, conf in (serve.get("Web") or {}).items():
        puerto = int(sitio.rsplit(":", 1)[1]) if sitio.rsplit(":", 1)[-1].isdigit() else 0
        for h in (conf.get("Handlers") or {}).values():
            m = re.search(r":(\d+)", re.sub(r"^\w+://", "", str(h.get("Proxy") or "")))
            if m and puerto:
                publica[puerto] = {"a": int(m[1]), "internet": bool((serve.get("AllowFunnel") or {}).get(sitio)), "nombre": sitio.rsplit(":", 1)[0]}
    return {"aparatos": len(otros), "ajenos": sum(1 for p in otros if p.get("UserID") != yo or p.get("ShareeNode")), "viejos": viejos, "publica": publica}


def cloudflare(carpetas=None):
    """Lo que un tunel de Cloudflare publica en Internet: [{nombre, a}] segun su fichero de configuracion."""
    out = []
    for c in carpetas or [Path.home() / ".cloudflared", Path("/etc/cloudflared")]:
        for f in ("config.yml", "config.yaml"):
            try:
                texto = (Path(c) / f).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            nombre = ""
            for linea in texto.splitlines():
                m = re.match(r"\s*-?\s*(hostname|service)\s*:\s*[\"']?([^\"'#\s]+)", linea)
                if m and m[1] == "hostname":
                    nombre = m[2]
                elif m:
                    p = re.search(r"//(?:localhost|127\.0\.0\.1|\[::1\]):(\d+)", m[2])
                    if nombre and p:
                        out.append({"nombre": nombre[:120], "a": int(p[1])})
                    nombre = ""
    return out


def _en_puertos(puertos, puerto):
    for x in str(puertos or "*").split(","):
        x = x.strip()
        if x in ("", "*") or x == str(puerto) or (x.upper() == "RPC" and puerto >= 49152) or (x.upper() == "RPC-EPMAP" and puerto == 135):
            return True
        m = re.fullmatch(r"(\d+)-(\d+)", x)
        if m and int(m[1]) <= puerto <= int(m[2]):
            return True
    return False


def _norma(ruta):
    r = re.sub(r"%(\w+)%", lambda m: os.environ.get(m[1], m[0]), str(ruta or "")).strip().strip('"').lower().replace("/", "\\")
    return r


def _de_tailscale(desde):
    """Si una regla solo admite direcciones de Tailscale."""
    trozos = [x.strip().lower() for x in str(desde).split(",") if x.strip()]
    return bool(trozos) and all(x in ("100.64.0.0/10", "100.64.0.0/255.192.0.0") or x.startswith("fd7a:115c:a1e0:") for x in trozos)


def deja_pasar(eq, puerto, programa, ruta, servicios, red, es_tailscale=False):
    """(veredicto, regla que lo permite). Veredicto: "si", "algunos", "no" o "quiza" (no se puede saber)."""
    if not eq.get("perfiles"):
        return "quiza", ""
    bit = {0: 4, 1: 2, 2: 1}.get(red.get("categoria"), 4)
    perfil = next((p for p in eq["perfiles"] if p["bit"] == bit), None)
    if not perfil or not perfil["encendido"]:
        return "si", "el cortafuegos está apagado"
    if perfil["todo"]:
        return "no", ""
    mio, veredicto = _norma(ruta), ("no", "") if perfil["bloquea"] else ("si", "Windows deja entrar por defecto")
    for r in sorted(eq.get("reglas") or [], key=lambda r: r["permite"]):     # las que bloquean mandan
        if not (int(r["perfiles"]) & bit) or not _en_puertos(r["puertos"], puerto):
            continue
        app = _norma(r["programa"])
        if app and app != "system" and (app != mio if mio else app.rsplit("\\", 1)[-1] != programa.lower() + ".exe"):
            continue
        if app == "system" and programa.lower() != "system":
            continue
        if r["servicio"] and r["servicio"] != "*" and r["servicio"].lower() not in servicios:
            continue
        local = r["local"] or "*"
        if local != "*" and not any(ip and re.search(r"(^|,)%s(/|,|$|-)" % re.escape(ip), local) for ip in red.get("ips") or []):
            continue
        desde = r["desde"] or "*"
        if not es_tailscale and _de_tailscale(desde):          # limitada a Tailscale: por la Wi-Fi no vale
            continue
        if desde != "*" and es_tailscale and set(desde.lower().split(",")) == {"localsubnet"}:
            continue
        if not r["permite"]:
            if desde == "*":
                return "no", ""
            continue
        if desde == "*" or "localsubnet" in desde.lower():
            return "si", r["n"]
        veredicto = "algunos", r["n"]
    return veredicto


def pide_clave(direccion, puerto):
    """Que contesta ese servicio sin clave: "No pide clave", "Pide clave" o "" si no se puede asegurar."""
    if puerto in TIENE_CLAVE:
        return TIENE_CLAVE[puerto]
    if puerto in NO_HTTP or puerto >= 49152:
        return ""
    c = http.client.HTTPConnection(direccion, puerto, timeout=3)
    try:
        c.request("GET", "/v1/models", headers={"User-Agent": "Atalaya"})
        r = c.getresponse()
        cuerpo = r.read(4000)
        if r.status in (401, 403):
            return "Pide clave"
        return "No pide clave" if r.status == 200 and b'"data"' in cuerpo else ""
    except (OSError, http.client.HTTPException, ValueError):
        return ""
    finally:
        c.close()


def calcular(filas, progs, eq, ts, tuneles, clave=pide_clave):
    """Una fila por programa y puerto que se ve desde fuera de este equipo."""
    rutas = {r["pid"]: r["ruta"] for r in eq.get("rutas") or []}
    servicios = {}
    for s in eq.get("servicios") or []:
        servicios.setdefault(s["pid"], set()).add(str(s["nombre"]).lower())
        m = re.match(r'"([^"]+)"|(\S+\.exe)', s["ruta"] or "", re.I)
        if m:
            rutas.setdefault(s["pid"], m[1] or m[2])
    redes = [r for r in eq.get("redes") or [] if r.get("ips")]
    de_ts = [r for r in redes if any(border_watch.ipclass(ip) == "cgnat" or str(ip).startswith("100.") for ip in r["ips"])]
    casa = [r for r in redes if r not in de_ts]
    locales, dentro, juntas = {}, 0, {}
    for c in filas:
        if c.estado != "ESCUCHA":
            continue
        locales.setdefault(c.lport, c.pid)
        if ipaddress.ip_address(c.local.split("%")[0]).is_loopback:
            continue
        nombre = progs.get(c.pid) or ("System" if c.pid == 4 else "Sin identificar")
        juntas.setdefault((nombre, c.lport), {"pid": c.pid, "en": set()})["en"].add(c.local)
    en_internet = {}
    for t in tuneles:
        en_internet.setdefault(t["a"], []).append(t["nombre"])
    out = []

    def fila(programa, puerto, alcance, **k):
        k.setdefault("clave", "")
        que = k.pop("que", "") or QUE_ES.get(puerto) or ("Windows, uso interno" if programa.lower() in WINDOWS else "")
        if k["clave"] == "No pide clave":                   # solo se afirma si ha contestado con su lista de modelos
            que = (que + ". " if que else "") + "Modelo de IA"
        out.append(dict({"programa": programa, "puerto": puerto, "que": que, "alcance": alcance, "sitio": "", "ipv6": False, "reglas": []}, **k))

    for (programa, puerto), d in sorted(juntas.items(), key=lambda x: (x[0][0].lower(), x[0][1])):
        ruta, sv = rutas.get(d["pid"], ""), servicios.get(d["pid"], set())
        todas = bool(d["en"] & {"0.0.0.0", "::"})
        reglas = []
        alcance, ipv6 = [] if redes else ["quiza"], False      # sin saber las redes no se da nada por cerrado
        pub = ((ts or {}).get("publica") or {}).get(puerto)
        if programa.lower() == "tailscaled":
            if not pub:
                dentro += 1                                  # puertos internos de Tailscale: no son un servicio
                continue
            otro = progs.get(locales.get(pub["a"])) or "un programa apagado"
            fila(otro, puerto, ["internet"] if pub["internet"] else ["tailscale"], que="Publicado con Tailscale, lleva al puerto %d" % pub["a"],
                 sitio=pub["nombre"], clave=clave("127.0.0.1", pub["a"]))
            continue
        for red, quien in [(r, "red") for r in casa] + [(r, "tailscale") for r in de_ts]:
            if not (todas or d["en"] & set(red["ips"])):
                continue
            v, regla = deja_pasar(eq, puerto, programa, ruta, sv, red, quien == "tailscale")
            if v != "no":
                q = quien if v != "quiza" else "quiza"
                alcance += [q] if q not in alcance else []
                reglas += [regla] if regla and regla not in reglas else []
                if quien == "red" and v == "si" and "::" in d["en"] and any(":" in ip and border_watch.ipaddress.ip_address(ip.split("%")[0]).is_global for ip in red["ips"]):
                    ipv6 = True
        if not alcance:
            dentro += 1
            continue
        propia = next((ip for ip in sorted(d["en"]) if ip not in ("0.0.0.0", "::")), "127.0.0.1")
        fila(programa, puerto, alcance, clave=clave(propia, puerto), ipv6=ipv6, reglas=reglas)
    for puerto, sitios in en_internet.items():
        fila(progs.get(locales.get(puerto)) or "un programa apagado", puerto, ["internet"], que="Publicado con Cloudflare", sitio=", ".join(sitios),
             clave=clave("127.0.0.1", puerto) if puerto in locales else "")
    return {"puertas": out, "cerradas": dentro}


def nivel(p):
    if "internet" in p["alcance"] or "red" in p["alcance"]:
        return "aviso"
    return "aviso" if p["clave"] == "No pide clave" and p["alcance"] else ""


class Puertas:
    """Guarda la ultima mirada en runs/_vigia/puertas.json y la rehace en segundo plano."""

    def __init__(self, runs, mirar=None, reloj=time.time):
        self.runs, self.reloj, self._mirar = Path(runs), reloj, mirar or self.mirar_equipo
        self.fichero = self.runs / "_vigia" / "puertas.json"
        self.candado, self.mirando, self.error = threading.Lock(), False, ""

    @staticmethod
    def mirar_equipo():
        eq = equipo()
        if os.name == "nt" and not eq.get("perfiles"):
            raise OSError("no se pudo leer el cortafuegos de Windows")
        ts = tailscale(time.time())
        r = calcular(conexiones.ahora(), conexiones.programas(), eq, ts, cloudflare())
        return dict(r, tailscale={k: v for k, v in ts.items() if k != "publica"} if ts else None,
                    redes=[{"nombre": x["nombre"], "publica": x.get("categoria") == 0} for x in eq.get("redes") or []
                           if not any(str(i).startswith("100.") for i in x.get("ips") or [])])

    def leer(self):
        try:
            return json.loads(self.fichero.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def mirar(self):
        """Mira y guarda. Devuelve las puertas a Internet o a tu red que antes no estaban."""
        with self.candado:
            self.mirando = True
            try:
                antes = self.leer()
                r = dict(self._mirar(), ts=self.reloj())
                visto = lambda x: {(p["programa"], p["puerto"], a) for p in (x or {}).get("puertas", []) for a in p["alcance"] if a in ("internet", "red")}  # noqa: E731
                conocidas = {tuple(k) for k in (antes or {}).get("conocidas", [])} | visto(antes)
                nuevas = sorted(visto(r) - conocidas) if antes else []
                r["conocidas"] = sorted(conocidas | visto(r))
                self.fichero.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.fichero.with_suffix(".tmp")
                tmp.write_text(json.dumps(r, ensure_ascii=False), encoding="utf-8")
                decisiones.cambiar(tmp, self.fichero)
                self.error = ""
                return nuevas
            except Exception as e:  # noqa: BLE001 - se enseña en la pantalla
                self.error = str(e)[:200]
                return []
            finally:
                self.mirando = False

    def pedir(self, forzar=False):
        r = self.leer()
        if not self.mirando and (forzar or ((not r or self.reloj() - r.get("ts", 0) > CADUCA) and not self.error)):
            self.mirando = True
            threading.Thread(target=self.mirar, name="puertas", daemon=True).start()
        return self.resumen(r)

    def resumen(self, r=None):
        r = r or self.leer() or {}
        normales = decisiones.leer(self.runs)
        orden = {"internet": 0, "red": 1, "tailscale": 2, "quiza": 3}
        ps = []
        for p in r.get("puertas", []):
            item = {"tipo": "puerto", "programa": p["programa"], "puerto": p["puerto"]}
            normal = decisiones.es_normal(normales, **item)
            n = "" if normal else nivel(p)
            vale = n and p["programa"] not in ("Sin identificar", "un programa apagado")
            ps.append(dict(p, normal=normal, nivel=n, item=item if vale else None))
        ps.sort(key=lambda p: (not p["nivel"], min(orden[a] for a in p["alcance"]), p["programa"].lower(), p["puerto"]))
        return {"puertas": ps, "cerradas": r.get("cerradas", 0), "tailscale": r.get("tailscale"), "redes": r.get("redes", []), "ts": r.get("ts"),
                "mirando": self.mirando, "error": self.error}

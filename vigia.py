"""El vigia: mira cada pocos segundos quien habla con quien y lo apunta. No graba el trafico ni cuanto se envia.

Vive dentro del panel (un hilo). Guarda en runs/_vigia/vigia.db y avisa en Windows solo de lo serio.
Solo biblioteca estandar.
"""
import base64
import json
import os
import sqlite3
import subprocess
import threading
import time
from contextlib import closing
from pathlib import Path

import border_watch
import conexiones
import copia
import decisiones
import nombres
import puertas

CADA = 5                    # segundos entre miradas
GUARDAR_DIAS = 30
MAX_AVISOS_DIA = 6          # ventanas de Windows al dia; el resto se ve en el panel
APRENDER_DIAS = 3           # antes de esto, no se dice que un programa es nuevo
HORAS_SIN_CAPTURA = 36      # la diaria sale a una hora al azar: entre dos puede haber casi dos dias
SIN = "Sin identificar"
SIN_VENTANA = 0x08000000 if os.name == "nt" else 0
TABLAS = """
create table if not exists visto(dia text, hora int, programa text, ip text, puerto int, sentido text, nombre text,
    primera int, ultima int, veces int, primary key(dia, hora, programa, ip, puerto, sentido));
create table if not exists latido(dia text, hora int, miradas int, primary key(dia, hora));
create table if not exists aviso(id integer primary key, ts int, dia text, tipo text, programa text, destino text, puerto int,
    texto text, clave text unique, ventana int);
"""


def _run(orden, espera=20):
    return subprocess.run(orden, capture_output=True, timeout=espera, stdin=subprocess.DEVNULL, creationflags=SIN_VENTANA).stdout or b""


def dns_del_sistema():
    """Nombres que Windows ha resuelto hace poco. En Linux no hay cache comun: {}."""
    if os.name != "nt":
        return {}
    try:
        # Los Windows nuevos piden permisos de administrador para esto: entonces no sale nada y nombra nombres.py.
        return conexiones.nombres_dns(_run(["ipconfig", "/displaydns"]).decode("cp850", "replace"))
    except (OSError, subprocess.SubprocessError):
        return {}


def notificar(titulo, texto, enlace="http://127.0.0.1:8780/#/vigilancia"):
    """Ventana de aviso de Windows (o notify-send en Linux). True si se pudo enseñar."""
    if os.name != "nt":
        try:
            subprocess.run(["notify-send", "--app-name=Atalaya", titulo, texto], timeout=10, check=True, stdin=subprocess.DEVNULL)
            return True
        except (OSError, subprocess.SubprocessError):
            return False
    # Los textos van en el entorno, nunca dentro de la orden: un nombre de la red no puede colar codigo.
    ps = ("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
          "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]>$null;"
          "[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]>$null;"
          "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;"
          "$x.LoadXml('<toast activationType=\"protocol\"><visual><binding template=\"ToastGeneric\"><text></text><text></text></binding></visual></toast>');"
          "$x.DocumentElement.SetAttribute('launch',$env:ATALAYA_ENLACE);$t=$x.GetElementsByTagName('text');"
          "$t.Item(0).InnerText=$env:ATALAYA_TITULO;$t.Item(1).InnerText=$env:ATALAYA_TEXTO;"
          "$n=[Windows.UI.Notifications.ToastNotification]::new($x);"
          "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
          "'{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($n);'OK'")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode(ps.encode("utf-16-le")).decode()],
                           capture_output=True, timeout=30, stdin=subprocess.DEVNULL, creationflags=SIN_VENTANA,
                           env=dict(os.environ, ATALAYA_TITULO=titulo[:120], ATALAYA_TEXTO=texto[:300], ATALAYA_ENLACE=enlace))
        return b"OK" in (r.stdout or b"")
    except (OSError, subprocess.SubprocessError):
        return False


def del_dia(runs, fecha):
    """Para el informe: {segundos, programas, avisos} de ese dia, o None si no se vigilo."""
    f = Path(runs) / "_vigia" / "vigia.db"
    if not f.exists():
        return None
    try:
        r = Vigia(runs).resumen(fecha)
    except (OSError, sqlite3.Error):
        return None
    if not r["segundos"]:
        return None
    return {"segundos": r["segundos"], "programas": len(r["programas"]), "nuevos": [p["programa"] for p in r["programas"] if p["nuevo"]],
            "avisos": [a["por"] for a in r["avisos"] if not a["normal"]]}


class Vigia:
    def __init__(self, runs, cada=CADA, ahora=conexiones.ahora, programas=conexiones.programas, dns=dns_del_sistema, avisar=notificar, reloj=time.time, dueno=None):
        self.runs, self.cada, self.reloj = Path(runs), cada, reloj
        self._ahora, self._programas, self._dns, self._avisar = ahora, programas, dns, avisar
        self.nombres, self.dns_ts, self.duenos, self.esperando = {}, 0.0, {}, {}
        self.dns_vacio = False
        self.puertas = puertas.Puertas(runs, reloj=reloj)
        self.dueno = dueno or nombres.Nombres(runs, reloj=reloj)
        self.revision_ts, self.error, self.ultima = 0.0, "", 0.0
        self.parar = threading.Event()
        self.hilo = None

    # --- datos
    def db(self):
        d = self.runs / "_vigia"
        d.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(d / "vigia.db"), timeout=10)
        c.executescript(TABLAS)
        return c

    def ajustes(self):
        try:
            return {"avisos": bool(json.loads((self.runs / "_vigia" / "ajustes.json").read_text(encoding="utf-8")).get("avisos", True))}
        except (OSError, ValueError, AttributeError):
            return {"avisos": True}

    def ajustar(self, avisos):
        (self.runs / "_vigia").mkdir(parents=True, exist_ok=True)
        (self.runs / "_vigia" / "ajustes.json").write_text(json.dumps({"avisos": bool(avisos)}), encoding="utf-8")

    # --- mirar
    def mirar(self):
        """Una mirada: apunta lo que hay y devuelve los avisos nuevos."""
        t = self.reloj()
        lt = time.localtime(t)
        dia, hora = time.strftime("%Y-%m-%d", lt), lt.tm_hour
        filas = self._ahora()
        progs = self._programas()
        escucha = {}                                     # puerto -> pid, solo lo que se ve desde fuera del equipo
        oye = {}                                         # pid -> puertos en los que atiende
        for c in filas:
            if c.estado == "ESCUCHA":
                oye.setdefault(c.pid, set()).add(c.lport)
                if border_watch.ipclass(c.local) != "loopback":
                    escucha[c.lport] = c.pid
            elif c.local not in border_watch.LOCAL_IPS:
                border_watch.LOCAL_IPS.add(c.local)      # Windows cambia su IPv6 cada poco
        fuera = [c for c in filas if c.estado not in ("ESCUCHA", "CERRADA", "") and border_watch.ipclass(c.remota) == "public"]
        faltan = [c.remota for c in fuera if c.remota not in self.nombres]
        if t - self.dns_ts > (3600 if self.dns_vacio else 15 if faltan else 60):
            self.dns_ts = t
            leidos = self._dns()
            self.dns_vacio = not leidos
            self.nombres.update(leidos)
        for ip in faltan:
            if ip not in self.nombres:
                self.dueno.pedir(ip)
        if len(self.nombres) > 20000:
            self.nombres = dict(list(self.nombres.items())[-10000:])
        normales = decisiones.leer(self.runs)
        vivos, contados, nuevos = set(), set(), []
        with closing(self.db()) as db, db:
            for c in fuera:
                llave = c[:4]
                vivos.add(llave)
                if c.pid == os.getpid():
                    self.duenos[llave] = ("Atalaya", c.pid)
                elif c.pid and progs.get(c.pid):
                    self.duenos[llave] = (progs[c.pid], c.pid)
                programa, pid = self.duenos.get(llave, (SIN, 0))      # al cerrarse, Windows ya no dice de quien era
                sentido = "entra" if c.lport in escucha and (not pid or escucha[c.lport] == pid) else "sale"
                puerto = c.lport if sentido == "entra" else c.rport
                nombre = self.nombres.get(c.remota) or self.dueno.de(c.remota)
                fila = (dia, hora, programa, c.remota, puerto, sentido)
                suma = 0 if fila in contados else 1      # varias conexiones a la vez al mismo sitio son un solo contacto
                contados.add(fila)
                db.execute("insert into visto values(?,?,?,?,?,?,?,?,?,1) on conflict(dia,hora,programa,ip,puerto,sentido) do update set "
                           "ultima=excluded.ultima, veces=veces+?, nombre=case when excluded.nombre<>'' then excluded.nombre else nombre end",
                           fila + (nombre, int(t), int(t), suma))
                a = self.juzgar(programa, pid, sentido, c, puerto, nombre, oye, normales, t)
                if a:
                    nuevos.append(a)
            db.execute("insert into latido values(?,?,1) on conflict(dia,hora) do update set miradas=miradas+1", (dia, hora))
            nuevos = [a for a in nuevos if self.apuntar(db, dia, t, a)]
        self.duenos = {k: v for k, v in self.duenos.items() if k in vivos}
        self.esperando = {k: v for k, v in self.esperando.items() if t - v < 300}
        self.ultima = t
        self.ensenar(nuevos, dia)
        return nuevos

    def juzgar(self, programa, pid, sentido, c, puerto, nombre, oye, normales, t):
        """El aviso que merece esta conexion, o None."""
        p = programa.lower()
        if pid == os.getpid() or p.startswith(border_watch.DAEMONS_DE_RED):
            return None
        if sentido == "entra":
            if c.estado != "ABIERTA" or decisiones.es_normal(normales, "entrada", programa=programa, puerto=puerto):
                return None
            return {"tipo": "entrada", "programa": programa, "destino": nombre or c.remota, "puerto": puerto, "ventana": True,
                    "texto": "%s se ha conectado a %s, en el puerto %d de este equipo." % (nombre or c.remota, programa, puerto)}
        if not (oye.get(pid, set()) & border_watch.LOCAL_SERVICE_PORTS) or p.startswith(border_watch.PROGRAMAS_INTERACTIVOS):
            return None
        if not nombre and t - self.esperando.setdefault((programa, c.remota), t) < 60:
            return None                                  # se espera un poco a saber como se llama
        destino = nombre or c.remota
        if decisiones.es_normal(normales, "destino", programa=programa, destino=destino):
            return None
        return {"tipo": "fuga", "programa": programa, "destino": destino, "puerto": puerto,
                "ventana": not border_watch._is_expected([nombre]),
                "texto": "%s atiende dentro de tu equipo, pero se ha conectado con %s." % (programa, destino)}

    def apuntar(self, db, dia, t, a):
        """True si es la primera vez hoy."""
        clave = "|".join((dia, a["tipo"], a["programa"].lower(), decisiones.base(a["destino"]) if a["destino"] else "",
                          str(a["puerto"]) if a["tipo"] == "entrada" else ""))
        n = db.execute("insert or ignore into aviso(ts,dia,tipo,programa,destino,puerto,texto,clave,ventana) values(?,?,?,?,?,?,?,?,0)",
                       (int(t), dia, a["tipo"], a["programa"], a["destino"], a["puerto"], a["texto"], clave)).rowcount
        a["clave"] = clave
        return n > 0

    TITULOS = {"entrada": "Alguien ha entrado desde Internet", "fuga": "Un programa local ha salido a Internet", "captura": "La captura diaria ha fallado",
               "puerta": "Se ha abierto una puerta nueva"}

    def ensenar(self, avisos, dia):
        avisos = [a for a in avisos if a["ventana"]]
        if not avisos or not self.ajustes()["avisos"]:
            return
        with closing(self.db()) as db, db:
            ya = db.execute("select count(*) from aviso where dia=? and ventana=1", (dia,)).fetchone()[0]
            for a in avisos:
                if ya >= MAX_AVISOS_DIA:
                    return
                ya += 1
                texto = a["texto"] + (" Hoy no habrá más ventanas: el resto, en Atalaya." if ya == MAX_AVISOS_DIA else "")
                if self._avisar("Atalaya: " + self.TITULOS[a["tipo"]].lower(), texto):
                    db.execute("update aviso set ventana=1 where clave=?", (a["clave"],))

    def revisar_captura(self):
        """Si la captura diaria falta, fallo o no vio Internet, tambien es un aviso."""
        import panel
        t = self.reloj()
        diarias = [d for d in panel.dias(str(self.runs)) if not d["manual"]]
        if not diarias:
            return None
        ultima = self.runs / diarias[0]["dir"]
        horas = (t - (ultima / "metrics.json").stat().st_mtime) / 3600
        texto = ""
        if horas > HORAS_SIN_CAPTURA:
            texto = "La última es del %s. Mira si el equipo estaba apagado a esa hora." % panel._fecha_larga(diarias[0]["fecha"])
        elif (ultima / "ERROR.txt").exists():
            texto = "La del %s terminó con un error." % panel._fecha_larga(diarias[0]["fecha"])
        elif diarias[0]["internet"] != "ok":
            texto = "La del %s no pudo mirar Internet." % panel._fecha_larga(diarias[0]["fecha"])
        if not texto:
            return None
        a = {"tipo": "captura", "programa": "Atalaya", "destino": diarias[0]["dir"], "puerto": 0, "ventana": True, "texto": texto}
        with closing(self.db()) as db, db:
            nuevo = not db.execute("select 1 from aviso where tipo='captura' and destino=? and texto=?", (a["destino"], texto)).fetchone() \
                and self.apuntar(db, time.strftime("%Y-%m-%d", time.localtime(t)), t, a)
        if nuevo:
            self.ensenar([a], time.strftime("%Y-%m-%d", time.localtime(t)))
        return a if nuevo else None

    def revisar_puertas(self):
        """Una puerta nueva a tu red o a Internet es un aviso. Las de Tailscale solo se ven en la pantalla Puertas."""
        t = self.reloj()
        dia, avisos = time.strftime("%Y-%m-%d", time.localtime(t)), []
        normales = decisiones.leer(self.runs)
        for programa, puerto, donde in self.puertas.mirar():
            if not decisiones.es_normal(normales, "puerto", programa=programa, puerto=puerto):
                avisos.append({"tipo": "puerta", "programa": programa, "destino": str(puerto), "puerto": puerto, "ventana": True,
                               "texto": "%s acepta conexiones desde %s, en el puerto %d." % (programa, "Internet" if donde == "internet" else "los aparatos de tu red", puerto)})
        with closing(self.db()) as db, db:
            avisos = [a for a in avisos if self.apuntar(db, dia, t, a)]
        self.ensenar(avisos, dia)
        return avisos

    def limpiar(self):
        corte = time.strftime("%Y-%m-%d", time.localtime(self.reloj() - GUARDAR_DIAS * 86400))
        with closing(self.db()) as db, db:
            for tabla in ("visto", "latido", "aviso"):
                db.execute("delete from %s where dia<?" % tabla, (corte,))

    # --- el hilo
    def unico(self):
        """Solo una Atalaya vigila cada carpeta: dos contarian todo doble. El sistema suelta el cerrojo al cerrarse."""
        (self.runs / "_vigia").mkdir(parents=True, exist_ok=True)
        self.cerrojo = open(self.runs / "_vigia" / "vigia.lock", "a+")
        try:
            if os.name == "nt":
                import msvcrt
                self.cerrojo.seek(0)
                msvcrt.locking(self.cerrojo.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.cerrojo, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            self.cerrojo.close()
            return False

    def arrancar(self):
        if not self.hilo:
            if not self.unico():
                self.error = "Otra Atalaya ya está vigilando este equipo"
                return self
            threading.Thread(target=self.dueno.bucle, args=(self.parar,), name="nombres", daemon=True).start()
            self.hilo = threading.Thread(target=self._bucle, name="vigia", daemon=True)
            self.hilo.start()
        return self

    def _bucle(self):
        while not self.parar.is_set():
            try:
                self.mirar()
                if self.reloj() - self.revision_ts > 1800:
                    self.revision_ts = self.reloj()
                    self.revisar_captura()
                    self.limpiar()
                    threading.Thread(target=self._tareas, name="tareas", daemon=True).start()   # tardan: no paran la vigilancia
                self.error = ""
            except Exception as e:  # noqa: BLE001 - el vigia no se para por un fallo: lo dice y sigue
                self.error = "%s: %s" % (type(e).__name__, e)
            self.parar.wait(self.cada)

    def _tareas(self):
        """Lo que se hace cada media hora: mirar las puertas y, si toca, la copia. Cada una dice sus fallos en su pantalla."""
        for tarea in (self.revisar_puertas, lambda: copia.si_toca(self.runs, reloj=self.reloj)):
            try:
                tarea()
            except Exception:  # noqa: BLE001
                continue

    # --- lo que ve el panel
    def resumen(self, dia=""):
        """Un dia entero: horas vigiladas, programas, con quien hablaron y avisos."""
        t = self.reloj()
        hoy = time.strftime("%Y-%m-%d", time.localtime(t))
        dia = dia or hoy
        normales = decisiones.leer(self.runs)
        with closing(self.db()) as db:
            latidos = dict(db.execute("select hora, miradas from latido where dia=?", (dia,)).fetchall())
            filas = db.execute("select hora,programa,ip,puerto,sentido,nombre,primera,ultima,veces from visto where dia=?", (dia,)).fetchall()
            antes = {r[0] for r in db.execute("select distinct programa from visto where dia<?", (dia,))}
            previos = db.execute("select count(distinct dia) from latido where dia<?", (dia,)).fetchone()[0]
            avisos = db.execute("select ts,tipo,programa,destino,puerto,texto from aviso where dia=? order by ts desc", (dia,)).fetchall()
            dias = [r[0] for r in db.execute("select distinct dia from latido order by dia desc")]
        sabido = {f[2]: f[5] for f in filas if f[5]}
        porhora, progs = {}, {}
        for hora, programa, ip, puerto, sentido, _n, primera, ultima, veces in filas:
            destino = sabido.get(ip) or self.dueno.de(ip) or ip
            porhora.setdefault(hora, set()).add((programa, destino))
            p = progs.setdefault(programa, {"programa": programa, "primera": primera, "ultima": ultima, "destinos": {}, "nuevo": previos >= APRENDER_DIAS and programa not in antes and programa != SIN})
            p["primera"], p["ultima"] = min(p["primera"], primera), max(p["ultima"], ultima)
            d = p["destinos"].setdefault((destino, sentido), {"destino": destino, "ip": ip, "puerto": puerto, "sentido": sentido, "primera": primera, "ultima": ultima, "segundos": 0, "ia": nombres.es_ia(destino)})
            d["primera"], d["ultima"] = min(d["primera"], primera), max(d["ultima"], ultima)
            d["segundos"] += veces * self.cada
        for p in progs.values():
            for d in p["destinos"].values():             # un nombre con varias IP a la vez tampoco cuenta doble
                d["segundos"] = min(d["segundos"], d["ultima"] - d["primera"] + self.cada)
            p["destinos"] = sorted(p["destinos"].values(), key=lambda d: -d["ultima"])
        salida = []
        for ts, tipo, programa, destino, puerto, texto in avisos:
            item = {"fuga": {"tipo": "destino", "programa": programa, "destino": destino},
                    "entrada": {"tipo": "entrada", "programa": programa, "puerto": puerto},
                    "puerta": {"tipo": "puerto", "programa": programa, "puerto": puerto}}.get(tipo)
            campos = {k: v for k, v in (item or {}).items() if k != "tipo"}
            normal = bool(item) and decisiones.es_normal(normales, item["tipo"], **campos)
            salida.append({"ts": ts, "tipo": tipo, "que": self.TITULOS[tipo], "por": texto, "normal": normal,
                           "nivel": "alarma" if tipo == "entrada" else "aviso", "item": item if item and programa != SIN else None})
        salida.sort(key=lambda a: a["nivel"] != "alarma")        # lo rojo delante; dentro, lo ultimo primero
        por_vuelta = 3600 / self.cada
        hora_actual = time.localtime(t).tm_hour if dia == hoy else 23
        return {"dia": dia, "hoy": hoy, "dias": dias, "vivo": dia == hoy and t - self.ultima < max(30, self.cada * 4), "error": self.error,
                "ajustes": self.ajustes(), "segundos": min(86400, sum(latidos.values()) * self.cada),
                "horas": [{"hora": h, "vigilada": round(min(1.0, latidos.get(h, 0) / por_vuelta), 3), "contactos": len(porhora.get(h, ())), "futura": h > hora_actual,
                           "avisos": sum(1 for a in salida if time.localtime(a["ts"]).tm_hour == h and not a["normal"])} for h in range(24)],
                "programas": sorted(progs.values(), key=lambda p: (not p["nuevo"], -len(p["destinos"]), p["programa"].lower())),
                "avisos": salida, "aprendiendo": previos < APRENDER_DIAS}

#!/usr/bin/env python3
"""El asistente que instala, actualiza y quita Atalaya en Windows y en Linux. Solo biblioteca estandar.

    instalar.py                      abre el asistente en el navegador
    instalar.py --quitar             abre el asistente para desinstalar
    instalar.py --ya [--destino X] [--copia X] [--sin-acceso] [--sin-captura] [--arranque]     sin ventanas

El asistente es una pagina que sirve este mismo programa, solo en este equipo (127.0.0.1) y con una llave de un solo uso.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

AQUI = Path(__file__).resolve().parent
APP = AQUI.parent / "app"                     # los ficheros de Atalaya, dentro del instalador
WIN = os.name == "nt"
SIN_VENTANA = 0x08000000 if WIN else 0
MARCA = "INSTALADO.json"
TAREA = "NetWatch diario"
PUERTO = 8780
UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Atalaya"
TIPOS = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2"}


def orden(cmd, espera=60, **k):
    return subprocess.run([str(x) for x in cmd], capture_output=True, timeout=espera, stdin=subprocess.DEVNULL, creationflags=SIN_VENTANA, **k)


def ps(texto, **entorno):
    """PowerShell. Los valores van en el entorno: una ruta rara no puede convertirse en codigo."""
    r = orden(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "$ErrorActionPreference='Stop';" + texto],
              env=dict(os.environ, **{k: str(v) for k, v in entorno.items()}))
    if r.returncode:
        raise OSError((r.stderr or b"").decode("cp850", "replace").strip()[:300] or "PowerShell falló")
    return (r.stdout or b"").decode("cp850", "replace").strip()


def version(carpeta):
    try:
        m = re.search(r'^VERSION = "([\d.]+)"', (Path(carpeta) / "informe.py").read_text(encoding="utf-8"), re.M)
        return m[1] if m else ""
    except OSError:
        return ""


def carpeta_por_defecto():
    if WIN:
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "Programs" / "Atalaya"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "atalaya"


def en_marcha():
    """La Atalaya que contesta ahora mismo en 8780, o None."""
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open("http://127.0.0.1:%d/api/panel" % PUERTO, timeout=4) as r:
            return json.loads(r.read()).get("version") or "?"
    except Exception:  # noqa: BLE001
        return None


def de_la_tarea():
    """La carpeta de la que tira la captura diaria programada, o "" si no hay."""
    if WIN:
        r = orden(["schtasks", "/query", "/tn", TAREA, "/xml"])
        m = re.search(r'([A-Za-z]:\\[^"<>|]*?)\\run_daily\.(?:ps1|vbs)', (r.stdout or b"").decode("utf-16" if (r.stdout or b"")[:2] in (b"\xff\xfe", b"\xfe\xff") else "cp850", "replace"))
        return m[1] if m else ("?" if r.returncode == 0 else "")
    try:
        m = re.search(r'^ExecStart=\S+ "?(.+?)/captura\.py', (servicios() / "atalaya-captura.service").read_text(encoding="utf-8"), re.M)
        return m[1] if m else ""
    except OSError:
        return ""


def servicios():
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd" / "user"


def misma(a, b):
    return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))


def comprobar(destino=None):
    """Lo que hay en este equipo, dicho para el asistente."""
    d = Path(destino or carpeta_por_defecto())
    tshark = shutil.which("tshark") or (next((p for p in (r"C:\Program Files\Wireshark\tshark.exe",) if WIN and os.path.exists(p)), ""))
    tarea = de_la_tarea()
    return {"sistema": "Windows" if WIN else "Linux", "python": "%d.%d.%d" % sys.version_info[:3], "python_vale": sys.version_info >= (3, 10),
            "tshark": bool(tshark), "destino": str(d), "instalada": version(d), "nueva": version(APP), "en_marcha": en_marcha(),
            "tarea_ajena": tarea if tarea and not misma(tarea, d) else "", "arranque": False}


def mirar_destino(destino):
    d = Path(str(destino or "").strip().strip('"'))
    if not d.is_absolute():
        raise ValueError("escribe la ruta completa de la carpeta")
    if d.exists() and not d.is_dir():
        raise ValueError("eso es un fichero, no una carpeta")
    if d.exists() and any(d.iterdir()) and not (d / "atalaya.py").exists() and not (d / "runs").is_dir():
        raise ValueError("esa carpeta tiene otras cosas dentro. Elige una vacía")
    if (d / ".git").exists():
        raise ValueError("esa carpeta es una copia de trabajo del código, no una instalación")
    return d


def parar(destino):
    """Cierra solo la Atalaya de esa carpeta."""
    if WIN:
        ps("Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'python*' -and $_.CommandLine -and $_.CommandLine.ToLower().Contains($env:AT_RUTA.ToLower()) }"
           " | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }", AT_RUTA=Path(destino) / "atalaya.py")
    else:
        for p in Path("/proc").iterdir():
            try:
                args = (p / "cmdline").read_bytes().decode("utf-8", "replace").split("\0") if p.name.isdigit() else []
                if len(args) > 1 and args[1] == str(Path(destino) / "atalaya.py"):
                    os.kill(int(p.name), 15)
            except OSError:
                continue
    for _ in range(20):
        if en_marcha() is None:
            return
        time.sleep(0.25)


def python_del_programa():
    """El Python con el que se abrira Atalaya: sin consola en Windows."""
    exe = Path(sys.executable)
    w = exe.with_name("pythonw.exe")
    return w if WIN and w.exists() else exe


def copiar(destino):
    """Pone los ficheros nuevos y quita los que eran de la version anterior. Los datos (runs) no se tocan."""
    try:
        antes = json.loads((destino / MARCA).read_text(encoding="utf-8"))["ficheros"]
    except (OSError, ValueError, KeyError):
        antes = []
    if (destino / "atalaya.py").exists():
        guarda = destino / "runs" / "_anterior"
        for f in APP.rglob("*"):
            viejo = destino / f.relative_to(APP)
            if f.is_file() and viejo.is_file():
                (guarda / f.relative_to(APP)).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(viejo, guarda / f.relative_to(APP))
    nuevos = {}
    for f in sorted(APP.rglob("*")):
        if f.is_file() and "__pycache__" not in f.parts:
            rel = f.relative_to(APP).as_posix()
            (destino / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, destino / rel)
            nuevos[rel] = hashlib.sha256(f.read_bytes()).hexdigest()
    for f in sorted(p for p in AQUI.rglob("*") if p.is_file() and "__pycache__" not in p.parts):     # el propio asistente, para poder quitarla despues
        rel = "instalador/" + f.relative_to(AQUI).as_posix()
        (destino / rel).parent.mkdir(parents=True, exist_ok=True)
        if not misma(f, destino / rel):
            shutil.copyfile(f, destino / rel)
        nuevos[rel] = hashlib.sha256(f.read_bytes()).hexdigest()
    malos = [n for n, h in nuevos.items() if hashlib.sha256((destino / n).read_bytes()).hexdigest() != h]
    if malos:
        raise OSError("no se copiaron bien: " + ", ".join(malos[:3]))
    for n in antes:
        f = destino / n
        if n not in nuevos and destino in f.resolve().parents and f.is_file():
            f.unlink()
    if WIN:
        (destino / "python.txt").write_text(str(python_del_programa()) + "\n", encoding="mbcs")
    (destino / "runs").mkdir(exist_ok=True)
    (destino / MARCA).write_text(json.dumps({"version": version(APP), "cuando": time.strftime("%Y-%m-%d %H:%M:%S"), "ficheros": sorted(nuevos)}, indent=1), encoding="utf-8")
    return len(nuevos)


ATAJO = ("$w=New-Object -ComObject WScript.Shell;$otro=$false;foreach($c in $env:AT_DONDE.Split('|')){$s=$w.CreateShortcut((Join-Path ([Environment]::GetFolderPath($c)) 'Atalaya.lnk'));"
         "if($s.WorkingDirectory -and $s.WorkingDirectory -ne $env:AT_DIR){$otro=$true;continue};$s.TargetPath=\"$env:SystemRoot\\System32\\wscript.exe\";$s.Arguments='\"'+$env:AT_VBS+'\"';$s.WorkingDirectory=$env:AT_DIR;$s.IconLocation=$env:AT_ICO;"
         "$s.Description='Vigila la red de este equipo';$s.Save()};if($otro){throw 'Ya hay un acceso directo de otra Atalaya y no lo he cambiado'}")


def accesos(destino, escritorio):
    if WIN:
        ps(ATAJO, AT_DONDE="Programs|Desktop" if escritorio else "Programs", AT_VBS=destino / "Atalaya.vbs", AT_DIR=destino, AT_ICO=destino / "atalaya.ico")
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL) as k:
            for n, v in (("DisplayName", "Atalaya"), ("DisplayVersion", version(APP)), ("DisplayIcon", str(destino / "atalaya.ico")), ("InstallLocation", str(destino)),
                         ("Publisher", "Atalaya"), ("UninstallString", '"%s" "%s" --quitar' % (python_del_programa(), destino / "instalador" / "instalar.py"))):
                winreg.SetValueEx(k, n, 0, winreg.REG_SZ, v)
            for n in ("NoModify", "NoRepair"):
                winreg.SetValueEx(k, n, 0, winreg.REG_DWORD, 1)
        return
    ficha = ("[Desktop Entry]\nType=Application\nName=Atalaya\nComment=Vigila la red de este equipo\nExec=%s \"%s\" --open\nIcon=%s\nTerminal=false\nCategories=Network;Security;\n"
             % (sys.executable, destino / "atalaya.py", destino / "assets" / "atalaya.svg"))
    fichas = _fichas(escritorio)
    for f in fichas:
        otro = re.search(r'^Exec=\S+ "(.+?)/atalaya\.py"', f.read_text(encoding="utf-8", errors="replace"), re.M) if f.exists() else None
        if otro and not misma(otro[1], destino) and (Path(otro[1]) / "atalaya.py").exists():
            raise OSError("Ya hay un acceso directo de otra Atalaya y no lo he cambiado")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(ficha, encoding="utf-8")
        f.chmod(0o755)


def _fichas(escritorio=True):
    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "applications" / "atalaya.desktop"
    mesa = ""
    if escritorio:
        try:
            mesa = (orden(["xdg-user-dir", "DESKTOP"]).stdout or b"").decode().strip()
        except OSError:
            mesa = ""
    return [base] + ([Path(mesa) / "atalaya.desktop"] if mesa and Path(mesa).is_dir() and not misma(mesa, Path.home()) else [])


def programar(destino):
    """La captura diaria a una hora al azar."""
    if WIN:
        r = orden(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", destino / "install_task.ps1"])
        if r.returncode:
            raise OSError((r.stderr or b"").decode("cp850", "replace")[:200])
        return
    d = servicios()
    d.mkdir(parents=True, exist_ok=True)
    (d / "atalaya-captura.service").write_text('[Unit]\nDescription=Captura diaria de Atalaya\n\n[Service]\nType=oneshot\nExecStart=%s "%s/captura.py"\n' % (sys.executable, destino), encoding="utf-8")
    (d / "atalaya-captura.timer").write_text("[Unit]\nDescription=Captura diaria de Atalaya, a una hora al azar\n\n[Timer]\nOnCalendar=*-*-* 00:01:00\nRandomizedDelaySec=1435min\nPersistent=true\n\n"
                                             "[Install]\nWantedBy=timers.target\n", encoding="utf-8")
    for o in (["daemon-reload"], ["enable", "--now", "atalaya-captura.timer"]):
        r = orden(["systemctl", "--user", *o])
        if r.returncode:
            raise OSError((r.stderr or b"").decode("utf-8", "replace")[:200])


def desprogramar(destino):
    if not misma(de_la_tarea() or "?", destino):
        return
    if WIN:
        orden(["schtasks", "/delete", "/tn", TAREA, "/f"])
        return
    orden(["systemctl", "--user", "disable", "--now", "atalaya-captura.timer"])
    for n in ("atalaya-captura.service", "atalaya-captura.timer"):
        (servicios() / n).unlink(missing_ok=True)
    orden(["systemctl", "--user", "daemon-reload"])


def abrir(destino):
    k = {"cwd": str(destino), "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if WIN:
        subprocess.Popen(["wscript", "//nologo", str(destino / "Atalaya.vbs"), "/silencio"], creationflags=SIN_VENTANA, **k)
    else:
        subprocess.Popen([sys.executable, str(destino / "atalaya.py")], start_new_session=True, **k)
    for _ in range(40):
        if en_marcha():
            return True
        time.sleep(0.5)
    return False


def _de(destino, codigo, *args):
    """Ejecuta algo de la Atalaya recien instalada con su propio codigo."""
    r = orden([sys.executable, "-B", "-c", "import sys;sys.path.insert(0,sys.argv[1]);" + codigo, str(destino), *args], espera=300)
    if r.returncode:
        raise OSError((r.stderr or b"").decode("utf-8", "replace").strip().splitlines()[-1][:200])


def instalar(o, paso=lambda t: None):
    """Hace todo. Devuelve los avisos: lo que no se pudo hacer sin que impida usar Atalaya."""
    destino, avisos = mirar_destino(o.get("destino") or carpeta_por_defecto()), []
    if sys.version_info < (3, 10):
        raise ValueError("hace falta Python 3.10 o más nuevo")
    rescate = str(o.get("recuperar") or "").strip().strip('"')
    if rescate and any((destino / "runs").glob("20*")):
        raise ValueError("esa carpeta ya tiene datos de Atalaya. Para recuperar una copia, elige una carpeta nueva")
    if o.get("copia") and not Path(str(o["copia"]).strip().strip('"')).is_dir():
        raise ValueError("la carpeta de la copia de seguridad no existe o el disco no está conectado")
    otra = en_marcha()
    ya = (destino / "atalaya.py").exists()
    if ya:
        paso("Cerrando la Atalaya anterior")
        parar(destino)
        otra = en_marcha()
    paso("Copiando los ficheros")
    destino.mkdir(parents=True, exist_ok=True)
    copiar(destino)
    if rescate:
        paso("Recuperando tus datos de la copia")
        _de(destino, "import copia,tempfile,shutil,pathlib as p;d=tempfile.mkdtemp();copia.restaurar(sys.argv[2],p.Path(d)/'x');"
                     "shutil.copytree(p.Path(d)/'x'/'runs',p.Path(sys.argv[1])/'runs',dirs_exist_ok=True);shutil.rmtree(d)", rescate)
    if o.get("copia"):
        _de(destino, "import copia,pathlib as p;copia.elegir(p.Path(sys.argv[1])/'runs',sys.argv[2])", str(o["copia"]).strip().strip('"'))

    def intentar(texto, f, *a):
        paso(texto)
        try:
            f(*a)
        except Exception as e:  # noqa: BLE001 - Atalaya funciona sin esto: se cuenta y se sigue
            avisos.append("%s: no se pudo. %s" % (texto, str(e).strip()[:200]))
    intentar("Creando los accesos", accesos, destino, bool(o.get("acceso", True)))
    if o.get("captura", True):
        ajena = de_la_tarea()
        if ajena and not misma(ajena, destino):
            avisos.append("La captura diaria ya la hace otra Atalaya, la de %s. No la he cambiado." % ajena)
        else:
            intentar("Programando la captura diaria", programar, destino)
    if "arranque" in o:
        intentar("Ajustando el arranque", lambda: _de(destino, "import arranque;arranque.poner(sys.argv[2]=='1')", "1" if o["arranque"] else "0"))
    paso("Abriendo Atalaya")
    if otra:
        avisos.append("Ya hay otra Atalaya abierta (la %s). Solo puede haber una a la vez: ciérrala para usar esta." % otra)
    elif not abrir(destino):
        avisos.append("Atalaya está instalada, pero no ha contestado al abrirla. Prueba con su acceso directo.")
    return avisos


def quitar(destino, con_datos=False, paso=lambda t: None):
    """Quita lo que puso el instalador, y nada mas. Los datos se quedan salvo que se pida lo contrario."""
    destino = Path(destino).resolve()
    try:
        ficheros = json.loads((destino / MARCA).read_text(encoding="utf-8"))["ficheros"]
    except (OSError, ValueError, KeyError):
        raise ValueError("en esa carpeta no hay una Atalaya puesta con este instalador") from None
    paso("Cerrando Atalaya")
    parar(destino)
    paso("Quitando la captura diaria y los accesos")
    desprogramar(destino)
    try:
        _de(destino, "import arranque;arranque.activo() and arranque.poner(False)")
    except OSError:
        pass
    quitar_accesos(destino)
    paso("Quitando los ficheros")
    for n in ficheros + ["python.txt", MARCA]:
        f = destino / n
        if destino in f.resolve().parents and f.is_file():
            f.unlink()
    if con_datos and (destino / "runs").is_dir():
        shutil.rmtree(destino / "runs")
    for d in sorted((p for p in destino.rglob("*") if p.is_dir() and "runs" not in p.relative_to(destino).parts[:1]), key=lambda p: -len(p.parts)):
        if d.name == "__pycache__":
            shutil.rmtree(d, ignore_errors=True)
        elif not any(d.iterdir()):
            d.rmdir()
    if destino.is_dir() and not any(destino.iterdir()):
        destino.rmdir()


def quitar_accesos(destino):
    """Solo los que llevan a esta carpeta: los de otra Atalaya no se tocan."""
    if WIN:
        try:
            ps("$w=New-Object -ComObject WScript.Shell;foreach($c in 'Programs','Desktop'){$f=Join-Path ([Environment]::GetFolderPath($c)) 'Atalaya.lnk';"
               "if((Test-Path $f) -and $w.CreateShortcut($f).WorkingDirectory -eq $env:AT_DIR){Remove-Item $f}}", AT_DIR=destino)
        except OSError:
            pass
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL) as k:
                mia = misma(winreg.QueryValueEx(k, "InstallLocation")[0], destino)
            if mia:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL)
        except OSError:
            pass
    else:
        for f in _fichas():
            if f.exists() and '"%s/atalaya.py"' % destino in f.read_text(encoding="utf-8", errors="replace"):
                f.unlink()


class Asistente:
    """El estado del asistente y la pagina que lo enseña."""

    def __init__(self, modo="instalar", destino=None):
        self.modo, self.llave = modo, secrets.token_urlsafe(24)
        self.destino = destino or (AQUI.parent if (AQUI.parent / MARCA).exists() else None)
        self.estado = {"pasos": [], "fin": False, "error": "", "avisos": [], "trabajando": False}
        self.visto, self.cerrar = time.time(), threading.Event()
        self.candado = threading.Lock()
        yo = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _manda(self, codigo, cuerpo, tipo="application/json; charset=utf-8"):
                if not isinstance(cuerpo, bytes):
                    cuerpo = json.dumps(cuerpo, ensure_ascii=False).encode("utf-8")
                self.send_response(codigo)
                for k, v in (("Content-Type", tipo), ("Content-Length", str(len(cuerpo))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                             ("Referrer-Policy", "no-referrer"),
                             ("Content-Security-Policy", "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")):
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(cuerpo)

            def _vale(self):
                if (self.headers.get("Host") or "") != "127.0.0.1:%d" % self.server.server_address[1]:
                    self._manda(403, {"error": "host no permitido"})
                    return False
                return True

            def do_GET(self):  # noqa: N802
                if not self._vale():
                    return
                ruta = self.path.split("?")[0]
                nombre = {"/": "index.html"}.get(ruta, ruta.lstrip("/"))
                if ruta in ("/", "/asistente.css", "/asistente.js"):
                    f = AQUI / "web" / nombre
                elif ruta == "/logo.svg" or re.fullmatch(r"/plex-[456]00\.woff2", ruta):
                    raiz = APP if APP.is_dir() else AQUI.parent
                    f = raiz / "assets" / "atalaya.svg" if ruta == "/logo.svg" else raiz / "web" / "fuentes" / nombre
                else:
                    return self._manda(404, {"error": "no existe"})
                self._manda(200, f.read_bytes(), TIPOS[f.suffix])

            def do_POST(self):  # noqa: N802
                if not self._vale():
                    return
                origen = self.headers.get("Origin")
                if (origen and origen != "http://" + self.headers["Host"]) or not secrets.compare_digest(self.headers.get("X-Llave") or "", yo.llave):
                    return self._manda(403, {"error": "no permitido"})
                try:
                    o = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 65536)) or b"{}")
                    codigo, r = yo.pedir(self.path, o if isinstance(o, dict) else {})
                except ValueError as e:
                    codigo, r = 400, {"error": str(e)}
                self._manda(codigo, r)
        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d/#%s" % (self.servidor.server_address[1], self.llave)

    def pedir(self, ruta, o):
        self.visto = time.time()
        if ruta == "/api/estado":
            return 200, self.estado
        if ruta == "/api/equipo":
            return 200, dict(comprobar(o.get("destino") or self.destino), modo=self.modo)
        if ruta == "/api/carpeta":
            d = mirar_destino(o.get("destino"))
            return 200, {"instalada": version(d)}
        if ruta in ("/api/instalar", "/api/quitar"):
            with self.candado:
                if self.estado["trabajando"]:
                    return 409, {"error": "ya está en marcha"}
                if ruta == "/api/instalar":
                    mirar_destino(o.get("destino"))
                self.estado = {"pasos": [], "fin": False, "error": "", "avisos": [], "trabajando": True}
            threading.Thread(target=self.trabajar, args=(ruta, o), daemon=True).start()
            return 200, {"ok": True}
        if ruta == "/api/abrir":
            webbrowser.open("http://127.0.0.1:%d/" % PUERTO)
            return 200, {"ok": True}
        if ruta == "/api/cerrar":
            self.cerrar.set()
            return 200, {"ok": True}
        return 404, {"error": "no existe"}

    def trabajar(self, ruta, o):
        e = self.estado
        try:
            if ruta == "/api/instalar":
                e["avisos"] = instalar(o, e["pasos"].append)
            else:
                quitar(self.destino or o.get("destino") or carpeta_por_defecto(), bool(o.get("datos")), e["pasos"].append)
        except Exception as x:  # noqa: BLE001 - se enseña en el asistente
            e["error"] = str(x)[:300] or type(x).__name__
        e["fin"], e["trabajando"] = True, False

    def servir(self, navegador=True):
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()
        if navegador:
            webbrowser.open(self.url)
        while not self.cerrar.wait(1):
            if time.time() - self.visto > 900 and not self.estado["trabajando"]:      # la pagina se cerro sin decir nada
                break
        time.sleep(0.5)
        self.servidor.shutdown()


def main():
    ap = argparse.ArgumentParser(description="Instala Atalaya")
    ap.add_argument("--quitar", action="store_true")
    ap.add_argument("--ya", action="store_true", help="sin asistente")
    ap.add_argument("--destino")
    ap.add_argument("--copia")
    ap.add_argument("--recuperar")
    ap.add_argument("--sin-acceso", action="store_true")
    ap.add_argument("--sin-captura", action="store_true")
    ap.add_argument("--arranque", action="store_true")
    ap.add_argument("--con-datos", action="store_true")
    a = ap.parse_args()
    if a.ya:
        try:
            if a.quitar:
                quitar(a.destino or carpeta_por_defecto(), a.con_datos, print)
            else:
                o = {"destino": a.destino, "copia": a.copia, "recuperar": a.recuperar, "acceso": not a.sin_acceso, "captura": not a.sin_captura}
                if a.arranque:
                    o["arranque"] = True
                for x in instalar(o, print):
                    print("AVISO: " + x)
        except (ValueError, OSError) as e:
            sys.exit("No se pudo: %s" % e)
        print("Listo.")
        return
    if a.quitar and (AQUI.parent / MARCA).exists():
        # quitarse a uno mismo: se trabaja desde una copia temporal
        import tempfile
        d = Path(tempfile.mkdtemp(prefix="atalaya-quitar-"))
        shutil.copytree(AQUI, d / "instalador")
        for x in ("assets", "web/fuentes"):
            shutil.copytree(AQUI.parent / x, d / x)
        subprocess.Popen([sys.executable, str(d / "instalador" / "instalar.py"), "--quitar", "--destino", str(AQUI.parent)], cwd=str(d), creationflags=SIN_VENTANA)
        return
    s = Asistente("quitar" if a.quitar else "instalar", Path(a.destino) if a.destino else None)
    print("Si no se abre solo, entra en: " + s.url)
    s.servir()


if __name__ == "__main__":
    main()

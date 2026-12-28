"""Que Atalaya arranque sola al iniciar sesion. Lo enciende y lo apaga su dueño desde el panel. Solo biblioteca estandar."""
import os
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
CLAVE = r"Software\Microsoft\Windows\CurrentVersion\Run"
NOMBRE = "Atalaya"


def orden():
    if os.name == "nt":
        return '"%s" "%s" /silencio' % (os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "wscript.exe"), RAIZ / "Atalaya.vbs")
    return 'python3 "%s"' % (RAIZ / "atalaya.py")


def _escritorio():
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "autostart" / "atalaya.desktop"


def activo():
    if os.name != "nt":
        return _escritorio().exists()
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, CLAVE) as k:
            return winreg.QueryValueEx(k, NOMBRE)[0] == orden()
    except OSError:
        return False


def poner(si):
    """Enciende o apaga. Devuelve como ha quedado."""
    if os.name != "nt":
        f = _escritorio()
        if si:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("[Desktop Entry]\nType=Application\nName=Atalaya\nExec=%s\nTerminal=false\n" % orden(), encoding="utf-8")
        elif f.exists():
            f.unlink()
        return activo()
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CLAVE) as k:
        if si:
            winreg.SetValueEx(k, NOMBRE, 0, winreg.REG_SZ, orden())
        else:
            try:
                winreg.DeleteValue(k, NOMBRE)
            except FileNotFoundError:
                pass
    return activo()

"""Las conexiones TCP que hay ahora mismo y de que programa son. Solo biblioteca estandar.

En Windows se pregunta directamente al sistema (iphlpapi), sin lanzar netstat: se puede mirar cada
pocos segundos sin que se note. En Linux se leen /proc/net/tcp y /proc/net/tcp6.
Lo que va por UDP (parte del trafico de los navegadores) no dice con quien habla, y no sale aqui.
"""
import collections
import os
import re
import socket
import struct

Conexion = collections.namedtuple("Conexion", "local lport remota rport estado pid")
ESTADOS = {1: "CERRADA", 2: "ESCUCHA", 3: "LLAMANDO", 4: "RECIBIENDO", 5: "ABIERTA", 6: "CERRANDO", 7: "CERRANDO",
           8: "CERRANDO", 9: "CERRANDO", 10: "CERRANDO", 11: "TERMINADA", 12: "CERRADA"}
EN_LINUX = {"01": 5, "02": 3, "03": 4, "04": 6, "05": 7, "06": 11, "07": 1, "08": 8, "09": 10, "0A": 2, "0B": 9}


def _puerto(n):
    return socket.ntohs(n & 0xFFFF)


def leer_tabla4(b):
    """MIB_TCPTABLE_OWNER_PID: numero de filas y filas de seis enteros de 32 bits."""
    out = []
    for i in range(struct.unpack_from("<I", b)[0]):
        estado, la, lp, ra, rp, pid = struct.unpack_from("<I4sI4sII", b, 4 + i * 24)
        out.append(Conexion(socket.inet_ntop(socket.AF_INET, la), _puerto(lp), socket.inet_ntop(socket.AF_INET, ra), _puerto(rp),
                            ESTADOS.get(estado, ""), pid))
    return out


def leer_tabla6(b):
    """MIB_TCP6TABLE_OWNER_PID: filas de 56 bytes."""
    out = []
    for i in range(struct.unpack_from("<I", b)[0]):
        la, _, lp, ra, _, rp, estado, pid = struct.unpack_from("<16sII16sIIII", b, 4 + i * 56)
        out.append(Conexion(_v6(la), _puerto(lp), _v6(ra), _puerto(rp), ESTADOS.get(estado, ""), pid))
    return out


def _v6(b):
    if b[:12] == b"\0" * 10 + b"\xff\xff":          # una IPv4 escrita como IPv6
        return socket.inet_ntop(socket.AF_INET, b[12:])
    return socket.inet_ntop(socket.AF_INET6, b)


def leer_proc(texto, duenos=None):
    """El contenido de /proc/net/tcp o tcp6."""
    out = []
    for linea in texto.splitlines()[1:]:
        f = linea.split()
        if len(f) < 10:
            continue
        def extremo(s):
            ip, p = s.split(":")
            crudo = b"".join(struct.pack("=I", int(ip[i:i + 8], 16)) for i in range(0, len(ip), 8))
            return (_v6(crudo) if len(crudo) == 16 else socket.inet_ntop(socket.AF_INET, crudo)), int(p, 16)
        (l, lp), (r, rp) = extremo(f[1]), extremo(f[2])
        out.append(Conexion(l, lp, r, rp, ESTADOS.get(EN_LINUX.get(f[3], 0), ""), (duenos or {}).get(f[9], 0)))
    return out


def _windows():
    import ctypes
    from ctypes import wintypes
    api = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    api.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL, wintypes.ULONG, ctypes.c_int, wintypes.ULONG]
    api.restype = wintypes.DWORD
    out = []
    for familia, leer in ((2, leer_tabla4), (23, leer_tabla6)):
        n = wintypes.DWORD(0)
        api(None, ctypes.byref(n), False, familia, 5, 0)
        for _ in range(5):                            # la tabla puede crecer entre las dos llamadas
            buf = ctypes.create_string_buffer(n.value + 4096)
            n = wintypes.DWORD(len(buf))
            r = api(buf, ctypes.byref(n), False, familia, 5, 0)
            if r == 0:
                out += leer(buf.raw)
                break
            if r != 122:
                raise OSError("GetExtendedTcpTable: error %d" % r)
        else:
            raise OSError("GetExtendedTcpTable: la tabla no para de crecer")
    return out


def _programas_windows():
    import ctypes
    from ctypes import wintypes

    class Entrada(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("pid", wintypes.DWORD),
                    ("heap", ctypes.c_size_t), ("mod", wintypes.DWORD), ("hilos", wintypes.DWORD),
                    ("padre", wintypes.DWORD), ("prio", ctypes.c_long), ("flags", wintypes.DWORD), ("exe", ctypes.c_wchar * 260)]
    k = ctypes.WinDLL("kernel32")
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k.Process32FirstW.argtypes = k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entrada)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    foto = k.CreateToolhelp32Snapshot(2, 0)
    if foto in (None, ctypes.c_void_p(-1).value):
        return {}
    out, e = {}, Entrada()
    e.dwSize = ctypes.sizeof(Entrada)
    try:
        sigue = k.Process32FirstW(foto, ctypes.byref(e))
        while sigue:
            out[e.pid] = e.exe
            sigue = k.Process32NextW(foto, ctypes.byref(e))
    finally:
        k.CloseHandle(foto)
    return out


def _linux():
    duenos = {}
    for pid in (p for p in os.listdir("/proc") if p.isdigit()):
        try:
            for fd in os.listdir("/proc/%s/fd" % pid):
                m = re.match(r"socket:\[(\d+)\]", os.readlink("/proc/%s/fd/%s" % (pid, fd)))
                if m:
                    duenos[m[1]] = int(pid)
        except OSError:
            continue
    out = []
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(f) as fh:
                out += leer_proc(fh.read(), duenos)
        except OSError:
            continue
    return out


def _programas_linux():
    out = {}
    for pid in (p for p in os.listdir("/proc") if p.isdigit()):
        try:
            with open("/proc/%s/comm" % pid) as fh:
                out[int(pid)] = fh.read().strip()
        except OSError:
            continue
    return out


def ahora():
    """Todas las conexiones TCP de este momento."""
    return _windows() if os.name == "nt" else _linux()


def programas():
    """{pid: nombre}, sin .exe."""
    crudo = _programas_windows() if os.name == "nt" else _programas_linux()
    return {p: re.sub(r"(?i)\.exe$", "", n) for p, n in crudo.items()}


def nombres_dns(texto):
    """{ip: dominio} de `ipconfig /displaydns`. No depende del idioma: el dominio va encima de una linea de guiones."""
    out, dominio, previa = {}, "", ""
    for linea in str(texto or "").splitlines():
        s = linea.strip()
        if s and not s.strip("-"):
            dominio = previa
        elif dominio and ": " in s:
            valor = s.rsplit(": ", 1)[1].strip()
            for familia in (socket.AF_INET, socket.AF_INET6):
                try:
                    out[socket.inet_ntop(familia, socket.inet_pton(familia, valor))] = dominio.lower().rstrip(".")
                    break
                except OSError:
                    continue
        if s:
            previa = s
    return out

#!/usr/bin/env python3
"""Fabrica los instaladores a partir del codigo. Solo biblioteca estandar.

    python instalador/construir.py <carpeta de salida>
En cualquier sistema hace Atalaya-Instalador.run (Linux). En Windows, ademas, Atalaya-Instalador.exe con el compilador de Windows.
"""
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parent
APP = ["*.py", "*.ps1", "*.vbs", "*.ico", "README.md", "LICENSE", "web/**/*", "assets/*"]
ASISTENTE = ["instalar.py", "web/*"]
CSC = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"


def ficheros():
    out = {}
    for base, patrones, prefijo in ((RAIZ, APP, "app/"), (AQUI, ASISTENTE, "instalador/")):
        for p in patrones:
            for f in sorted(base.glob(p)):
                if f.is_file() and "__pycache__" not in f.parts:
                    out[prefijo + f.relative_to(base).as_posix()] = f.read_bytes()
    return dict(sorted(out.items()))


def linux(cosas):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for n, datos in cosas.items():
            i = tarfile.TarInfo(n)
            i.size, i.mode, i.mtime = len(datos), 0o644, 1767225600
            t.addfile(i, io.BytesIO(datos))
    carga = b.getvalue()
    cabecera = (AQUI / "linux" / "cabecera.sh").read_bytes().replace(b"\r\n", b"\n")
    return cabecera + b"#HUELLA " + hashlib.sha256(carga).hexdigest().encode() + b"\n__CARGA__\n" + carga


def windows(cosas, salida, csc=CSC):
    with tempfile.TemporaryDirectory() as d:
        z = Path(d) / "carga.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
            for n, datos in cosas.items():
                f.writestr(n, datos)
        r = subprocess.run([str(csc), "/nologo", "/target:winexe", "/optimize+", "/codepage:65001", "/out:" + str(salida), "/win32icon:" + str(RAIZ / "atalaya.ico"),
                            "/resource:%s,carga.zip" % z, "/r:System.Windows.Forms.dll", "/r:System.IO.Compression.dll", "/r:System.IO.Compression.FileSystem.dll",
                            str(AQUI / "windows" / "Arranque.cs")], capture_output=True, stdin=subprocess.DEVNULL)
        if r.returncode:
            sys.exit("no se pudo compilar:\n" + (r.stdout or b"").decode("cp850", "replace") + (r.stderr or b"").decode("cp850", "replace"))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    salida = Path(sys.argv[1])
    salida.mkdir(parents=True, exist_ok=True)
    cosas = ficheros()
    run = salida / "Atalaya-Instalador.run"
    run.write_bytes(linux(cosas))
    run.chmod(0o755)
    hechos = [run]
    if CSC.exists():
        windows(cosas, salida / "Atalaya-Instalador.exe")
        hechos.append(salida / "Atalaya-Instalador.exe")
    texto = "".join("%s  %s\n" % (hashlib.sha256(f.read_bytes()).hexdigest(), f.name) for f in hechos)
    (salida / "HUELLAS.txt").write_bytes(texto.encode("utf-8"))
    print("%d ficheros dentro\n%s" % (len(cosas), texto), end="")


if __name__ == "__main__":
    main()

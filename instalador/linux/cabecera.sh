#!/bin/sh
# Instalador de Atalaya para Linux. Lleva dentro el programa entero: no descarga nada.
#   sh Atalaya-Instalador.run              abre el asistente
#   sh Atalaya-Instalador.run --ya         instala sin preguntar (opciones: --ya --help)
set -eu
PY=""
for p in python3 python3.14 python3.13 python3.12 python3.11 python3.10; do
  if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import sys;sys.exit(sys.version_info<(3,10))' 2>/dev/null; then PY=$(command -v "$p"); break; fi
done
if [ -z "$PY" ]; then echo "Atalaya necesita Python 3.10 o mas nuevo. Instala el paquete python3 y vuelve a abrir este fichero." >&2; exit 1; fi
D=$(mktemp -d "${TMPDIR:-/tmp}/atalaya-instalador.XXXXXX")
trap 'rm -rf "$D"' EXIT INT TERM
N=$(awk '/^__CARGA__$/{print NR+1; exit}' "$0")
S=$(sed -n 's/^#HUELLA //p' "$0" | head -n 1)
tail -n +"$N" "$0" > "$D/carga.tgz"
if [ "$("$PY" -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$D/carga.tgz")" != "$S" ]; then
  echo "Este fichero esta incompleto o danado. Copialo otra vez." >&2; exit 1; fi
"$PY" -c 'import sys,tarfile;tarfile.open(sys.argv[1]).extractall(sys.argv[2])' "$D/carga.tgz" "$D"
"$PY" -B "$D/instalador/instalar.py" "$@"
exit $?

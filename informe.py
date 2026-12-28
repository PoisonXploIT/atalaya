"""El informe del dia, para leerlo en dos minutos: que ha pasado, que hago y que no se sabe.

Solo biblioteca estandar. Todo sale de panel.dia: el informe y el panel no pueden decir cosas distintas.
    python informe.py <carpeta runs> [dia ...]      sin dias, rehace todos los que tengan datos
"""
import html
import ipaddress
import os
import shutil
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import panel
import vigia

VERSION = "2.7.0"
MAX_ACCIONES = 5
MAX_PROGRAMAS = 10
PLANTILLA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web", "informe.html")
NAVEGADORES = [os.environ.get("ATALAYA_CHROME", ""), r"C:\Program Files\Google\Chrome\Application\chrome.exe",
               r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
               r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
if os.name != "nt":
    NAVEGADORES += [shutil.which(x) or "" for x in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge", "brave-browser")]

# Que mira cada comprobacion, dicho para quien no sabe de redes.
MIRA = {
    "Destinos en Internet": "Si todo lo que sale de tu equipo va a sitios conocidos.",
    "Programas que hablan dentro y fuera": "Si algún programa puede hacer de puente entre tu equipo e Internet.",
    "Rechazos": "Si hay más llamadas sin respuesta de lo habitual.",
    "Puertos abiertos": "Si algo nuevo acepta conexiones desde tu red.",
    "Accesos denegados": "Si alguien prueba claves o permisos dentro del equipo.",
    "Servicios apagados": "Si tus programas llaman a otros que no están en marcha.",
    "Espera por IPv6": "Si se pierde tiempo probando primero una dirección que no contesta.",
    "Receptores saturados": "Si algún programa no da abasto con lo que recibe.",
}


def _plural(n, uno, varios):
    return "%d %s" % (n, uno if n == 1 else varios)


def _lista(cosas):
    cosas = [str(c) for c in cosas]
    return cosas[0] if len(cosas) == 1 else ", ".join(cosas[:-1]) + " y " + cosas[-1] if cosas else ""


def _es_ip(texto):
    try:
        ipaddress.ip_address(str(texto))
        return True
    except ValueError:
        return False


def _fecha(d):
    return "%s de %s" % (panel._fecha_larga(d["fecha"]), d["fecha"][:4])


def acciones(d):
    """Que hacer, lo mas serio primero. Cada una: que, pasa, importa, arreglo, resuelto, urgente."""
    out = []

    def pon(que, pasa, importa, arreglo, resuelto, urgente=False):
        out.append({"que": que, "pasa": pasa, "importa": importa, "arreglo": arreglo,
                    "resuelto": resuelto, "urgente": urgente})

    estado = {c["nombre"]: c for c in d["comprobaciones"] if c["estado"] in ("Revisar", "Alarma")}
    destinos = d["destinos"]
    fugas = [x for x in destinos if x["tipo"] == "Fuga"]
    entradas = [x for x in destinos if x["tipo"] == "Entrada"]
    raros = [x for x in destinos if x["tipo"] == "Sin explicar"]
    partes = d["rechazos"]["partes"]

    if fugas:
        f = max(fugas, key=lambda x: x["sale"])
        pon("Comprueba por qué %s salió a Internet" % f["programa"],
            "Envió %s a %s, y ese programa solo debería hablar dentro de tu equipo." % (panel.tamano(f["sale"]), f["destino"]),
            "Puede ser una configuración tuya o datos que salen sin que lo sepas.",
            "Si no lo has configurado tú, ciérralo y mira qué lo arranca.",
            "En la próxima captura no sale ninguna fuga.", True)
    if entradas:
        pon("Revisa quién llama a tu equipo desde fuera",
            "%s desde Internet a este equipo." % _plural(len(entradas), "intento de conexión", "intentos de conexión"),
            "Si hay un puerto abierto a Internet, cualquiera puede probarlo.",
            "Mira en el router qué puertos están abiertos y cierra los que no uses.",
            "En la próxima captura no sale ninguna entrada.", True)
    if d["internet"] != "ok":
        pon("Repite la captura", "No se grabó nada de la conexión a Internet.",
            "Sin esos datos no se puede saber si salió algo: este día no se puede dar por bueno.",
            "Abre Atalaya y pulsa «Capturar ahora».", "El informe nuevo trae la lista de quién habló con Internet.", True)
    if raros:
        r = max(raros, key=lambda x: x["sale"])
        pon("Identifica %s" % _plural(len(raros), "destino sin explicar", "destinos sin explicar"),
            "El de más tráfico es %s: %s le envió %s." % (r["destino"], r["programa"], panel.tamano(r["sale"])),
            "No es de los conocidos y mueve más de lo normal, o usa un puerto poco habitual.",
            "Mira si reconoces el programa. Si no te suena, pregunta por el destino en la pantalla Frontera.",
            "Sabes qué es cada uno, o deja de aparecer.")
    nuevos = [p for p in partes if p.get("desde")]
    for p in nuevos:
        pon("Arranca %s o deja de llamarlo" % p["nombre"],
            "No contesta desde el %s. Recibe %s llamadas por minuto sin respuesta."
            % (panel._fecha_larga(p["desde"]), panel._entero(p["min"])),
            "Antes funcionaba: algo se paró ese día, y lo que dependa de él puede estar fallando.",
            "Mira si el servicio del puerto %d está en marcha. Si ya no lo usas, desactiva el programa que lo llama." % p["puerto"],
            "Desaparece de la lista de quién no contesta.")
    caidos = [p for p in partes if p.get("caido") and not p.get("desde")]
    for p in caidos:
        pon("Arranca %s o deja de llamarlo" % p["nombre"],
            "Recibe %s llamadas por minuto y nadie responde. No se sabe desde cuándo: ya fallaba en las capturas que guardas."
            % panel._entero(p["min"]) if p.get("normal") else
            "Recibe %s llamadas por minuto y nadie responde." % panel._entero(p["min"]),
            "Lo que dependa de él puede estar fallando.",
            "Mira si el servicio del puerto %d está en marcha. Si ya no lo usas, desactiva el programa que lo llama." % p["puerto"],
            "Desaparece de la lista de quién no contesta.")
    if "Rechazos" in estado and not nuevos and not caidos:
        pon("Mira por qué hay más llamadas sin respuesta", d["rechazos"]["frase"],
            "Una subida así suele ser un programa que se ha parado.",
            "En la pantalla Hoy, mira quién no contesta y arráncalo.", "La cifra vuelve a lo normal.")
    if "Puertos abiertos" in estado:
        pon("Comprueba los puertos nuevos", estado["Puertos abiertos"]["por"],
            "Un puerto visible desde tu red es una puerta que otros aparatos pueden probar.",
            "Mira qué programa lo abrió. Si no lo necesitas desde fuera, limítalo a 127.0.0.1.",
            "La comprobación «Puertos abiertos» vuelve a «Sin novedad».")
    if "Accesos denegados" in estado:
        pon("Revisa los accesos denegados", estado["Accesos denegados"]["por"],
            "Suele ser una clave caducada; también puede ser alguien probando claves.",
            "Mira qué programa los provoca y renueva su clave.", "La cifra vuelve a lo normal.")
    if "Programas que hablan dentro y fuera" in estado:
        pon("Comprueba los programas puente", estado["Programas que hablan dentro y fuera"]["por"],
            "Un programa que habla con tu equipo y con Internet a la vez puede sacar datos.",
            "Si no reconoces alguno, ciérralo y mira qué lo arranca.", "Los reconoces todos.")
    if "Espera por IPv6" in estado:
        lentos = [p["nombre"] for p in partes if p.get("ipv6") and p["puerto"] not in panel.IPV6_DE_SPLUNK]
        pon("Evita la espera al conectar con %s" % _lista(lentos) if lentos else "Evita la espera por IPv6",
            "%s El servicio funciona, pero el programa que lo llama prueba antes por IPv6, donde nadie contesta."
            % estado["Espera por IPv6"]["por"],
            "No es peligroso: es tiempo perdido en cada conexión, unos 2 segundos.",
            "En la configuración del programa que se conecta, cambia «localhost» por «127.0.0.1».",
            "La comprobación «Espera por IPv6» pasa a «Sin novedad».")
    if "Servicios apagados" in estado:
        ya = [p["puerto"] for p in nuevos + caidos]
        muertos = [p for p in d["puertos"] if p["servicio"] == "Apagado" and p["puerto"] not in ya]
        nombres = [panel._nombre_puerto(p["puerto"]) for p in muertos[:4]]
        pon("Quita las llamadas a programas apagados",
            "%s%s" % (estado["Servicios apagados"]["por"], " Son: %s." % _lista(nombres) if nombres else ""),
            "No es peligroso, pero ensucia las capturas y puede tapar algo importante.",
            "Arranca el servicio si lo necesitas, o quítalo de la lista del programa que lo busca.",
            "La comprobación «Servicios apagados» pasa a «Sin novedad».")
    if "Receptores saturados" in estado:
        pon("Mira qué programa no da abasto", estado["Receptores saturados"]["por"],
            "Los datos esperan en cola y todo va más lento.", "Reinicia el programa que más recibe.",
            "La comprobación «Receptores saturados» vuelve a «Sin novedad».")
    return out[:MAX_ACCIONES]


def resumen(d, acts):
    """Las tres preguntas de quien solo va a leer el principio."""
    sale = sum(x["sale"] for x in d["destinos"])
    ventana = d["cifras"][-1]["valor"].replace(" s", " segundos")
    if d["estado"] == "alarma":
        uno = "Sí, míralo cuanto antes. %s" % d["texto"]
    elif d["internet"] != "ok":
        uno = "No se sabe. La captura de Internet no grabó nada, así que este día no se puede dar por bueno."
    elif d["estado"] == "revisar":
        n = sum(1 for x in d["destinos"] if x["tipo"] == "Sin explicar")
        uno = "No hay fugas claras, pero %s de %d sin explicar." % (
            "queda 1 destino" if n == 1 else "quedan %d destinos" % n, len(d["destinos"]))
    else:
        uno = ("No. En los %s vigilados, tus programas enviaron %s a %s, y ninguno quedó sin explicar. Nadie intentó entrar desde fuera."
               % (ventana, panel.tamano(sale), _plural(len(d["destinos"]), "destino", "destinos")))
    r = d["rechazos"]
    nuevos = [p for p in r["partes"] if p.get("desde")]
    if nuevos:
        dos = "%s: %s." % ("Sí, desde hoy" if any(p["desde"] == d["fecha"] for p in nuevos) else "Nada nuevo hoy, pero sigue pendiente",
                            _lista(["%s no contesta desde el %s" % (p["nombre"], panel._fecha_larga(p["desde"])) for p in nuevos]))
        if r["normal"] is not None and r["min"] <= r["aviso"]:
            dos += " El resto se mueve en lo habitual."
    elif r["normal"] is None:
        dos = "Aún no se sabe: hacen falta al menos tres capturas diarias para comparar."
    elif r["min"] is not None and r["min"] > r["aviso"]:
        dos = "Sí. Hay más del doble de llamadas sin respuesta de lo habitual."
    else:
        dos = "No. La actividad dentro del equipo es la de siempre."
        caidos = [p["nombre"] for p in r["partes"] if p.get("caido")]
        if caidos:
            dos += " Pero %s %s sin contestar." % (_lista(caidos), "sigue" if len(caidos) == 1 else "siguen")
    urgentes = sum(1 for a in acts if a["urgente"])
    if not acts:
        tres = "Nada."
    elif urgentes:
        tres = "%s cuanto antes. %s" % (_plural(urgentes, "cosa", "cosas"), "Está la primera en la lista." if urgentes == 1 else "Están las primeras en la lista.")
    else:
        tres = "Nada urgente. Hay %s, por orden de importancia." % _plural(len(acts), "arreglo pendiente", "arreglos pendientes")
    return [("¿Ha salido o entrado algo que no debía?", uno), ("¿Ha cambiado algo?", dos), ("¿Qué tengo que hacer?", tres)] + resto_del_dia(d)


def resto_del_dia(d):
    """Lo que vio la vigilancia continua el dia anterior, entero. [] si no estaba en marcha."""
    v = d.get("ayer")
    if not v:
        return []
    horas = int(round(v["segundos"] / 3600.0))
    texto = "Ayer se vigilaron %s y %s con Internet. " % (_plural(horas, "hora", "horas") if horas else "menos de una hora",
                                                         _plural(v["programas"], "programa habló", "programas hablaron"))
    if v["avisos"]:
        texto += "Hubo %s: %s" % (_plural(len(v["avisos"]), "aviso", "avisos"), v["avisos"][0])
        if len(v["avisos"]) > 1:
            texto += " El resto está en la pantalla Vigilancia."
    else:
        texto += "No hubo ningún aviso."
    if v["nuevos"]:
        texto += " Por primera vez: %s." % _lista(v["nuevos"][:4])
    return [("¿Y el resto del día?", texto)]


def programas(d):
    """Quien hablo con Internet y con quien, sin direcciones numericas."""
    out = []
    for p in d["procesos"][:MAX_PROGRAMAS]:
        suyos = sorted((x for x in d["destinos"] if x["programa"] == p["nombre"]), key=lambda x: -(x["sale"] + x["entra"]))
        nombres = []
        for x in suyos:
            if not _es_ip(x["destino"]) and x["destino"] not in nombres:
                nombres.append(x["destino"])
        sin = sum(1 for x in suyos if _es_ip(x["destino"]))
        con = nombres[:3]
        if len(nombres) > 3:
            con.append("%d más" % (len(nombres) - 3))
        if sin:
            con.append(_plural(sin, "dirección sin nombre", "direcciones sin nombre"))
        out.append({"programa": p["nombre"], "sale": panel.tamano(p["sale"]), "entra": panel.tamano(p["entra"]),
                    "con": _lista(con) or "Sin detalle", "alarma": bool(p.get("alarma"))})
    return out


def limites(d):
    out = ["Las cantidades son de los %s de la captura. El resto del día se apunta quién habla con quién, pero no cuánto."
           % d["cifras"][-1]["valor"].replace(" s", " segundos") if d.get("ayer") else
           "Se vigilan %s al día. Lo que pase el resto del tiempo no sale aquí." % d["cifras"][-1]["valor"].replace(" s", " segundos"),
           "Se ve con quién habla cada programa y cuánto, no lo que dicen: el contenido va cifrado."]
    sin = sum(1 for x in d["destinos"] if x["programa"] == "Sin identificar")
    if sin:
        out.append("En %s no se pudo saber qué programa fue: la conexión duró muy poco." % _plural(sin, "destino", "destinos"))
    if any(c["estado"] == "Sin datos" for c in d["comprobaciones"]):
        out.append("«Sin datos» significa que esa comprobación no se pudo hacer. No quiere decir que esté bien.")
    return out


def _pie(d):
    return "Atalaya %s. Este día en el panel: http://127.0.0.1:8780/#/hoy?dia=%s" % (VERSION, d["dir"])


def markdown(d):
    def c(t):
        return " ".join(str(t).split()).replace("|", "\\|")
    acts = acciones(d)
    L = ["# Informe de red del %s" % _fecha(d), "", "**%s**" % c(d["titulo"]), "", "## En resumen", ""]
    L += ["- **%s** %s" % (p, c(r)) for p, r in resumen(d, acts)]
    if acts:
        L += ["", "## Qué hacer, por orden", ""]
        for i, a in enumerate(acts, 1):
            L += ["%d. **%s**%s" % (i, c(a["que"]), " (cuanto antes)" if a["urgente"] else ""), "   - Qué pasa: %s" % c(a["pasa"]),
                  "   - Por qué importa: %s" % c(a["importa"]), "   - Cómo se arregla: %s" % c(a["arreglo"]),
                  "   - Estará resuelto cuando: %s" % c(a["resuelto"])]
    ps = programas(d)
    if ps:
        L += ["", "## Quién habló con Internet", "", "| Programa | Envió | Recibió | Con quién |", "|---|---|---|---|"]
        L += ["| %s | %s | %s | %s |" % (c(p["programa"]), p["sale"], p["entra"], c(p["con"])) for p in ps]
    L += ["", "## Comprobaciones", "", "| Comprobación | Resultado | Detalle |", "|---|---|---|"]
    L += ["| %s | %s | %s |" % (c(x["nombre"]), x["estado"], c(x["por"])) for x in d["comprobaciones"]]
    L += ["", "## Lo que este informe no ve", ""] + ["- %s" % c(x) for x in limites(d)]
    return "\n".join(L + ["", _pie(d), ""])


def pagina(d):
    e = html.escape
    acts = acciones(d)
    res = "".join("<div><dt>%s</dt><dd>%s</dd></div>" % (e(p), e(r)) for p, r in resumen(d, acts))
    hacer = "".join(
        '<li%s><h3>%s</h3><p>%s %s</p><p><b>Cómo se arregla.</b> %s</p><p><b>Estará resuelto cuando:</b> %s</p></li>'
        % (' class="urgente"' if a["urgente"] else "", e(a["que"]), e(a["pasa"]), e(a["importa"]), e(a["arreglo"]),
           e(a["resuelto"][:1].lower() + a["resuelto"][1:])) for a in acts)
    filas = "".join('<tr><th scope="row"%s>%s</th><td class="n">%s</td><td class="n">%s</td><td>%s</td></tr>'
                    % (' class="alarma"' if p["alarma"] else "", e(p["programa"]), e(p["sale"]), e(p["entra"]), e(p["con"]))
                    for p in programas(d))
    checks = "".join('<tr><th scope="row">%s<small>%s</small></th><td class="%s">%s</td><td>%s</td></tr>'
                     % (e(x["nombre"]), e(MIRA.get(x["nombre"], "")),
                        {"Revisar": "revisar", "Alarma": "alarma", "Sin datos": "nada"}.get(x["estado"], "bien"),
                        e(x["estado"]), e(x["por"])) for x in d["comprobaciones"])
    trozos = {"FECHA": e(_fecha(d)), "ESTADO": e(d["estado"]), "TITULO": e(d["titulo"]), "RESUMEN": res,
              "HACER": "<h2>Qué hacer, por orden</h2><ol>%s</ol>" % hacer if acts else "",
              "PROGRAMAS": ("<section><h2>Quién habló con Internet</h2><table><thead><tr><th>Programa</th><th class=\"n\">Envió</th>"
                            "<th class=\"n\">Recibió</th><th>Con quién</th></tr></thead><tbody>%s</tbody></table></section>" % filas) if filas else "",
              "COMPROBACIONES": checks, "LIMITES": "".join("<li>%s</li>" % e(x) for x in limites(d)), "PIE": e(_pie(d))}
    # De una pasada: un nombre de la red que contenga {{...}} no se vuelve a sustituir.
    partes = Path(PLANTILLA).read_text(encoding="utf-8").split("{{")
    out = partes[0]
    for p in partes[1:]:
        clave, resto = p.split("}}", 1)
        out += trozos[clave] + resto
    return out


def generar(runs, dia, pdf=True, anexo=""):
    """Escribe informe_ejecutivo_dia<dia>.md, .html y .pdf en la carpeta del dia. Devuelve la ruta base o None."""
    d = panel.dia(runs, dia)
    if not d:
        return None
    try:
        d["ayer"] = vigia.del_dia(runs, str(date.fromisoformat(d["fecha"]) - timedelta(days=1)))
    except ValueError:
        d["ayer"] = None
    base = Path(runs).resolve() / dia / ("informe_ejecutivo_dia" + dia)
    base.with_name(base.name + ".md").write_text(markdown(d) + anexo, encoding="utf-8")
    hoja = base.with_name(base.name + ".html")
    hoja.write_text(pagina(d), encoding="utf-8")
    exe = next((c for c in NAVEGADORES if c and os.path.exists(c)), None)
    if pdf and exe:
        subprocess.run([exe, "--headless", "--disable-gpu", "--no-pdf-header-footer",
                        "--print-to-pdf=" + str(base) + ".pdf", hoja.as_uri()], capture_output=True, timeout=120)
    return str(base)


def main(args):
    if not args:
        sys.exit(__doc__)
    dias = args[1:] or [x["dir"] for x in panel.dias(args[0])]
    for dia in dias:
        print("%s %s" % ("[OK]" if generar(args[0], dia) else "[sin datos]", dia))


if __name__ == "__main__":
    main(sys.argv[1:])

#!/usr/bin/env python3
"""NetWatch - auditoria diaria de red con diff contra linea base.

Ingesta una captura (CSV exportado de la GUI de Wireshark o TSV de `tshark -T fields`)
mas el estado de sockets/procesos, calcula metricas deterministas, aplica detectores de
seguridad e higiene, compara contra baseline.json y escribe los entregables:

  metrics.json                 todo lo calculado (fuente unica de cifras)
  diff.json                    comparacion contra la linea base (ritmos por minuto)
  selfcheck.txt                autocontrol de coherencia (cuadres, alcance, redaccion)
  alerta_5_lineas.txt          solo si hay cambios; si no, "OK - sin cambios"
  informe_ejecutivo_diaN.md    borrador del boletin
  informe_ejecutivo_diaN.pdf   opcional (--pdf), mismo HTML->Chrome de siempre

Reglas que el script hace cumplir:
  * Ninguna cifra se escribe si no sale de aqui. El markdown se genera con metrics.json.
  * Los rechazos puros ([RST, ACK] Seq=1 Ack=1 Win=0 Len=0) se separan de los abortos.
  * El volumen por servicio se mide por max(Ack)-1 en sentido receptor, nunca sumando Len=.
  * Si solo hay captura de loopback, el alcance se declara y no se afirma nada de internet.

Uso:
  python analyze_watch.py --day 2026-12-13 --loopback cap.csv --sockets runs/2026-12-13/sockets_start.csv \
      --processes runs/2026-12-13/processes.csv --samples runs/2026-12-13/socket_samples.csv \
      --baseline runs/baseline.json --out runs/2026-12-13 --pdf
  python analyze_watch.py --day 2026-12-11 --loopback viejo.csv --out runs/baseline --freeze-baseline
"""

import argparse
import csv
import informe
import ipaddress
import json
import math
import os
import re
import statistics
import sys
from collections import Counter, defaultdict

from normal import calcular, es_diaria, historial

VERSION = informe.VERSION
PORTS = re.compile(r"(?:\][ ]*)*(\d+)\s*(?:→|->)\s*(\d+)")
REFUSAL = re.compile(r"\[RST, ACK\] Seq=1 Ack=1 Win=0 Len=0")
PASS = re.compile(r"^\[TCP PDU reassembled in (\d+)\]$")
HTTP_REQ = re.compile(r"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH)\s")
HTTP_RES = re.compile(r"^HTTP/1\.[01]\s+(\d{3})")
SNI = re.compile(r"SNI=([A-Za-z0-9._-]+)")
_SNI_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
# PowerShell lee como cp850 la flecha UTF-8 del INFO de tshark; la reparamos a U+2192.
FLECHA_ROTA = "\u2192".encode("utf-8").decode("cp850")


def sni_valido(s):
    """Un SNI legitimo es un nombre de dominio. Un literal de IP, 'localhost' o una
    cadena sin punto no lo son: los clientes los mandan al hablar con servicios locales
    y ensucian la lista (salian '127.0.0.1' y 'localhost' como SNI nuevos)."""
    s = (s or "").strip().lower().rstrip(".")
    if not s or s in ("localhost", "localhost.localdomain") or "." not in s:
        return ""
    if _SNI_IP.match(s) or ":" in s:
        return ""
    return s
SENSITIVE = {9222: "Chrome CDP", 5432: "postgres", 8191: "mongod", 8080: "motor LLM",
             8089: "splunkd", 6432: "pgbouncer", 24289: "traefik"}

FLAG = {"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08, "ACK": 0x10, "URG": 0x20}


def _f(r):
    return r.get("f")


def is_syn(r):
    f = _f(r)
    if f is not None:
        return bool(f & FLAG["SYN"]) and not bool(f & FLAG["ACK"])
    return "[SYN]" in r["info"] and "SYN, ACK" not in r["info"]


def is_synack(r):
    f = _f(r)
    if f is not None:
        return bool(f & FLAG["SYN"]) and bool(f & FLAG["ACK"])
    return "[SYN, ACK]" in r["info"]


def is_rst(r):
    f = _f(r)
    if f is not None:
        return bool(f & FLAG["RST"])
    return "[RST" in r["info"]


def is_fin(r):
    f = _f(r)
    if f is not None:
        return bool(f & FLAG["FIN"])
    return "[FIN" in r["info"]


def is_refusal(r):
    """Rechazo puro: RST+ACK con Seq y Ack a 1 y sin datos (puerto cerrado)."""
    f = _f(r)
    if f is not None:
        return (bool(f & FLAG["RST"]) and bool(f & FLAG["ACK"])
                and r.get("seq") == 1 and r.get("ack") == 1 and not r.get("tlen"))
    return bool(REFUSAL.search(r["info"]))

MULTICAST = ("224.", "225.", "226.", "227.", "228.", "229.", "230.", "231.", "232.", "233.",
             "234.", "235.", "236.", "237.", "238.", "239.", "255.")


# ----------------------------------------------------------------------------- utilidades

def ipclass(addr):
    a = (addr or "").strip("[]")
    if not a:
        return "none"
    if a in ("127.0.0.1", "::1", "localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return "host"
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast:
        return "multicast"
    if ip.is_link_local:
        return "linklocal"
    if ip.version == 4:
        if a.startswith(MULTICAST):
            return "multicast"
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            return "cgnat"
        if ip.is_private:
            return "private"
        if a.startswith("169.254."):
            return "linklocal"
        if a in ("0.0.0.0", "255.255.255.255"):
            return "any"
    return "public"


def fnum(x, nd=2):
    return ("%%.%df" % nd) % x


ACENTOS = {
    "dia": "día", "dias": "días", "conexion": "conexión", "conexiones": "conexiones",
    "proporcion": "proporción", "metrica": "métrica", "metricas": "métricas", "fisica": "física",
    "publicos": "públicos", "publicas": "públicas", "codigos": "códigos", "recepcion": "recepción",
    "anomalias": "anomalías", "comprobacion": "comprobación", "limites": "límites",
    "manana": "mañana", "ningun": "ningún", "tamano": "tamaño", "numero": "número",
    "trafico": "tráfico", "direccion": "dirección", "tambien": "también", "despues": "después",
    "analisis": "análisis", "automatico": "automático", "critico": "crítico",
    "publica": "pública", "publico": "público", "estadistica": "estadística",
}


def acentuar(txt):
    """Restaura tildes en el texto generado (los literales del codigo van en ASCII)."""
    def rep(m):
        w = m.group(0)
        r = ACENTOS.get(w.lower())
        if not r:
            return w
        return r[0].upper() + r[1:] if w[0].isupper() else r

    import re as _re
    return _re.sub(r"[A-Za-zÁÉÍÓÚáéíóúñÑ]+", rep, txt)


def es(x, nd=1):
    """Numero con coma decimal para el texto del informe."""
    return fnum(x, nd).replace(".", ",")


def num(x):
    return format(int(x), ",").replace(",", ".")


def median(v):
    return statistics.median(v) if v else 0.0


def pctl(vals, p, mode="trunc"):
    if not vals:
        return 0.0
    v = sorted(vals)
    if mode == "linear":
        k = (len(v) - 1) * p
        f = math.floor(k)
        c = min(f + 1, len(v) - 1)
        return v[f] + (v[c] - v[f]) * (k - f)
    return v[int(p * (len(v) - 1))]


# ----------------------------------------------------------------------------- ingesta

def sniff_format(path):
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        head = fh.readline()
    if "\t" in head and ("frame." in head or "tcp." in head or "ip.src" in head):
        return "tsv"
    return "csv"


def load_capture(path):
    fmt = sniff_format(path)
    rows = []
    if fmt == "csv":
        with open(path, newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                info = (r.get("Info") or "").strip()
                m = PORTS.search(info)
                rows.append({
                    "no": int(r["No."]) if str(r.get("No.")).strip().isdigit() else len(rows) + 1,
                    "t": float(r.get("Time") or 0),
                    "src": r.get("Source") or "",
                    "dst": r.get("Destination") or "",
                    "proto": (r.get("Protocol") or "").upper(),
                    "len": int(float(r.get("Length") or 0)),
                    "info": info,
                    "info_real": bool(info),
                    "sp": int(m.group(1)) if m else None,
                    "dp": int(m.group(2)) if m else None,
                    "sni": sni_valido(SNI.search(info).group(1) if SNI.search(info) else ""),
                    "uri": "",
                    "code": None,
                })
    else:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            rd = csv.DictReader(fh, delimiter="\t")
            for i, r in enumerate(rd):
                def g(*names):
                    for n in names:
                        if n in r and r[n] not in (None, ""):
                            return r[n]
                    return ""
                src = g("ip.src", "ipv6.src")
                dst = g("ip.dst", "ipv6.dst")
                info = g("_ws.col.Info", "_ws.col.info")
                if FLECHA_ROTA in info:
                    info = info.replace(FLECHA_ROTA, "\u2192")
                info_real = bool(info)
                sp = g("tcp.srcport", "udp.srcport")
                dp = g("tcp.dstport", "udp.dstport")
                flags = g("tcp.flags")
                length = g("frame.len", "tcp.len")
                code = g("http.response.code")
                fl_raw = g("tcp.flags")
                f_int = int(fl_raw, 16) if str(fl_raw).lower().startswith("0x") else (
                    int(fl_raw) if str(fl_raw).isdigit() else None)
                seq, ackn, tlen = g("tcp.seq"), g("tcp.ack"), g("tcp.len")
                if not info:
                    names = [k for k, b in FLAG.items() if f_int is not None and f_int & b]
                    if sp and dp:
                        info = "%s → %s [%s] Len=%s" % (sp, dp, ", ".join(names), tlen or "0")
                    else:
                        info = "[%s] Len=%s" % (", ".join(names), tlen or "0")
                rows.append({
                    "no": i + 1,
                    "t": float(g("frame.time_relative") or 0),
                    "src": src, "dst": dst,
                    "proto": (g("_ws.col.Protocol", "_ws.col.protocol") or ("TCP" if sp else "UDP")).upper(),
                    "len": int(float(length or 0)),
                    "info": info,
                    "info_real": info_real,
                    "sp": int(sp) if str(sp).isdigit() else None,
                    "dp": int(dp) if str(dp).isdigit() else None,
                    "sni": sni_valido(g("tls.handshake.extensions_server_name")),
                    "uri": g("http.request.uri"),
                    "code": int(code) if str(code).isdigit() else None,
                    "f": f_int,
                    "seq": int(seq) if str(seq).isdigit() else None,
                    "ack": int(ackn) if str(ackn).isdigit() else None,
                    "tlen": int(tlen) if str(tlen).isdigit() else 0,
                })
    return fmt, rows


def load_state(path):
    if not path or not os.path.exists(path):
        return {"available": False, "listeners": [], "flows": [], "note": "sin fichero de estado"}
    listeners, flows = [], []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            item = {"proto": r.get("proto", ""), "addr": r.get("local_addr", ""),
                    "port": int(r["local_port"]) if str(r.get("local_port", "")).isdigit() else None,
                    "pid": int(r["pid"]) if str(r.get("pid", "")).isdigit() else None,
                    "state": r.get("state", ""), "remote": r.get("remote_addr", "")}
            if item["state"] == "LISTENING":
                listeners.append(item)
            elif item["remote"] and item["remote"] not in ("0.0.0.0", "::", "*", ""):
                flows.append(item)
    return {"available": True, "listeners": listeners, "flows": flows, "note": ""}


def load_processes(path):
    out = {}
    if not path or not os.path.exists(path):
        return out
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            pid = r.get("pid", "")
            if str(pid).isdigit():
                out[int(pid)] = {"name": r.get("name", ""), "exe": r.get("exe_path", "")}
    return out


# ----------------------------------------------------------------------------- metricas

def compute_metrics(rows, scope, fmt, window=None):
    m = {}
    m["version"] = VERSION
    m["format"] = fmt
    m["scope"] = scope
    t0 = min((r["t"] for r in rows), default=0.0)
    t1 = max((r["t"] for r in rows), default=0.0)
    win = window if window else max(t1 - t0, 1e-9)
    m["window_s"] = round(win, 6)
    m["frames"] = len(rows)
    m["bytes"] = sum(r["len"] for r in rows)
    m["bytes_mb"] = round(m["bytes"] / 1e6, 3)
    m["pps"] = round(len(rows) / win, 2)
    m["info_frames"] = sum(1 for r in rows if r.get("info_real"))
    m["kbps"] = round(m["bytes"] / win / 1000, 2)

    proto = Counter()
    pbytes = Counter()
    for r in rows:
        proto[r["proto"]] += 1
        pbytes[r["proto"]] += r["len"]
    m["protocols"] = [{"name": k, "frames": v, "bytes": pbytes[k],
                       "pct_frames": round(100 * v / len(rows), 2)} for k, v in proto.most_common()]

    syn = [r for r in rows if is_syn(r)]
    synack = [r for r in rows if is_synack(r)]
    refusal = [r for r in rows if is_refusal(r)]
    rst = [r for r in rows if is_rst(r)]
    abort = [r for r in rst if r not in refusal]
    fin = [r for r in rows if is_fin(r)]
    m["tcp"] = {
        "syn": len(syn), "synack": len(synack), "refusals": len(refusal),
        "refusal_pct": round(100 * len(refusal) / len(syn), 2) if syn else 0.0,
        "rst_total": len(rst), "aborts": len(abort), "fin": len(fin),
        "port_reuse": sum(1 for r in syn if "Port numbers reused" in r["info"]),
        "ack_len0": sum(1 for r in rows if "[ACK]" in r["info"] and re.search(r"Len=0", r["info"])),
        "ack_data": sum(1 for r in rows if "[ACK]" in r["info"] and not re.search(r"Len=0", r["info"])),
        "keepalive": sum(1 for r in rows if "Keep-Alive" in r["info"]),
        "zerowindow": sum(1 for r in rows if "ZeroWindow" in r["info"]),
        "windowfull": sum(1 for r in rows if "Window Full" in r["info"]),
        "retrans": sum(1 for r in rows if "TCP Retransmission" in r["info"]),
        "spurious": sum(1 for r in rows if "Spurious Retransmission" in r["info"]),
        "dupack": sum(1 for r in rows if "Dup ACK" in r["info"]),
        "reassembled": sum(1 for r in rows if PASS.search(r["info"])),
    }

    # rechazos por familia del extremo que rechaza (origen del RST)
    fam = Counter()
    for r in refusal:
        fam["ipv6" if ":" in r["src"] else "ipv4"] += 1
    m["refusals_by_family"] = dict(fam)

    # tabla por puerto
    syn_p, synack_p, ref_p, pps_p = Counter(), Counter(), Counter(), Counter()
    for r in syn:
        if r["dp"]:
            syn_p[r["dp"]] += 1
    for r in synack:
        if r["sp"]:
            synack_p[r["sp"]] += 1
    for r in refusal:
        if r["sp"]:
            ref_p[r["sp"]] += 1
    for r in rows:
        for p in (r["sp"], r["dp"]):
            if p:
                pps_p[p] += 1
    ports = []
    for p in sorted(set(syn_p) | set(synack_p) | set(ref_p), key=lambda x: -syn_p[x]):
        s = syn_p[p]
        ports.append({"port": p, "syn": s, "synack": synack_p[p], "refusals": ref_p[p],
                      "refusal_pct": round(100 * ref_p[p] / s, 1) if s else 0.0,
                      "pkt_s": round(pps_p[p] / win, 2)})
    m["ports"] = ports

    # latencia SYN -> SYN+ACK
    pend, rtt = {}, []
    for r in rows:
        if not r["sp"] or not r["dp"]:
            continue
        if is_syn(r):
            pend[(r["src"], r["sp"], r["dp"])] = r["t"]
        elif is_synack(r):
            k = (r["src"], r["dp"], r["sp"])
            if k in pend:
                rtt.append((r["t"] - pend.pop(k)) * 1000)
    m["latency"] = {"pairs": len(rtt), "median_ms": round(median(rtt), 4),
                    "p95_ms": round(pctl(rtt, 0.95), 4), "p95_linear_ms": round(pctl(rtt, 0.95, "linear"), 4),
                    "max_ms": round(max(rtt), 4) if rtt else 0.0}

    # Volumen por servicio: max(Ack)-1 del receptor por par (cliente, servicio).
    # Es la definicion del censo del 11/12 y del 12/12, para que las cifras de la serie
    # sean comparables byte a byte. Limitacion conocida: si Windows reutiliza el puerto
    # efimero en una reconexion rapida, las dos conexiones comparten clave y se queda el
    # mayor Ack de las dos (pierde bytes de la que cerro antes). Se anota en payload_note.
    server_ports = set(syn_p) | set(synack_p)
    flows = {}
    order = []
    for r in rows:
        if not r["sp"] or not r["dp"]:
            continue
        if r["dp"] in server_ports:
            cli, srv = r["sp"], r["dp"]
        elif r["sp"] in server_ports:
            cli, srv = r["dp"], r["sp"]
        else:
            continue
        key = (cli, srv)
        f = flows.get(key)
        if f is None:
            f = flows[key] = {"cli_ack": 0, "srv_ack": 0, "t0": r["t"], "t1": r["t"]}
            order.append(key)
        f["t0"] = min(f["t0"], r["t"])
        f["t1"] = max(f["t1"], r["t"])
        ack = re.search(r"Ack=(\d+)", r["info"])
        if not ack or is_syn(r) or is_synack(r):
            continue
        a = int(ack.group(1))
        if r["sp"] == cli:
            f["cli_ack"] = max(f["cli_ack"], a)
        else:
            f["srv_ack"] = max(f["srv_ack"], a)
    svc = defaultdict(lambda: {"flows": 0, "up": 0, "down": 0})
    flow_list = []
    for key in order:
        cli, srv = key
        f = flows[key]
        up = max(0, f["srv_ack"] - 1)
        down = max(0, f["cli_ack"] - 1)
        if up == 0 and down == 0:
            continue
        s_ = svc[srv]
        s_["flows"] += 1
        s_["up"] += up
        s_["down"] += down
        flow_list.append({"server_port": srv, "client_port": cli, "up": up, "down": down,
                          "t0": round(f["t0"], 3), "t1": round(f["t1"], 3)})
    m["payload_note"] = ("subida = max(Ack del servidor)-1; bajada = max(Ack del cliente)-1; "
                         "sin ajuste por FIN, igual que el censo de la serie")
    m["services"] = [{"port": p_, "conns": syn_p[p_], "flows": v["flows"], "up": v["up"],
                      "down": v["down"], "total": v["up"] + v["down"]}
                     for p_, v in sorted(svc.items(), key=lambda kv: -kv[1]["down"])]
    m["flows"] = sorted(flow_list, key=lambda f: -f["down"])[:40]

    # HTTP con atribucion verificada (reensamblado o Ack exacto)
    reasm = {}
    for r in rows:
        mm = PASS.search(r["info"])
        if mm and r["sp"] and r["dp"]:
            reasm[int(mm.group(1))] = (r["sp"], r["dp"])
    def is_req(r):
        return bool(HTTP_REQ.match(r["info"])) or bool(r.get("uri")) or r.get("code") is None and \
            r["proto"].startswith("HTTP") and "request" in r["info"].lower()

    def is_res(r):
        return bool(HTTP_RES.match(r["info"])) or r.get("code") is not None

    http_rows = [r for r in rows if is_req(r) or is_res(r)]
    reqs, codes, req_by_port = 0, Counter(), Counter()
    endpoints = Counter()
    for i, r in enumerate(rows):
        if not (is_req(r) or is_res(r)):
            continue
        sp, dp = r["sp"], r["dp"]
        if sp is None:
            if r["no"] in reasm:
                sp, dp = reasm[r["no"]]
            else:
                pay = r["len"] - 44
                for j in range(i + 1, min(len(rows), i + 14)):
                    c = rows[j]
                    if c["sp"] is None or c["src"] != r["src"]:
                        continue
                    ack = re.search(r"Ack=(\d+)", c["info"])
                    if ack and int(ack.group(1)) == 1 + pay:
                        sp, dp = c["dp"], c["sp"]
                        break
        if is_req(r) and not is_res(r):
            reqs += 1
            body = r["info"].split(" HTTP/")[0] if " HTTP/" in r["info"] else (r.get("uri") or "?")
            verb, _, path = body.partition(" ")
            if dp:
                req_by_port[dp] += 1
                endpoints[(dp, "%s %s" % (verb, path.strip()))] += 1
        else:
            mm = HTTP_RES.match(r["info"])
            c = int(mm.group(1)) if mm else int(r.get("code"))
            codes[c] += 1
    m["http"] = {"requests": reqs, "responses": len(http_rows) - reqs,
                 "codes": dict(sorted(codes.items())),
                 "401_403": codes.get(401, 0) + codes.get(403, 0),
                 "by_port": dict(sorted(req_by_port.items())),
                 "endpoints": [{"port": p, "request": e, "n": n}
                               for (p, e), n in endpoints.most_common(25)]}

    # TLS
    m["tls"] = {"client_hello": sum(1 for r in rows if "Client Hello" in r["info"]),
                "sni": sorted({r["sni"] for r in rows if r["sni"]})}

    # fuera de loopback y candidatos de egress
    outside = [r for r in rows if ipclass(r["src"]) != "loopback" or ipclass(r["dst"]) != "loopback"]
    classes = Counter()
    for r in outside:
        classes["%s->%s" % (ipclass(r["src"]), ipclass(r["dst"]))] += 1
    m["non_loopback"] = {"frames": len(outside),
                         "pct": round(100 * len(outside) / len(rows), 2),
                         "class": dict(classes)}
    egress = [r for r in outside
              if ipclass(r["dst"]) == "public" and r["src"] != r["dst"] and r["sp"] and r["dp"]]
    self_talk = [r for r in outside if r["src"] == r["dst"]]
    m["self_talk_frames"] = len(self_talk)
    m["egress_candidates"] = [{"t": round(r["t"], 3), "src": r["src"], "dst": r["dst"],
                               "port": r["dp"], "proto": r["proto"], "bytes": r["len"],
                               "info": r["info"][:90]} for r in egress[:50]]
    m["egress_public_flows"] = len(egress)
    m["public_destinations"] = sorted({r["dst"] for r in outside
                                       if ipclass(r["dst"]) == "public" and r["src"] != r["dst"]})

    # fallback IPv6: el cliente prueba ::1, se lleva un RST y reintenta en 127.0.0.1 poco despues.
    # Solo cuenta el reintento si (a) el intento v6 fue RECHAZADO y (b) el v4 llega en <= 5 s:
    # sin esas dos condiciones se estaban emparejando conexiones distintas y salian "esperas" de 49 s.
    FALLBACK_MAX_S = 5.0
    refused_v6 = set()
    for r in refusal:
        if r["sp"] and ":" in (r["src"] or ""):
            refused_v6.add((r["dp"], r["sp"]))   # (puerto cliente, puerto servicio)
    pend_v6 = {}
    cycles = []
    for r in rows:
        if r.get("origin") == "ext" or not r["sp"] or not r["dp"]:
            continue
        v6src = ":" in (r["src"] or "")
        v4dst = r["dst"] == "127.0.0.1"
        if is_syn(r) and v6src and (r["dp"],) and (r["sp"], r["dp"]) not in pend_v6:
            pend_v6[(r["sp"], r["dp"])] = r["t"]
        elif is_syn(r) and v4dst:
            key6 = None
            for (sp6, dp6), t6 in list(pend_v6.items()):
                if dp6 == r["dp"] and (sp6, dp6) in refused_v6:
                    key6 = (sp6, dp6)
                    break
            if key6 is None:
                continue
            dt = r["t"] - pend_v6[key6]
            if 0 <= dt <= FALLBACK_MAX_S:
                cycles.append({"port": r["dp"], "client_port": r["sp"], "syns": 1,
                               "t": round(pend_v6[key6], 3), "seconds": round(dt, 3)})
            pend_v6.pop(key6, None)
    fbw = {"cycles": len(cycles),
           "slow_cycles": sum(1 for c in cycles if c["seconds"] >= 0.1),
           "seconds_lost": round(sum(c["seconds"] for c in cycles), 2),
           "by_port": dict(sorted(Counter(c["port"] for c in cycles).items(),
                                  key=lambda kv: -kv[1])),
           "detail": cycles[:12],
           "rule": "reintento v4 <= %.0f s tras un RST en ::1" % FALLBACK_MAX_S}

    m["ipv6_fallback"] = {"cycles": len(cycles),
                          "slow_cycles": sum(1 for c in cycles if c["seconds"] >= 0.1),
                          "seconds_lost": round(sum(c["seconds"] for c in cycles), 2),
                          "by_port": dict(Counter(c["port"] for c in cycles)),
                          "detail": sorted(cycles, key=lambda c: -c["seconds"])[:12]}
    return m


def load_socket_detail(sockets):
    return sockets


# ----------------------------------------------------------------------------- detectores

def detect(m, base, sockets, processes, samples_path, normal=None):
    """Cada aviso se compara con lo normal de los dias anteriores (normal.py)."""
    out = []
    if normal is None:
        normal = calcular([])
    puertos_normales = set(normal.get("puertos") or [])
    puentes_normales = set(normal.get("puentes") or [])

    def add(name, status, findings, note=""):
        out.append({"name": name, "status": status, "findings": findings, "note": note})

    # 1. puertos en escucha: los que no estaban en los dias normales
    def _lkey(l):
        """Clave de un listener tolerante al esquema: 'addr' es lo actual, 'local' lo antiguo."""
        addr = l.get("addr") or l.get("local") or l.get("local_addr") or ""
        port = l.get("port")
        pid = l.get("pid")
        return (l.get("proto", ""), int(port) if str(port).isdigit() else None, addr,
                int(pid) if str(pid).isdigit() else None)

    if sockets.get("available"):
        escuchan = []
        for l in sockets["listeners"]:
            addr = l.get("addr") or l.get("local") or l.get("local_addr") or ""
            port = l.get("port")
            pid = l.get("pid")
            escuchan.append((int(port) if str(port).isdigit() else None, addr,
                            int(pid) if str(pid).isdigit() else None))
        nuevos = [{"port": p, "addr": a, "pid": pid} for p, a, pid in escuchan
                  if p is not None and p < 49152 and ipclass(a) != "loopback"
                  and p not in puertos_normales]
        if not puertos_normales:
            add("puertos en escucha", "no_evaluable", [],
                "sin dias anteriores: no se sabe cuales puertos son los normales")
        else:
            add("puertos en escucha", "warn" if nuevos else "ok", [{"new": nuevos}],
                "%d en escucha; %d fuera de loopback nunca vistos en %d dias"
                % (len(escuchan), len(nuevos), normal["dias"]))
    else:
        add("puertos en escucha", "no_evaluable", [], "sin sockets_start.csv")

    # 2. procesos puente (loopback + IP publica en la misma ventana)
    if samples_path and os.path.exists(samples_path):
        BROWSERS = {"brave.exe", "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe"}
        STDTLS = {443, 80, 853, 5223}
        # 5228-5230: notificaciones de Google. En un navegador no son un puerto raro.
        NOTIF_GOOGLE = {5228, 5229, 5230}
        seen = defaultdict(lambda: {"loop": 0, "pub": 0, "remotes": set()})
        with open(samples_path, newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                pid = r.get("pid", "")
                if not str(pid).isdigit() or int(pid) == 0:
                    continue
                remote = r.get("remote_addr", "")
                port = r.get("remote_port", "")
                cl = ipclass(remote)
                d = seen[int(pid)]
                if cl == "loopback":
                    d["loop"] += 1
                elif cl == "public":
                    d["pub"] += 1
                    d["remotes"].add((remote, int(port) if str(port).isdigit() else 0))
        bridges = []
        for pid, v in seen.items():
            if not (v["loop"] and v["pub"]):
                continue
            name = (processes.get(pid, {}).get("name") or "").lower()
            pubports = sorted({p for _, p in v["remotes"]})
            odd = [p for p in pubports if p and p not in STDTLS]
            if name in BROWSERS:
                odd = [p for p in odd if p not in NOTIF_GOOGLE]
            if odd:
                sev = "alta"
            elif name in BROWSERS:
                sev = "baja"
            else:
                sev = "media"
            bridges.append({"pid": pid, "name": name or "?", "severity": sev,
                            "loopback": v["loop"], "public": v["pub"],
                            "public_remotes": sorted("%s:%s" % (h, p) for h, p in v["remotes"])[:6],
                            "public_ports": pubports})
        bridges.sort(key=lambda b: {"alta": 0, "media": 1, "baja": 2}[b["severity"]])
        nuevos_puentes = [b["name"] for b in bridges
                          if b["severity"] == "media" and b["name"] not in puentes_normales]
        status = "alert" if any(b["severity"] == "alta" for b in bridges) else (
            "warn" if nuevos_puentes else "ok")
        if not seen:
            add("procesos puente", "no_evaluable", [],
                "socket_samples.csv vacio: solo la cabecera, no se muestreo nada")
        else:
            add("procesos puente", status, bridges,
                "%d PID(s) con loopback y IP publica a la vez; alta = puerto no habitual, "
                "media = proceso no navegador, baja = navegador por 443; "
                "nuevo respecto a lo normal: %s" % (len(bridges), ", ".join(sorted(set(nuevos_puentes))) or "nada"))
    else:
        add("procesos puente", "no_evaluable", [], "sin socket_samples.csv")

    # 3. destinos externos anomalos: primero lo que dice el detector de la frontera
    frontera = m.get("frontera")
    if frontera and frontera.get("destinos"):
        add("destinos externos", "alert" if frontera.get("alta") else ("warn" if frontera.get("media") else "ok"),
            [{"frontera": frontera}],
            "%d destinos en la frontera: %d alta, %d media"
            % (frontera["destinos"], frontera.get("alta", 0), frontera.get("media", 0)))
    elif m["public_destinations"]:
        known = set((base or {}).get("capture", {}).get("public_destinations", []))
        news = [d for d in m["public_destinations"] if d not in known]
        sni_new = [s for s in m["tls"]["sni"] if s not in set((base or {}).get("capture", {}).get("tls", {}).get("sni", []))]
        upload = [f for f in m["flows"] if f["up"] > 2 * max(f["down"], 1) and f["up"] > 100_000]
        nota_ext = ("revisar en la tarjeta de frontera: hay captura de la interfaz externa"
                    if (m.get("scope") or "").find("external") >= 0
                    else "requiere captura de la interfaz fisica para ser concluyente")
        add("destinos externos", "warn" if (news or sni_new or upload) else "ok",
            [{"new_destinations": news, "new_sni": sni_new, "upload_ratio": upload}], nota_ext)
    else:
        if (m.get("scope") or "") == "loopback":
            add("destinos externos", "no_evaluable", [],
                "alcance loopback: no se capturo la interfaz externa, no se puede mirar")
        elif not m.get("external_frames"):
            add("destinos externos", "no_evaluable", [],
                "frontera con 0 tramas: la captura externa no aporto nada")
        else:
            add("destinos externos", "ok", [], "ninguna IP publica en la captura")

    # 4. abuso en localhost
    hits = []
    for p in m["ports"]:
        if p["port"] in SENSITIVE and p["syn"]:
            hits.append({"port": p["port"], "service": SENSITIVE[p["port"]], "syn": p["syn"],
                         "refusals": p["refusals"]})
    denegados = m["http"]["401_403"]
    denegados_min = per_min(denegados, m.get("window_s"))
    if normal["dias_denegados"] < 3:
        add("abuso en localhost", "no_evaluable", [{"401_403": denegados}],
            "solo %d dias con la columna Info leida: hacen falta 3 para saber lo normal"
            % normal["dias_denegados"])
    else:
        add("abuso en localhost", "warn" if denegados_min > 2 * normal["denegados_min"] else "ok",
            [{"sensitive_ports": hits, "401_403": denegados, "por_minuto": round(denegados_min, 2),
              "normal": normal["denegados_min"]}],
            "%s denegados por minuto frente a %s normal (%d dias con Info)"
            % (fnum(denegados_min), fnum(normal["denegados_min"]), normal["dias_denegados"]))

    # 5. higiene operativa
    dead = [p for p in m["ports"] if p["syn"] and p["refusals"] == p["syn"] and p["port"] not in SENSITIVE]
    add("higiene: sondeo a puertos cerrados", "warn" if dead else "ok",
        [{"ports": [{"port": p["port"], "syn": p["syn"]} for p in dead],
          "share_of_refusals": round(100 * sum(p["syn"] for p in dead) / max(m["tcp"]["refusals"], 1), 1)}],
        "%d SYNs a puertos sin listener" % sum(p["syn"] for p in dead))
    fbw = m["ipv6_fallback"]
    add("higiene: fallback IPv6", "warn" if fbw["seconds_lost"] > 1 else "ok",
        [fbw], "%s s en %d ciclos lentos de %d intentos (%s)"
        % (es(fbw["seconds_lost"]), fbw["slow_cycles"], fbw["cycles"],
           ", ".join("%s:%d" % (k, v) for k, v in fbw["by_port"].items()) or "-"))
    if not m.get("info_frames"):
        add("higiene: ventana TCP", "no_evaluable", [],
            "sin columna Info en la captura: no se pueden leer ZeroWindow/Window Full")
    else:
        zw = m["tcp"]["zerowindow"] + m["tcp"]["windowfull"]
        pct = 100.0 * zw / max(m.get("frames", 1), 1)
        add("higiene: ventana TCP", "warn" if pct > 1.0 else "ok",
            [{"zerowindow": m["tcp"]["zerowindow"], "windowfull": m["tcp"]["windowfull"],
              "pct_frames": round(pct, 2)}],
            "ZeroWindow/Window Full por buffer de recepcion: %d tramas (%s%% de %d)"
            % (zw, fnum(pct), m.get("frames", 0)))

    # 6. rechazos: el doble de lo normal de varios dias
    rechazos_min = per_min(m["tcp"]["refusals"], m.get("window_s"))
    if normal["dias"] < 3:
        add("rechazos", "no_evaluable", [],
            "hacen falta 3 dias para comparar: solo hay %d" % normal["dias"])
    else:
        add("rechazos", "warn" if rechazos_min > 2 * normal["rechazos_min"] else "ok",
            [{"refusals": m["tcp"]["refusals"], "por_minuto": round(rechazos_min, 2),
              "normal": normal["rechazos_min"]}],
            "%s rechazos por minuto frente a %s normal (%d dias)"
            % (fnum(rechazos_min), fnum(normal["rechazos_min"]), normal["dias"]))
    return out


# ----------------------------------------------------------------------------- diff

def per_min(v, win):
    return round(v * 60.0 / win, 2) if win else 0.0


def build_diff(m, base):
    if not base or not base.get("capture"):
        return {"available": False, "reason": "sin linea base"}
    b = base["capture"]
    d = {"available": True, "baseline_day": base.get("day"), "today": None,
         "window": {"before_s": b["window_s"], "now_s": m["window_s"]},
         "rates": {}, "ports": {}, "alerts": []}
    for key in ("refusals", "syn", "synack", "frames"):
        vb = b["tcp"].get(key) if key in b["tcp"] else b.get(key)
        vn = m["tcp"].get(key) if key in m["tcp"] else m.get(key)
        d["rates"][key] = {"before": vb, "now": vn,
                           "before_min": per_min(vb or 0, b["window_s"]),
                           "now_min": per_min(vn or 0, m["window_s"]),
                           "delta_pct": round(100 * ((vn or 0) / m["window_s"] - (vb or 0) / b["window_s"])
                                              / max((vb or 0) / b["window_s"], 1e-9), 1) if vb else None}
    pb = {p["port"]: p for p in b.get("ports", [])}
    pn = {p["port"]: p for p in m.get("ports", [])}
    d["ports"] = {"new": sorted(set(pn) - set(pb)), "gone": sorted(set(pb) - set(pn))}
    sb = {s["port"] for s in b.get("services", [])}
    sn = {s["port"] for s in m.get("services", [])}
    d["services"] = {"new": sorted(sn - sb), "gone": sorted(sb - sn)}
    d["public_destinations"] = {"new": sorted(set(m["public_destinations"]) - set(b.get("public_destinations", [])))}
    d["sni"] = {"new": sorted(set(m["tls"]["sni"]) - set(b.get("tls", {}).get("sni", [])))}
    # alertas de cambio: un puerto nuevo solo es noticia si es de servicio y tiene volumen.
    # Los efimeros (>32767) son puertos de cliente y dan ruido en ventanas cortas; se anotan aparte.
    nuevos, efimeros = [], []
    for p in d["ports"]["new"]:
        info = pn.get(p) or {}
        syn = info.get("syn", 0)
        if p > 32767:
            efimeros.append({"port": p, "syn": syn})
            continue
        if syn >= 5:
            nuevos.append((p, syn))
    d["new_ephemeral_ports"] = efimeros
    if nuevos:
        d["alerts"].append("puertos nuevos con actividad: %s"
                           % ", ".join("%d (%d SYN)" % (pp, ss) for pp, ss in nuevos[:8]))
    # "sin actividad" solo cuenta si la ventana es comparable y el puerto tenia peso ayer:
    # en una ventana corta o a otra hora desaparecen puertos que siguen vivos.
    ratio_win = m["window_s"] / max(b["window_s"], 1e-9)
    d["inactive_ports"] = []
    for p in d["ports"]["gone"]:
        if p in SENSITIVE:
            continue
        d["inactive_ports"].append(p)
        if ratio_win >= 0.7 and (pb.get(p, {}).get("syn", 0) >= 3):
            d["alerts"].append("puerto sin actividad que ayer si la tenia: %d" % p)
    if d["public_destinations"]["new"]:
        d["alerts"].append("destinos publicos nuevos: %s" % ", ".join(d["public_destinations"]["new"][:5]))
    if d["sni"]["new"]:
        d["alerts"].append("SNI nuevos: %s" % ", ".join(d["sni"]["new"][:5]))
    r = d["rates"]["refusals"]
    if r["delta_pct"] is not None and abs(r["delta_pct"]) >= 30:
        d["alerts"].append("ritmo de rechazos %s un %.0f %% (%s -> %s por minuto)"
                           % ("sube" if r["delta_pct"] > 0 else "baja", abs(r["delta_pct"]),
                              es(r["before_min"]), es(r["now_min"])))
    return d


# ----------------------------------------------------------------------------- autocontrol

def selfcheck(m, diff, text_report):
    checks = []

    def ck(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    s = sum(p["refusals"] for p in m["ports"])
    ck("suma de rechazos por puerto == total", s == m["tcp"]["refusals"],
       "%d vs %d" % (s, m["tcp"]["refusals"]))
    pf = sum(p["frames"] for p in m["protocols"])
    ck("suma de tramas por protocolo == total", pf == m["frames"], "%d vs %d" % (pf, m["frames"]))
    lo = m.get("loopback_only") or {"syn": m["tcp"]["syn"], "synack": m["tcp"]["synack"],
                                    "refusals": m["tcp"]["refusals"]}
    resid = lo["syn"] - lo["synack"] - lo["refusals"]
    # En ventanas vivas siempre quedan SYNs sin respuesta (en vuelo al cortar, o iniciados antes).
    # Lo que no puede pasar es que sobren respuestas: mas SYN+ACK o mas rechazos que SYNs.
    ck("aceptadas + rechazos no superan los SYNs (loopback)", resid >= 0,
       "%d + %d vs %d (sin respuesta en la ventana: %d)"
       % (lo["synack"], lo["refusals"], lo["syn"], resid))
    ck("porcentaje de rechazo coherente",
       abs(m["tcp"]["refusal_pct"] - 100 * m["tcp"]["refusals"] / max(m["tcp"]["syn"], 1)) < 0.01,
       fnum(m["tcp"]["refusal_pct"]))
    ck("volumen en MB decimal", abs(m["bytes_mb"] - m["bytes"] / 1e6) < 5e-4,
       "%s MB = %d B" % (fnum(m["bytes_mb"], 3), m["bytes"]))
    ck("alcance declarado", bool(m["scope"] in ("loopback", "loopback+external")), m["scope"])
    if m["scope"] == "loopback":
        bad = re.search(r"(0|cero|ninguna)\s+conexion(es)?\s+a\s+internet", text_report, re.I)
        ck("sin afirmacion absoluta de internet en loopback", bad is None,
           "frase prohibida: %r" % (bad.group(0) if bad else ""))
        ck("los candidatos de egress se declaran no concluyentes",
           "no concluyente" in text_report.lower() or m["egress_public_flows"] == 0,
           "%d candidatos" % m["egress_public_flows"])
    ck("servicios con volumen cuadran con flujos",
       all(s_["total"] == s_["up"] + s_["down"] for s_ in m["services"]), "ok")
    if diff.get("available"):
        ck("diff normaliza por minuto", all("now_min" in v for v in diff["rates"].values()), "ok")
    return checks


def write_selfcheck(path, checks):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("autocontrol de coherencia\n")
        fh.write("=" * 60 + "\n")
        for c in checks:
            fh.write("[%s] %-52s %s\n" % ("OK" if c["ok"] else "FALLA", c["check"], c["detail"]))
        bad = [c for c in checks if not c["ok"]]
        fh.write("\n%s\n" % ("TODO CUADRA" if not bad else "%d COMPROBACIONES FALLIDAS" % len(bad)))
    return bad


# ----------------------------------------------------------------------------- redaccion

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6 = re.compile(r"\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b")
HOST = re.compile(r"\b[a-z0-9-]+(\.[a-z0-9-]+)+\b")


def redact(obj, hosts_map=None, ips_map=None):
    hosts_map = hosts_map if hosts_map is not None else {}
    ips_map = ips_map if ips_map is not None else {}

    def ri(m):
        v = m.group(0)
        if v in ("127.0.0.1", "::1", "0.0.0.0"):
            return v
        ips_map.setdefault(v, "198.51.100.%d" % (len(ips_map) + 1))
        return ips_map[v]

    def rh(m):
        v = m.group(0)
        if v.endswith((".local", ".lan")) or v in ("localhost",):
            return v
        hosts_map.setdefault(v, "host-%d.example" % (len(hosts_map) + 1))
        return hosts_map[v]

    if isinstance(obj, dict):
        return {k: redact(v, hosts_map, ips_map) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, hosts_map, ips_map) for v in obj]
    if isinstance(obj, str):
        s = IPV6.sub(ri, IPV4.sub(ri, obj))
        return HOST.sub(rh, s)
    return obj


# ----------------------------------------------------------------------------- salidas

def alerta_5_lineas(m, diff):
    lines = ["Atalaya %s | %s | ventana %s s | %s tramas"
             % (m.get("day", ""), m["scope"], es(m["window_s"]), num(m["frames"]))]
    if diff.get("available"):
        r = diff["rates"]["refusals"]
        lines.append("Rechazos: %s por minuto (ayer %s, %s %%) | SYNs %d | aceptadas %d"
                     % (es(r["now_min"]), es(r["before_min"]), es(r["delta_pct"] or 0, 0),
                        m["tcp"]["syn"], m["tcp"]["synack"]))
        ch = diff.get("alerts") or []
        lines.append("Cambios: " + ("; ".join(ch[:3]) if ch else "ninguno"))
    else:
        lines.append("Rechazos: %s de %s SYNs (%s %%)" % (num(m["tcp"]["refusals"]), num(m["tcp"]["syn"]),
                                                          es(m["tcp"]["refusal_pct"])))
        lines.append("Cambios: linea base creada en esta pasada")
    lines.append("Egress: %d flujo(s) a IP publica, %s" % (m["egress_public_flows"],
                                                           "no concluyente en loopback" if m["scope"] == "loopback" else "revisar"))
    worst = sorted(m["services"], key=lambda s: -s["down"])[:1]
    lines.append("Foco: puerto %s, %s MB servidos | fallback IPv6 %s s en %d ciclos lentos"
                 % (worst[0]["port"] if worst else "-", es((worst[0]["down"] if worst else 0) / 1e6, 2),
                    es(m["ipv6_fallback"]["seconds_lost"]), m["ipv6_fallback"]["slow_cycles"]))
    if diff.get("available") and not (diff.get("alerts")):
        return acentuar("OK - sin cambios respecto a linea base\n" + "\n".join(lines[1:3]))
    return acentuar("\n".join(lines))


def acciones(m, det):
    acts = []
    dead = [p for p in m["ports"] if p["syn"] and p["refusals"] == p["syn"] and p["port"] not in SENSITIVE]
    if dead:
        acts.append(("Dejar de sondear los %d puertos sin servicio" % len(dead),
                     "%d rechazos son el %s %% del total" % (sum(p["syn"] for p in dead),
                                                             fnum(100 * sum(p["syn"] for p in dead) / max(m["tcp"]["refusals"], 1), 0)),
                     "manana: menos de %d rechazos y ningun intento a %s"
                     % (max(10, int(sum(p["syn"] for p in dead) / 3)),
                        ", ".join(str(p["port"]) for p in dead[:4]))))
    fb = m["ipv6_fallback"]
    if fb["seconds_lost"] > 1:
        top = sorted(fb["by_port"].items(), key=lambda kv: -kv[1])[:1]
        acts.append(("Cerrar el fallback IPv6 en el puerto %s" % (top[0][0] if top else "?"),
                     "%s segundos perdidos en %d ciclos" % (es(fb["seconds_lost"]), fb["slow_cycles"]),
                     "manana: cero SYNs a ::1 en ese puerto"))
    wide = [l for l in (m.get("listeners") or []) if l["addr"] in ("0.0.0.0", "::", "*")]
    if m["http"]["401_403"]:
        acts.append(("Unificar credencial en los servicios que devuelven 401",
                     "%d respuestas 401/403 en la ventana" % m["http"]["401_403"],
                     "manana: cero 401 en el sondeo interno"))
    if m.get("wide_listeners_pending"):
        pass
    return acts[:3]


def build_markdown(m, diff, det, checks, base=None):
    day = m.get("day", "")
    L = []
    L.append("# Anexo tecnico - dia %s\n" % day)
    L.append("Ventana de %s s sobre %s, %s tramas (%s MB). Todas las cifras salen de "
             "`metrics.json`; ninguna esta escrita a mano.\n"
             % (es(m["window_s"]), m["scope"], num(m["frames"]), es(m["bytes_mb"], 2)))
    L.append("## 1. Portada: tres cifras\n")
    L.append("| KPI | Valor | Lectura |")
    L.append("|---|---|---|")
    L.append("| Intentos de conexion | %s | %s aceptadas, %s rechazadas |"
             % (num(m["tcp"]["syn"]), num(m["tcp"]["synack"]), num(m["tcp"]["refusals"])))
    base_pct = base.get("capture", {}).get("tcp", {}).get("refusal_pct") if base else None
    L.append("| Proporcion de rechazo | %s %% | %s |" % (es(m["tcp"]["refusal_pct"]),
             ("ayer %s %%" % es(base_pct)) if base_pct is not None else "sin linea base"))
    L.append("| Flujos a IP publica | %d | %s |" % (m["egress_public_flows"],
             "no concluyente: solo loopback" if m["scope"] == "loopback" else "revisar destinos"))
    if diff.get("available"):
        L.append("\n### Ritmos, ayer contra hoy\n")
        L.append("| Metrica | Ayer (/min) | Hoy (/min) | Cambio |")
        L.append("|---|---|---|---|")
        ETIQ = {"refusals": "rechazos", "syn": "SYNs", "synack": "aceptadas", "frames": "tramas"}
        for k, v in diff["rates"].items():
            L.append("| %s | %s | %s | %s %% |" % (ETIQ.get(k, k), es(v["before_min"]), es(v["now_min"]),
                                                   es(v["delta_pct"] or 0)))
    L.append("\n## 2. Seguridad y frontera\n")
    L.append("- Alcance real: %s. %s" % (m["scope"],
             "La interfaz fisica no se grabo, asi que no se afirma nada sobre la salida a internet."
             if m["scope"] == "loopback" else "Incluye captura de la interfaz externa."))
    L.append("- Tramas fuera de loopback: %s (%s %%) - %s"
             % (num(m["non_loopback"]["frames"]), es(m["non_loopback"]["pct"]),
                ", ".join("%s %d" % (k, v) for k, v in sorted(m["non_loopback"]["class"].items()))))
    L.append("- Destinos publicos vistos: %s" % (", ".join(m["public_destinations"]) or "ninguno"))
    if m["tls"]["sni"]:
        L.append("- SNI observados: %s" % ", ".join(m["tls"]["sni"]))
    for d in det:
        if d["status"] in ("alert", "warn"):
            L.append("- **%s** (%s): %s" % (d["name"], d["status"], d["note"]))
    L.append("\n## 3. Actividad y anomalias con coste\n")
    if m["services"]:
        L.append("| Puerto | Flujos | Subida (B) | Bajada (B) | Total (B) |")
        L.append("|---|---|---|---|---|")
        for s_ in m["services"][:8]:
            L.append("| %d | %d | %s | %s | %s |" % (s_["port"], s_["flows"], num(s_["up"]),
                                                      num(s_["down"]), num(s_["total"])))
        L.append("")
    else:
        # sin trafico a IP publica en la ventana: decirlo, no dejar una tabla vacia
        L.append("Sin trafico hacia ninguna IP publica en esta ventana: la captura de frontera "
                 "no vio nada que clasificar. Esto no equivale a 'no hubo fugas': significa que "
                 "en esos %s s no cruzo nada medible por la interfaz vigilada." % num(round(m["window_s"], 1)))
        L.append("")
    L.append("- HTTP: %d peticiones, codigos %s" % (m["http"]["requests"],
             ", ".join("%d x%d" % (k, v) for k, v in m["http"]["codes"].items()) or "sin respuesta"))
    L.append("- Latencia SYN->SYN+ACK: mediana %s ms, p95 %s ms, max %s ms"
             % (fnum(m["latency"]["median_ms"], 4).replace(".", ","),
                fnum(m["latency"]["p95_ms"], 4).replace(".", ","),
                fnum(m["latency"]["max_ms"], 4).replace(".", ",")))
    L.append("- Fallback IPv6: %s s en %d ciclos (%s)"
             % (es(m["ipv6_fallback"]["seconds_lost"]), m["ipv6_fallback"]["cycles"],
                ", ".join("%s:%d" % (k, v) for k, v in m["ipv6_fallback"]["by_port"].items()) or "-"))
    L.append("- TCP: %d retransmisiones, %d ZeroWindow, %d Window Full"
             % (m["tcp"]["retrans"], m["tcp"]["zerowindow"], m["tcp"]["windowfull"]))
    acts = acciones(m, det)
    L.append("\n## 4. Acciones\n")
    for i, (a, why, chk) in enumerate(acts, 1):
        L.append("%d. **%s** - %s. *Comprobacion:* %s." % (i, a, why, chk))
    if not acts:
        L.append("Sin acciones: no hay rechazos evitables, ni fallback, ni errores de credencial.")
    L.append("\n## Limites y siguiente paso\n")
    L.append("Consultas con este script: %d comprobaciones, %d fallidas."
             % (len(checks), sum(1 for c in checks if not c["ok"])))
    return acentuar("\n".join(L) + "\n")


# ----------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="NetWatch: auditoria diaria de red con diff")
    ap.add_argument("--day", required=True)
    ap.add_argument("--loopback", required=True, help="captura CSV de Wireshark o TSV de tshark")
    ap.add_argument("--external", help="captura de la interfaz fisica (opcional)")
    ap.add_argument("--sockets", help="sockets_start.csv")
    ap.add_argument("--samples", help="socket_samples.csv")
    ap.add_argument("--processes", help="processes.csv")
    ap.add_argument("--out", required=True)
    ap.add_argument("--baseline", default="runs/baseline.json")
    ap.add_argument("--freeze-baseline", action="store_true")
    ap.add_argument("--update-baseline", action="store_true",
                    help="si el autocontrol pasa, deja esta pasada como linea base de manana")
    ap.add_argument("--public", action="store_true", help="redacta IPs y nombres de host")
    ap.add_argument("--pdf", action="store_true")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    fmt, rows = load_capture(args.loopback)
    if not rows:
        sys.exit("captura vacia: %s" % args.loopback)
    arrows = sum(1 for r in rows if "→" in r["info"] or "->" in r["info"])
    unparsed = 0 if fmt == "tsv" else sum(1 for r in rows
                                          if ("→" in r["info"] or "->" in r["info"]) and not r["sp"])
    if unparsed:
        sys.exit("FALLA: %d filas con flecha sin parsear" % unparsed)
    print("captura %s: %d filas (%s), %d con puertos, 0 sin parsear" % (rows and args.loopback, len(rows), fmt, arrows))

    scope = "loopback"
    ext_rows = []
    if args.external and os.path.exists(args.external):
        _, ext_rows = load_capture(args.external)
        for r in ext_rows:
            r["origin"] = "ext"
        scope = "loopback+external"
        print("captura externa: %d filas" % len(ext_rows))

    sockets = load_state(args.sockets)
    procs = load_processes(args.processes)
    # Las tramas de Internet NO se mezclan: las metricas de la pasada son solo de loopback.
    m = compute_metrics(rows, scope, fmt)
    m["external_frames"] = len(ext_rows)
    m["loopback_only"] = {"syn": m["tcp"]["syn"], "synack": m["tcp"]["synack"],
                          "refusals": m["tcp"]["refusals"]}
    if ext_rows:
        ext = compute_metrics(ext_rows, scope, "tsv", window=m["window_s"])
        m["externa"] = {"frames": ext["frames"], "bytes": ext["bytes"],
                        "syn": ext["tcp"]["syn"], "synack": ext["tcp"]["synack"],
                        "refusals": ext["tcp"]["refusals"]}
        m["public_destinations"] = ext["public_destinations"]
        m["egress_candidates"] = ext["egress_candidates"]
        m["egress_public_flows"] = ext["egress_public_flows"]
        m["non_loopback"] = ext["non_loopback"]
        m["tls"]["sni"] = sorted(set(m["tls"]["sni"]) | set(ext["tls"]["sni"]))

    # Lo que dijo el detector de la frontera en esta misma carpeta.
    border_path = os.path.join(args.out, "border.json")
    if os.path.exists(border_path):
        try:
            with open(border_path, encoding="utf-8-sig") as fh:
                border = json.load(fh)
            sev = Counter((a.get("severity") or "").lower()
                          for a in (border.get("policy") or {}).get("alerts") or [])
            m["frontera"] = {"destinos": len(border.get("destinations") or []),
                             "alta": sev.get("alta", 0),
                             "media": sev.get("media", 0)}
        except (OSError, ValueError, AttributeError):
            print("border.json roto o vacio: la frontera no se puede evaluar")

    # Lo normal de los dias anteriores, para comparar cada aviso.
    m["normal"] = calcular(historial(os.path.dirname(os.path.abspath(args.out)), args.day))
    m["day"] = args.day
    m["source"] = os.path.basename(args.loopback)
    base = None
    if os.path.exists(args.baseline):
        with open(args.baseline, encoding="utf-8") as fh:
            base = json.load(fh)

    if args.freeze_baseline:
        payload = {"day": args.day, "capture": m,
                   "state": {"listeners": sockets.get("listeners", []),
                             "captured_at": args.day}}
        with open(args.baseline, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
        print("linea base congelada en %s (%d puertos en escucha)"
              % (args.baseline, len(sockets.get("listeners", []))))

    diff = build_diff(m, base)
    det = detect(m, base, sockets, procs, args.samples, m["normal"])
    # Se guardan TODOS (tambien ok y no_evaluable): el panel necesita ver lo que se miro y lo
    # que no se pudo mirar, no solo lo que salio mal.
    for d in det:
        d = dict(d)
        d["findings"] = (d.get("findings") or [])[:5]
        m.setdefault("detectors", []).append(d)

    text = build_markdown(m, diff, det, [], base)
    checks = selfcheck(m, diff, text)
    for c in checks:
        text = text.replace("Consultas con este script: 0 comprobaciones, 0 fallidas.",
                            "Consultas con este script: %d comprobaciones, %d fallidas."
                            % (len(checks), sum(1 for c in checks if not c["ok"])))

    # huella de la pasada: misma ventana, mismas tramas y mismos contadores = misma pasada.
    # sirve para que una repeticion no ocupe otra fila en el panel ni otro directorio.
    import hashlib as _hl
    m["fingerprint"] = _hl.sha256("|".join(str(x) for x in (
        round(m["window_s"]), m["frames"], m["bytes"],
        (m.get("tcp") or {}).get("syn"), (m.get("tcp") or {}).get("refusals"),
        (m.get("tcp") or {}).get("synack"))).encode()).hexdigest()[:16]

    out_m = redact(m) if args.public else m
    out_d = redact(diff) if args.public else diff
    with open(os.path.join(args.out, "metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(out_m, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(args.out, "diff.json"), "w", encoding="utf-8") as fh:
        json.dump(out_d, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(args.out, "alerta_5_lineas.txt"), "w", encoding="utf-8") as fh:
        fh.write(alerta_5_lineas(out_m, out_d) + "\n")
    with open(os.path.join(args.out, "informe_ejecutivo_dia%s.md" % args.day), "w", encoding="utf-8") as fh:
        fh.write(text)
    bad = write_selfcheck(os.path.join(args.out, "selfcheck.txt"), checks)

    print("\n== resumen")
    print("ventana %s s | %s tramas | %s MB | %s pkt/s"
          % (fnum(m["window_s"], 1), num(m["frames"]), fnum(m["bytes_mb"], 2), fnum(m["pps"], 1)))
    print("SYN %d | aceptadas %d | rechazos %d (%s %%) | abortos %d"
          % (m["tcp"]["syn"], m["tcp"]["synack"], m["tcp"]["refusals"],
             fnum(m["tcp"]["refusal_pct"], 1), m["tcp"]["aborts"]))
    print("rechazos por familia: %s" % m["refusals_by_family"])
    print("fallback IPv6: %s s en %d ciclos lentos (%d intentos)"
          % (fnum(m["ipv6_fallback"]["seconds_lost"], 2), m["ipv6_fallback"]["slow_cycles"],
             m["ipv6_fallback"]["cycles"]))
    print("egress candidatos: %d | destinos publicos: %s"
          % (m["egress_public_flows"], m["public_destinations"] or "ninguno"))
    for d in det:
        print("  [%-11s] %-38s %s" % (d["status"], d["name"], d["note"]))
    if diff.get("available"):
        print("diff: rechazos %s -> %s por minuto (%s %%)"
              % (diff["rates"]["refusals"]["before_min"], diff["rates"]["refusals"]["now_min"],
                 fnum(diff["rates"]["refusals"]["delta_pct"] or 0, 1)))
        for a in diff.get("alerts", []):
            print("  alerta: %s" % a)
    print("autocontrol: %d comprobaciones, %d fallidas" % (len(checks), len(bad)))
    runs_padre = os.path.dirname(os.path.abspath(args.out))
    carpeta_dia = os.path.basename(os.path.abspath(args.out))
    try:
        ruta = informe.generar(runs_padre, carpeta_dia, pdf=args.pdf, anexo="\n---\n\n" + text)
        print("informe: %s" % ruta)
    except Exception as exc:  # noqa: BLE001 - el informe es un extra: la pasada sigue
        print("informe: FALLO %s" % exc)
    if bad:
        sys.exit("AUTOCONTROL FALLIDO")
    if args.update_baseline:
        if not es_diaria(args.day):
            print("la linea base NO se toca: %s no es una pasada diaria limpia" % args.day)
        else:
            payload = {"day": args.day, "capture": m,
                       "state": {"listeners": sockets.get("listeners", []) if sockets.get("available") else [],
                                 "captured_at": args.day}}
            with open(args.baseline, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False)
            print("linea base actualizada con la pasada de hoy: %s" % args.baseline)


if __name__ == "__main__":
    main()

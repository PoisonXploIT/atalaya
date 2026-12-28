# El motor de análisis

Cómo se convierte una captura en cifras, comprobaciones e informe. Para usar Atalaya no hace falta leer esto.

Todas las cifras salen de `analyze_watch.py` y `border_watch.py`, y quedan en `metrics.json` y `border.json`. El informe y el
panel solo las leen: ninguna se escribe a mano ni la calcula el modelo de IA.

## Pasada diaria (Windows)

```powershell
# registrar (una vez, sin administrador): 00:01 + desfase aleatorio de hasta 23 h 55 min
powershell -NoProfile -ExecutionPolicy Bypass -File install_task.ps1

# lanzar una pasada a mano (90 s por defecto)
powershell -NoProfile -ExecutionPolicy Bypass -File run_daily.ps1

# prueba corta en un directorio aparte
powershell -NoProfile -ExecutionPolicy Bypass -File run_daily.ps1 -Seconds 12 -Day 2026-12-12-prueba

# quitar la tarea
powershell -NoProfile -ExecutionPolicy Bypass -File install_task.ps1 -Uninstall
```

La hora no se repite: la tarea base es 00:01 y el Programador le suma un desfase aleatorio de hasta
23 h 55 min, asi que cada dia cae a una hora distinta del dia completo. No hay patron que anticipar.

`run_daily.ps1` usa `dumpcap` para el loopback y `border_watch.py` para la frontera, en paralelo,
y luego `analyze_watch.py` con las dos capturas. Si el autocontrol falla, no actualiza la linea
base. La alerta queda en `alerta_5_lineas.txt` y, si hay novedades, se copia a `ALERTA.txt`. Para
avisos externos, define `NETWATCH_NOTIFY_CMD` con un comando que reciba dia y texto.

## La frontera: qué es normal y qué no

`border_watch.py` captura solo trafico con un extremo en IP publica y, despues, clasifica cada
destino. La clasificacion no es cosmetica: decide que genera alerta.

| clase | significado | alerta |
|---|---|---|
| `esperado` | API de modelos en la nube, CDN, cuentas, telemetria y malla (lista en `EXPECTED_SUFFIX`) | no |
| `local` | un proceso que solo escucha en loopback (motor LLM, mongod, postgres, panel) aparece hablando con una IP publica | alta: fuga |
| `entrante` | un SYN sin ACK llega de una IP publica contra esta maquina | alta: intrusion |
| `revisar` | destino sin nombre con volumen, o por puerto no habitual | media |
| `menor` | sin nombre, poco volumen y por un puerto normal | no se cuenta, solo se lista |

El proceso se atribuye cruzando el puerto local del flujo con el censo de sockets de la misma
pasada (`--sockets`, `--processes`), asi que una alerta dice el nombre y el PID.

Para que ningun destino quede como un numero suelto, `enrich()` completa el nombre en tres pasos:
DNS de la propia ventana (respuestas A/AAAA casadas con la IP), DNS inverso del PTR y WHOIS del
rango (organizacion y pais, con el prefijo `n + ` que exige ARIN). Todo se cachea en
`runs/enrich_cache.json`, versionado: si cambia el metodo, la cache vieja se descarta sola. Un
destino con nombre que coincide con `EXPECTED_SUFFIX` pasa a `esperado` y deja de alertar.

Reanalizar una captura ya hecha, sin volver a capturar:

```bash
python border_watch.py --from-tsv runs/<dia>/external.tsv --out runs/<dia> \
    --sockets runs/<dia>/sockets_start.csv --processes runs/<dia>/processes.csv
```

## Qué calcula

- Ventana, tramas, bytes, ritmo, protocolos (tramas y bytes).
- TCP: SYN, SYN+ACK, rechazos puros, abortos, FIN, reutilizacion de puerto, ACK con y sin datos,
  keep-alives, ZeroWindow, Window Full, retransmisiones, reensamblado.
- Rechazos por familia (`ipv4`/`ipv6`) y por puerto, con su porcentaje.
- Latencia SYN->SYN+ACK: mediana, p95 (dos convenciones) y maximo.
- Volumen por servicio y por flujo (subida, bajada, total), con la definicion anotada en
  `payload_note`.
- HTTP: peticiones, codigos, endpoints, atribucion por reensamblado o por Ack exacto.
- TLS: Client Hello y SNI.
- Fuera de loopback: clases origen->destino y destinos publicos.
- Fallback IPv6: ciclos agrupados por puerto efimero, con coste en segundos.

## Detectores

| Detector | Estado si... | Necesita |
|---|---|---|
| puertos en escucha | aparece un puerto nuevo o cambia el bind (`127.0.0.1` -> `0.0.0.0`/`::`) | `--sockets` + baseline con estado |
| procesos puente | un PID habla con loopback y con una IP publica en la misma ventana | `--samples` |
| destinos externos | destino o SNI nuevo, o subida > 2x bajada y > 100 kB | captura externa |
| abuso en localhost | 401/403, picos de volumen, puertos sensibles con trafico | captura |
| higiene: puertos cerrados | SYNs a puertos sin listener (100 % rechazo) | captura |
| higiene: fallback IPv6 | mas de 1 s perdido en ciclos `::1` -> `127.0.0.1` | captura |
| higiene: ventana TCP | ZeroWindow o Window Full | captura |

Un detector sin sus datos no se inventa: queda `no_evaluable` con el motivo.

## Autocontrol

`selfcheck.txt` comprueba, en cada pasada:

1. suma de rechazos por puerto == total de rechazos;
2. suma de tramas por protocolo == total de tramas;
3. aceptadas + rechazos == SYNs;
4. porcentaje de rechazo coherente con sus dos cifras;
5. volumen en MB decimal cuadra con los bytes;
6. alcance declarado (`loopback` o `loopback+external`);
7. si el alcance es loopback, el informe no afirma "0 conexiones a internet" ni equivalentes;
8. los flujos a IP publica se declaran no concluyentes;
9. el volumen por servicio cuadra con sus flujos;
10. el diff compara ritmos por minuto, no totales.

Si algo falla, el script sale con codigo distinto de cero: no se publica un informe que no cuadra.

## Línea base

`--freeze-baseline` escribe `baseline.json` con las metricas de esa captura y el inventario de
sockets del momento. El inventario es la primera instantanea disponible: los detectores de bind
empiezan a comparar en la pasada siguiente, no en la que congela la base.

## Entradas

| Fichero | Origen | Obligatorio |
|---|---|---|
| `--loopback` | `tshark -T fields` (TSV) o exportacion CSV de la GUI de Wireshark | si |
| `--external` | captura de la interfaz fisica, mismo formato | no (sin el, el alcance es `loopback`) |
| `--sockets` | `collect_state.py` (`sockets_start.csv`) | para detectores de bind |
| `--samples` | `collect_state.py` (`socket_samples.csv`) | para procesos puente |
| `--processes` | `collect_state.py` (`processes.csv`) | para nombrar PIDs |

TSV preferente, campos que el script aprovecha:

```
tshark -r cap.pcap -T fields -E separator=/t \
  -e frame.time_relative -e ip.src -e ipv6.src -e ip.dst -e ipv6.dst \
  -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport \
  -e tcp.flags -e tcp.seq -e tcp.ack -e tcp.len -e frame.len \
  -e _ws.col.Protocol -e _ws.col.Info \
  -e http.request.uri -e http.response.code -e tls.handshake.extensions_server_name \
  -e dns.qry.name > loopback.tsv
```

Con CSV de la GUI se usan las mismas reglas:
puertos por regex no anclada, rechazo puro por `[RST, ACK] Seq=1 Ack=1 Win=0 Len=0`, volumen por
`max(Ack)-1` del receptor. CSV y TSV de la misma captura dan
cifras identicas.

## Uso a mano

```bash
# 1. instantanea de estado (antes o durante la captura)
python collect_state.py --out runs/2026-12-13 --seconds 90 --interval 15

# 2. analisis de la captura del dia
python analyze_watch.py --day 2026-12-13 \
    --loopback runs/2026-12-13/loopback.tsv \
    --sockets  runs/2026-12-13/sockets_start.csv \
    --samples  runs/2026-12-13/socket_samples.csv \
    --processes runs/2026-12-13/processes.csv \
    --baseline runs/baseline.json --out runs/2026-12-13 --pdf
```

Para publicar fuera, `--public` sustituye IPs y nombres de host por valores estables de reserva
(`198.51.100.x`, `host-N.example`). El modo no toca `127.0.0.1`, `::1` ni `.local`.

## Histórico: compactado y borrado

`retention.py` es lo que impide que `runs/` crezca sin freno. Cada pasada deja las capturas
crudas en disco (unos 7 MB por día entre pcap, TSV y muestras de sockets); en cuanto el análisis
termina, esas capturas ya no hacen falta:

- **Compactado** (por defecto, tras cada pasada y con el boton *Mantenimiento* del panel): borra
  `loopback.pcapng`, `loopback.tsv`, `external.tsv`, `socket_samples.csv` y los logs de la pasada.
  Se quedan `metrics.json`, `diff.json`, `border.json`, `selfcheck.txt`, `alerta_5_lineas.txt`,
  el censo de sockets, los procesos y el informe en `.md`, `.html` y `.pdf`. De 7,7 MB a 0,2 MB.
- **Poda**: pasados `--keep-days` (60 por defecto), de un día solo sobreviven el resumen y el PDF.
- **Duplicados**: dos pasadas con la misma huella (`window_s`, tramas, bytes, SYN y rechazos)
  cuentan como una; la carpeta sobrante se borra y el panel no la lista.

```bash
python retention.py --runs runs                 # compacta y poda
python retention.py --runs runs --dry-run --verbose   # dice que borraria, sin tocar nada
python retention.py --runs runs --keep-days 90  # mas historico detallado
```

## Decisiones y límites

- El volumen por flujo agrupa por par (puerto cliente, puerto servicio). Si Windows reutiliza el
  puerto efimero en una reconexion rapida, se queda el mayor Ack de las dos y se pierden bytes de
  la que cerro antes (unas decenas de bytes por flujo). Se mantiene la misma
  definicion para que las cifras sean comparables entre dias.
- p95 se publica con las dos convenciones (indice truncado e interpolacion lineal) para que no
  parezca un error cuando otro informe da otro numero.
- Sin captura de la interfaz fisica no se afirma nada sobre la frontera. El script lo impone en el
  autocontrol, no solo en el texto.

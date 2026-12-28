<p align="center"><img src="assets/atalaya.svg" width="96" height="96" alt=""></p>

# Atalaya

[![Pruebas](https://github.com/PoisonXploIT/atalaya/actions/workflows/pruebas.yml/badge.svg)](https://github.com/PoisonXploIT/atalaya/actions/workflows/pruebas.yml)

**Vigila la red de tu propio equipo y te lo cuenta en palabras normales.** Qué programas hablan con Internet, quién puede
llegar a tu ordenador y qué ha cambiado desde ayer. Para Windows y Linux, sin nube, sin cuenta y sin dependencias: solo
Python.

*English: Atalaya ("watchtower") is a local-first network monitor for a single Windows or Linux machine. It shows which
programs talk to the Internet, which open ports are actually reachable once the firewall, Tailscale and Cloudflare tunnels
are taken into account, and what changed since yesterday. Python standard library only; nothing leaves the machine except
the name lookups described below. The interface is in Spanish. Try it with fake data: `python demo.py`.*

![La portada de Atalaya, con datos inventados](docs/img/hoy.png)

## Qué hace

- **Vigilancia continua.** Cada 5 segundos apunta qué programa está conectado con quién. No graba el contenido.
- **Puertas abiertas.** Cruza los puertos en escucha con el cortafuegos, Tailscale y los túneles de Cloudflare para decir
  quién puede llegar de verdad a cada uno: Internet, tu red o solo tu Tailscale.
- **Captura diaria.** 90 segundos de tráfico a una hora distinta cada día, con informe en PDF que dice qué hacer y en qué orden.
- **Avisos con criterio.** Una ventana de Windows solo si pasa algo serio, y seis al día como mucho.
- **«Es normal».** Lo que reconoces se marca una vez y no vuelve a avisar.
- **Ayuda con tu propio modelo de IA.** Si tienes uno local compatible con la API de OpenAI (llama.cpp, Ollama, LM Studio),
  puedes preguntarle por lo que ves. Lo busca en los puertos habituales; `NETWATCH_LLM_URL` fija otro. Es opcional y no sale
  de tu equipo.
- **Copia de seguridad** diaria en otro disco, comprobada después de escribirla.

| Vigilancia | Puertas |
|---|---|
| ![Vigilancia](docs/img/vigilancia.png) | ![Puertas](docs/img/puertas.png) |

## Probarla en un minuto

Con datos inventados, sin capturar nada ni instalar nada:

```
git clone https://github.com/PoisonXploIT/atalaya
cd atalaya
python demo.py
```

## Instalar

Descarga el instalador de la página de [versiones](https://github.com/PoisonXploIT/atalaya/releases):

- **Windows 10 y 11** (probado en Windows 11): `Atalaya-Instalador.exe`. No pide administrador. No está firmado, así que Windows puede avisar de
  «editor desconocido»: comprueba antes su huella con `HUELLAS.txt`.
- **Linux:** `sh Atalaya-Instalador.run`

El asistente pregunta la carpeta y las opciones, y con el mismo fichero se actualiza y se recupera una copia de seguridad.
Se quita desde Configuración, Aplicaciones (en Linux, `python3 instalador/instalar.py --quitar`).

Hace falta **Python 3.10 o más nuevo**. La captura diaria necesita además Wireshark (Windows) o el paquete `tshark`
(Linux, y pertenecer al grupo `wireshark`). Sin él, la vigilancia, las puertas y los avisos funcionan igual.

Sin instalador: `python atalaya.py --open` desde la carpeta del código.

## Cuándo vigila

Desde que la abres hasta que apagas el equipo, aunque cierres el navegador. **No arranca sola salvo que lo pidas** con la
casilla «Vigilar desde que enciendo el PC». Las horas sin vigilar salen rayadas en la pantalla. La captura diaria la lanza
el sistema aparte, con Atalaya abierta o cerrada.

## Privacidad y seguridad

- El panel solo escucha en `127.0.0.1`, comprueba el origen de cada petición y no carga nada de fuera.
- Los datos se quedan en la carpeta `runs/`. No hay telemetría.
- **Lo único que sale de tu equipo son consultas de nombres:** DNS inverso y registro público (whois) de algunas direcciones
  con las que ya has hablado, para poder decir de quién son.
- La copia de seguridad **no va cifrada** y dice con quién habla tu equipo. Guárdala en un disco tuyo.
- `runs/` nunca se sube a git. Si abres una incidencia, no adjuntes capturas ni informes.

Más detalle y cómo avisar de un fallo de seguridad: [SECURITY.md](SECURITY.md).

## Lo que no ve

- El contenido del tráfico: va cifrado y no se intenta leer.
- En la vigilancia continua, cuánto se envía, las conexiones de menos de 5 segundos y lo que va por UDP.
- El cortafuegos de Linux, porque leerlo pide administrador: ahí las puertas dicen «No se sabe».
- Si un puerto pide clave, salvo cuando ha contestado sin ella o es un servicio conocido. Entonces dice «Sin comprobar».
- Los nombres de algunos servicios (los puertos 5432, 6432 y 8191) suponen que son los de Splunk, que es donde nació.
- No sustituye a un antivirus ni a un EDR. Es una herramienta para entender tu equipo.

## Atalaya y AI NetWatch

[AI NetWatch](https://github.com/PoisonXploIT/ai-netwatch) es su hermana y mira solo la IA: qué programa usa qué proveedor,
con qué frecuencia y si está aprobado. Atalaya mira el equipo entero, marca esos destinos como «IA en la nube» y enlaza allí
para el detalle. Cada una funciona sin la otra.

## Por dentro

```
atalaya.py       servidor del panel (127.0.0.1:8780)     web/          la página, sin librerías
vigia.py         vigilancia continua y avisos            conexiones.py tabla TCP de Windows y Linux
puertas.py       quién puede llegar a cada puerto        nombres.py    de quién es cada dirección
decisiones.py    lo marcado como «Es normal»             copia.py      copia de seguridad
run_daily.ps1    captura diaria en Windows               captura.py    captura diaria en Linux
analyze_watch.py y border_watch.py: el motor de análisis  informe.py   el informe diario
instalador/      el asistente para Windows y Linux       demo.py       datos inventados
```

- Cómo se analiza una captura: [docs/MOTOR.md](docs/MOTOR.md)
- Pruebas: `python -m unittest discover -s tests`
- Fabricar los instaladores: `python instalador/construir.py <carpeta>` (el `.exe`, solo desde Windows)
- Cambios de cada versión: [CHANGELOG.md](CHANGELOG.md)

Hecha por [Sammi De Blas](https://sammideblas.com).

## Licencia

[MIT](LICENSE). Las letras IBM Plex llevan su propia licencia, la SIL Open Font License ([texto](web/fuentes/LICENCIA-OFL.txt)).

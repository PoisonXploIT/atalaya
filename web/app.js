"use strict";

/* Panel 2.0 de Atalaya. Sin librerias y sin escribir HTML a mano: todo se crea con
   elementos y el texto se mete como texto. */

const VISTAS = ["hoy", "vigilancia", "puertas", "frontera", "equipo", "historial"];
const MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio",
               "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"];
const SVG_NS = "http://www.w3.org/2000/svg";
const DIAS_GRAFICA = 14;   // columnas de la grafica, contando los dias sin captura

function h(tag, atributos, ...hijos) {
  const el = document.createElement(tag);
  if (atributos) {
    for (const clave in atributos) el.setAttribute(clave, atributos[clave]);
  }
  for (const hijo of hijos) {
    if (hijo === null || hijo === undefined) continue;
    el.appendChild(typeof hijo === "string" ? document.createTextNode(hijo) : hijo);
  }
  return el;
}

function limpiar(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

/* Formatos. Decimales con coma y bytes en base 1000, como se leen en espanol. */
function dec(n, nd) {
  const d = nd === undefined ? 1 : nd;
  return Number(n).toFixed(d).replace(".", ",");
}

function entero(n) {
  return String(Math.round(Number(n) || 0));
}

function tamano(n) {
  let v = Math.abs(Number(n) || 0);
  const unidades = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (v >= 1000 && i < unidades.length - 1) {
    v /= 1000;
    i += 1;
  }
  if (i <= 1) return String(Math.round(v)) + " " + unidades[i];
  return dec(v, 1) + " " + unidades[i];
}

function fecha(iso) {
  const m = String(iso || "").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return String(iso || "");
  return parseInt(m[3], 10) + " de " + MESES[parseInt(m[2], 10) - 1];
}

/* "25/12/2026 14:14:36" contra la fecha de hoy: "hoy", "mañana" o "el 25 de diciembre".
   La hora no se enseña: la tarea sale a una hora al azar y Windows inventa otra cada vez.
   Si no es ese formato, "". */
function proxima(texto, generado) {
  const m = String(texto || "").match(/^(\d{1,2})\/(\d{1,2})\/(\d{4}) (\d{1,2}):(\d{2})/);
  if (!m) return "";
  const g = String(generado || "").match(/^(\d{4})-(\d{2})-(\d{2})/);
  const toca = new Date(parseInt(m[3], 10), parseInt(m[2], 10) - 1, parseInt(m[1], 10));
  const hoy = g ? new Date(parseInt(g[1], 10), parseInt(g[2], 10) - 1, parseInt(g[3], 10)) : new Date();
  const dias = Math.round((toca - hoy) / 86400000);
  if (dias === 0) return "hoy";
  if (dias === 1) return "mañana";
  return "el " + parseInt(m[1], 10) + " de " + MESES[parseInt(m[2], 10) - 1];
}

/* Direccion: #/<vista>?dia=...&programa=...&tipo=...&pag=... */
function leerURL() {
  const trozo = String(location.hash || "").slice(1);
  const parts = trozo.split("?");
  const nombre = (parts[0].split("/")[1] || "").toLowerCase();
  const vista = VISTAS.indexOf(nombre) >= 0 ? nombre : "hoy";
  const params = {};
  for (const par of (parts[1] || "").split("&")) {
    if (!par) continue;
    const eq = par.indexOf("=");
    const clave = eq < 0 ? par : par.slice(0, eq);
    const valor = eq < 0 ? "" : par.slice(eq + 1);
    params[clave] = decodeURIComponent(valor);
  }
  return {vista: vista, params: params};
}

function enlace(vista, extras) {
  const actuales = leerURL().params;
  const pregunta = {};
  for (const clave in (extras || {})) pregunta[clave] = extras[clave];
  // Si 'extras' trae la clave 'dia', manda ella, aunque venga vacia.
  if (!("dia" in pregunta)) pregunta.dia = actuales.dia;
  const pares = [];
  for (const clave in pregunta) {
    const valor = pregunta[clave];
    if (valor === "" || valor === null || valor === undefined) continue;
    pares.push(clave + "=" + encodeURIComponent(valor));
  }
  return "#/" + vista + (pares.length ? "?" + pares.join("&") : "");
}

let datos = null;
let cargadoDia = null;      // el dia que tiene ahora mismo la variable 'datos'
let pidiendoDia = null;     // el dia que se esta buscando en la red
let temporizador = null;

function avisoError(mensaje) {
  const error = document.getElementById("error");
  if (mensaje) {
    error.textContent = mensaje;
    error.hidden = false;
  } else {
    error.textContent = "";
    error.hidden = true;
  }
}

async function cargar(forzar) {
  const url = leerURL();
  const dia = url.params.dia || "";
  if (!forzar && datos && cargadoDia === dia) return pintar();
  pidiendoDia = dia;
  let respuesta;
  try {
    respuesta = await fetch("/api/panel" + (dia ? "?dia=" + encodeURIComponent(dia) : ""), {cache: "no-store"});
  } catch (error) {
    avisoError("Atalaya no responde. Ábrela otra vez desde el acceso directo del escritorio.");
    programarRepetición();   // volver a intentarlo tambien cuando falla
    return;
  }
  if (pidiendoDia !== (leerURL().params.dia || "")) return;   // cambiaron el dia mientras cargaba
  if (respuesta.status === 404) {
    location.hash = "#/hoy";
    return cargar(true);
  }
  if (!respuesta.ok) {
    avisoError("Atalaya no responde. Ábrela otra vez desde el acceso directo del escritorio.");
    programarRepetición();
    return;
  }
  datos = await respuesta.json();
  cargadoDia = dia;
  avisoError("");
  pintar();
  programarRepetición();
}

function programarRepetición() {
  const intervalo = datos && datos.corriendo ? 5000 : 30000;
  if (temporizador) clearInterval(temporizador);
  temporizador = setInterval(function () { cargar(true); }, intervalo);
}

function pintarCabecera() {
  const aviso = document.getElementById("aviso");
  const boton = document.getElementById("capturar");
  const netwatch = document.getElementById("netwatch");
  const tarea = (datos && datos.tarea) || {};
  if (datos && datos.corriendo) {
    aviso.textContent = "Vigilando. Tarda unos dos minutos.";
  } else if (!tarea.exists) {
    aviso.textContent = "La captura diaria no está programada";
  } else {
    const cuando = proxima(tarea.next, (datos && datos.generado) || "");
    if (!cuando) {
      aviso.textContent = "Captura diaria activada";
    } else {
      aviso.replaceChildren(document.createTextNode("Próxima captura: " + cuando),
        h("span", {class: "larga"}, ", a una hora variable"));
    }
  }
  netwatch.classList.toggle("apagado", !datos || !datos.netwatch);
  document.getElementById("version").textContent = (datos && datos.version) || "";
  boton.disabled = !!(datos && datos.corriendo);
  boton.textContent = datos && datos.corriendo ? "Capturando" : "Capturar ahora";
}

function pintarMenu(vista) {
  for (const enlaceMenu of document.querySelectorAll("nav a[data-vista]")) {
    const v = enlaceMenu.getAttribute("data-vista");
    enlaceMenu.setAttribute("href", enlace(v));
    if (v === vista) enlaceMenu.setAttribute("aria-current", "page");
    else enlaceMenu.removeAttribute("aria-current");
  }
}

function pintar() {
  const url = leerURL();
  pintarCabecera();
  pintarMenu(url.vista);
  if ((url.vista === "vigilancia" || url.vista === "puertas") && datos) {      // no dependen de que haya capturas
    for (const v of VISTAS) document.getElementById("v-" + v).hidden = v !== url.vista;
    return url.vista === "puertas" ? cargarPuertas(false) : cargarVigilancia();
  }
  document.getElementById("v-vigilancia").hidden = true;
  document.getElementById("v-puertas").hidden = true;
  if (!datos || !datos.dia) {
    for (const v of VISTAS) document.getElementById("v-" + v).hidden = true;
    document.getElementById("v-hoy").hidden = false;
    const cuerpo = document.getElementById("v-hoy");
    document.getElementById("cuando").textContent = "";
    document.getElementById("titulo").textContent = "Todavía no hay ninguna captura";
    document.getElementById("texto").textContent =
      "Todavía no hay ninguna captura. Pulsa «Capturar ahora» para hacer la primera.";
    limpiar(document.getElementById("cifras"));
    limpiar(document.getElementById("procesos"));
    limpiar(document.getElementById("mirar"));
    limpiar(document.getElementById("grafica"));
    limpiar(document.getElementById("ri-partes"));
    document.getElementById("ri-frase").textContent = "";
    document.getElementById("ri-titulo").textContent = "";
    cuerpo.querySelector(".cruce").hidden = true;
    cuerpo.querySelector(".ritmo").hidden = true;
    return;
  }
  document.querySelector(".cruce").hidden = false;
  document.querySelector(".ritmo").hidden = false;
  document.getElementById("v-hoy").hidden = url.vista !== "hoy";
  document.getElementById("v-frontera").hidden = url.vista !== "frontera";
  document.getElementById("v-equipo").hidden = url.vista !== "equipo";
  document.getElementById("v-historial").hidden = url.vista !== "historial";
  if (url.vista === "hoy") pintarHoy();
  else if (url.vista === "frontera") pintarFrontera();
  else if (url.vista === "equipo") pintarEquipo();
  else pintarHistorial();
}

function triangulo() {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("width", "20");
  svg.setAttribute("height", "20");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("aria-hidden", "true");
  const trazo = document.createElementNS(SVG_NS, "path");
  trazo.setAttribute("fill-rule", "evenodd");
  trazo.setAttribute("d", "M10 2l8.5 15h-17z M9.1 7.5v5h1.8v-5z M9.1 13.6v1.8h1.8v-1.8z");
  svg.appendChild(trazo);
  return svg;
}

function pintarHoy() {
  const dia = datos.dia;
  pintarVeredicto(dia);
  pintarProcesos(dia);
  pintarMirar(dia);
  pintarRitmo(dia);
}

function pintarVeredicto(dia) {
  document.getElementById("cuando").textContent =
    "Captura del " + fecha(dia.fecha) + (dia.manual ? ", prueba" : "");
  const titulo = document.getElementById("titulo");
  titulo.textContent = dia.titulo || "";
  if (dia.estado === "alarma") titulo.classList.add("alarma");
  else titulo.classList.remove("alarma");
  document.getElementById("texto").textContent = dia.texto || "";

  const cifras = document.getElementById("cifras");
  limpiar(cifras);
  (dia.cifras || []).forEach(function (c, i) {
    let clase = "";
    if (i === 0) {
      if (dia.estado === "alarma") clase = "alarma";
      else if (dia.estado === "ciega" || dia.estado === "revisar") clase = "aviso";
    }
    cifras.appendChild(h("div", null, h("dt", null, c.que || ""), h("dd", {class: clase}, c.valor || "")));
  });

  const con = document.getElementById("con-datos");
  const sin = document.getElementById("sin-datos");
  const ok = dia.internet === "ok";
  con.hidden = !ok;
  sin.hidden = ok;
  sin.querySelector(".boton").setAttribute("href", enlace("hoy", {dia: ""}));
}

function pintarProcesos(dia) {
  const contenedor = document.getElementById("procesos");
  limpiar(contenedor);
  const filas = dia.procesos || [];
  contenedor.style.setProperty("--n", String(filas.length));
  let mayor = 0;
  for (const p of filas) mayor = Math.max(mayor, p.sale || 0, p.entra || 0);
  for (const p of filas) {
    const fuera = p.sale || 0;
    const dentro = p.entra || 0;
    const nombre = p.nombre || "Sin identificar";
    const barra = function (valor) {
      const i = h("i", null);
      i.style.width = "calc((100% - 72px) * " + (mayor > 0 ? valor / mayor : 0) + ")";
      return i;
    };
    const esOtros = nombre.indexOf("Otros ") === 0;
    contenedor.appendChild(h("a", {
      class: "fila" + (p.alarma ? " alarma" : ""),
      href: enlace("frontera", {programa: esOtros ? "" : nombre}),
      "aria-label": nombre + ": salió " + tamano(fuera) + ", entró " + tamano(dentro)
    },
      h("span", {class: "nombre" + (p.alarma ? " alarma" : "")}, nombre),
      h("span", {class: "lado sale"}, tamano(fuera), barra(fuera)),
      h("span", {class: "eje"}),
      h("span", {class: "lado"}, barra(dentro), tamano(dentro))));
  }
}

function pintarRitmo(dia) {
  const grafica = document.getElementById("grafica");
  const frase = document.getElementById("ri-frase");
  const titulo = document.getElementById("ri-titulo");
  const lista = document.getElementById("ri-partes");
  limpiar(grafica);
  limpiar(lista);

  const rechazos = dia.rechazos || {};
  frase.textContent = rechazos.frase || "";

  // Las diarias; si se esta viendo una manual, esa tambien.
  let pasadas = (datos.dias || []).filter(function (x) { return !x.manual || x.dir === dia.dir; });
  if (!pasadas.some(function (x) { return x.dir === dia.dir; })) pasadas.push(dia);
  // En el mismo dia, la diaria va antes que la prueba: son dos columnas distintas.
  pasadas.sort(function (a, b) {
    if (a.fecha !== b.fecha) return a.fecha < b.fecha ? -1 : 1;
    return (a.manual ? 1 : 0) - (b.manual ? 1 : 0);
  });

  // Columnas: una por pasada y una vacia por cada dia que falta entre dos.
  // Los dias se suman en UTC para que los cambios de hora no coman ni repitan un dia.
  const MIL = 86400000;
  let columnas = [];
  let anterior = null;
  for (const x of pasadas) {
    if (anterior) {
      const fin = Date.parse(x.fecha + "T00:00:00Z");
      let t = Date.parse(anterior + "T00:00:00Z");
      while (t + MIL < fin) {
        t += MIL;
        columnas.push({fecha: new Date(t).toISOString().slice(0, 10), dia: null});
      }
    }
    columnas.push({fecha: x.fecha, dia: x});
    anterior = x.fecha;
  }

  if (columnas.length > DIAS_GRAFICA) {
    let puesto = columnas.findIndex(function (c) { return c.dia && c.dia.dir === dia.dir; });
    if (puesto < 0) puesto = columnas.length - DIAS_GRAFICA;
    if (puesto >= columnas.length - DIAS_GRAFICA) {
      columnas = columnas.slice(columnas.length - DIAS_GRAFICA);
    } else {
      columnas = columnas.slice(puesto, puesto + DIAS_GRAFICA);
    }
  }

  // Los dos puertos que mas suman en lo que se ve llevan el tono 1 y el 2; el resto, el 3.
  let mayor = 0;
  const sumas = {};
  for (const c of columnas) {
    if (!c.dia) continue;
    mayor = Math.max(mayor, Number(c.dia.rechazos_min) || 0);
    for (const p of (c.dia.partes || [])) sumas[p.puerto] = (sumas[p.puerto] || 0) + Number(p.min || 0);
  }
  const porPuerto = Object.keys(sumas).sort(function (a, b) { return sumas[b] - sumas[a]; });
  const tono = {};
  porPuerto.forEach(function (puerto, i) { tono[puerto] = i === 0 ? "s1" : i === 1 ? "s2" : "s3"; });

  const normal = rechazos.normal;
  const aviso = rechazos.aviso;
  const escala = normal ? (Math.min(Math.max(mayor, (aviso || 0) * 1.08), 4 * normal) || 1) : (mayor || 1);

  for (const c of columnas) {
    if (c.dia) {
      const x = c.dia;
      const valor = Number(x.rechazos_min) || 0;
      const partes = x.partes || [];
      const total = partes.reduce(function (s, p) { return s + Number(p.min || 0); }, 0);
      const factor = total > escala ? escala / total : 1;
      const hueco = h("span", {class: "hueco"});
      // En el hueco van s3, s2 y s1, en ese orden, solo los que tengan algo.
      const trozos = ["s3", "s2", "s1"].map(function (t) {
        const suma = partes.reduce(function (s, p) {
          return s + ((tono[p.puerto] || "s3") === t ? Number(p.min || 0) : 0);
        }, 0);
        return [t, suma * factor];
      }).filter(function (t) { return t[1] > 0; });
      for (const t of trozos) {
        const i = h("i", {class: t[0]});
        i.style.height = Math.min(100, (t[1] / escala) * 100).toFixed(2) + "%";
        hueco.appendChild(i);
      }
      const detalle = partes.slice(0, 4).map(function (p) { return p.nombre + " " + entero(p.min); });
      const fila = h("a", {
        class: "dia" + (aviso && valor > aviso ? " alto" : ""),
        href: "#/hoy?dia=" + encodeURIComponent(x.dir),
        title: fecha(c.fecha) + ": " + entero(valor) + " por minuto" + (detalle.length ? " (" + detalle.join(", ") + ")" : ""),
        "aria-label": fecha(c.fecha) + (x.manual ? ", prueba" : "") + ": " + dec(valor, 1) + " rechazos por minuto"
      }, h("b", null, entero(valor)), hueco,
        h("span", null, parseInt(c.fecha.slice(8), 10) + (x.manual ? "*" : "")));
      if (x.dir === dia.dir) fila.setAttribute("aria-current", "true");
      grafica.appendChild(fila);
    } else {
      grafica.appendChild(h("span", {class: "dia", title: "Sin captura el " + fecha(c.fecha)},
        h("b", null, "–"), h("span", {class: "hueco"}),
        h("span", null, String(parseInt(c.fecha.slice(8), 10)))));
    }
  }

  if (normal) {
    const numeros = grafica.querySelectorAll(".dia span:last-child");
    const pie = numeros.length ? numeros[numeros.length - 1].getBoundingClientRect().height : 26;
    grafica.style.setProperty("--pie", pie.toFixed(2) + "px");
    // La banda se mete la primera: queda detras de las columnas, no encima.
    const banda = h("div", {class: "banda", "aria-hidden": "true"});
    banda.style.height = "calc(var(--h) * " + ((aviso || 0) / escala) + ")";
    const limite = h("div", {class: "limite", "aria-hidden": "true"}, h("span", null, "Avisa: " + entero(aviso)));
    limite.style.bottom = "calc(var(--pie) + var(--h) * " + ((aviso || 0) / escala) + ")";
    const linea = h("div", {class: "normal", "aria-hidden": "true"}, h("span", null, "Normal: " + entero(normal)));
    linea.style.bottom = "calc(var(--pie) + var(--h) * " + (normal / escala) + ")";
    grafica.prepend(banda);
    grafica.appendChild(limite);
    grafica.appendChild(linea);
  }

  titulo.textContent = "Quién no contesta el " + fecha(dia.fecha);
  const todas = rechazos.partes || [];
  if (!todas.length) {
    lista.appendChild(h("li", null, h("i", {class: "s3"}), "Todos contestaron."));
    return;
  }
  for (const p of todas.slice(0, todas.length > 4 ? 3 : 4)) {
    const nota = h("span", null);
    if (p.desde) {
      nota.setAttribute("class", "aviso");
      nota.textContent = "Nuevo: desde el " + fecha(p.desde);
    } else if (p.ipv6) {
      nota.textContent = p.puerto === 5432 ? "Funciona: es Splunk comprobándose" : "Funciona, pero entra tarde por IPv6";
    } else if (p.normal === null || p.normal === undefined) {
      nota.textContent = "Aún no se sabe lo normal";
    } else if (Math.abs((Number(p.min) || 0) - Number(p.normal)) <= Math.max(3, 0.2 * Number(p.normal))) {
      nota.textContent = "Como siempre";
    } else {
      nota.textContent = "Lo normal son " + entero(p.normal);
    }
    const fila = [h("i", {class: tono[p.puerto] || "s3"}),
      botonPregunta(p.nombre, p.ipv6
        ? "¿Por qué tarda en contestar " + p.nombre + " (puerto " + p.puerto + ") y qué hago?"
        : "¿Por qué no contesta " + p.nombre + " (puerto " + p.puerto + ") y qué hago?"),
      h("strong", null, entero(p.min)), nota];
    lista.appendChild(h("li", null, ...fila));
  }
  if (todas.length > 4) {
    const resto = todas.slice(3);
    const suma = resto.reduce(function (s, p) { return s + Number(p.min || 0); }, 0);
    lista.appendChild(h("li", null, h("i", {class: "s3"}),
      botonPregunta("Otros " + resto.length, "¿Qué son esos " + resto.length + " programas que no contestan y qué hago?"),
      h("strong", null, entero(suma)),
      h("span", null, resto.map(function (p) { return p.nombre; }).join(", "))));
  }
}
function pintarMirar(dia) {
  const contenedor = document.getElementById("mirar");
  limpiar(contenedor);
  // Lo que acaba de ver el vigia va delante, pero solo al mirar la captura mas nueva.
  const reciente = datos.dias && datos.dias.length && datos.dias[0].dir === dia.dir;
  const delVigia = (reciente && datos.vigia && datos.vigia.avisos) || [];
  const juntos = delVigia.concat(dia.mirar || []);
  const avisos = juntos.slice(0, 3);
  if (!avisos.length) {
    contenedor.appendChild(h("p", {class: "nada"}, "Nada pendiente en esta captura."));
  } else {
    for (const a of avisos) {
      contenedor.appendChild(filaAviso(a));
    }
  }
  const mas = document.getElementById("mas");
  const resto = (dia.mirar_mas || 0) + juntos.length - avisos.length;
  mas.setAttribute("href", enlace("equipo"));
  mas.textContent = resto > 0 ? "Ver " + resto + (resto === 1 ? " aviso más" : " avisos más") : "Ver todas las comprobaciones";
}

function filasQueCaben(tbody, reservado) {
  if (window.innerWidth <= 900) return 12;
  const celda = parseFloat(getComputedStyle(tbody).getPropertyValue("--celda")) || 42;
  const bloque = tbody.closest("section");
  const paginas = bloque ? bloque.querySelector(".paginas") : null;
  const altoPaginas = paginas ? paginas.getBoundingClientRect().height : 0;
  const relleno = parseFloat(getComputedStyle(document.querySelector("main")).paddingBottom) || 18;
  const libre = window.innerHeight - tbody.getBoundingClientRect().top - altoPaginas - relleno - 14 - (reservado || 0);
  return Math.max(4, Math.floor(libre / celda));
}

function pintarPaginas(prefijo, vista, total, pagina, caben) {
  const ultima = Math.max(1, Math.ceil(total / caben));
  const inicio = (pagina - 1) * caben;
  const fin = Math.min(total, inicio + caben);
  document.getElementById(prefijo + "-rango").textContent = total ? (inicio + 1) + " a " + fin + " de " + total : "Ninguno";
  const antes = document.getElementById(prefijo + "-antes");
  const luego = document.getElementById(prefijo + "-despues");
  const url = leerURL();
  antes.disabled = pagina <= 1;
  luego.disabled = pagina >= ultima;
  antes.onclick = function () { location.hash = enlace(vista, {tipo: url.params.tipo, programa: url.params.programa, quien: url.params.quien, pag: pagina - 1}); };
  luego.onclick = function () { location.hash = enlace(vista, {tipo: url.params.tipo, programa: url.params.programa, quien: url.params.quien, pag: pagina + 1}); };
}

function boton(texto, pressed, extras) {
  const b = h("button", {type: "button", "aria-pressed": pressed ? "true" : "false"}, texto);
  b.addEventListener("click", function () { location.hash = enlace("frontera", extras); });
  return b;
}

/* Un botón que pregunta al modelo local lo que se ve en esa pantalla. */
function botonPregunta(texto, pregunta) {
  const b = h("button", {type: "button", class: "pregunta"}, texto);
  b.addEventListener("click", function () { abrirAyuda(pregunta); });
  return b;
}

/* --- «Es normal»: lo que ya conoces deja de avisar --- */
function describir(item) {
  if (item.tipo === "destino") return item.programa + " puede hablar con " + (/[.:]/.test(item.destino.replace(/ .*/, "")) ? "" : "cualquier servidor de ") + item.destino;
  if (item.tipo === "entrada") return item.programa + " puede recibir conexiones de Internet en el puerto " + item.puerto;
  if (item.tipo === "puerto") return item.programa + " puede tener abierto el puerto " + item.puerto;
  return "El puerto " + item.puerto + " puede estar apagado";
}

function botonNormal(items) {
  if (!items || !items.length) return null;
  const b = h("button", {type: "button", class: "normal"}, "Es normal");
  b.addEventListener("click", function () { confirmarNormal(items); });
  return b;
}

function listaMarcas(items) {
  return h("ul", {class: "marcas"}, ...items.map(function (i) { return h("li", null, h("span", null, describir(i))); }));
}

function confirmarNormal(items) {
  const cuerpo = h("div", null, h("p", null, "Atalaya lo dará por bueno y no volverá a avisarte de esto:"), listaMarcas(items.slice(0, 10)));
  if (items.length > 10) cuerpo.appendChild(h("p", null, "Y " + (items.length - 10) + " más."));
  abrirVentana("¿Esto es normal en tu equipo?", cuerpo, "Márcalo solo si lo reconoces. Podrás quitarlo en Vigilancia.",
    {texto: "Es normal", cerrar: "Cancelar", accion: function () { cambiarNormal("/api/normal", items); }});
}

async function cambiarNormal(ruta, items) {
  cerrarVentana();
  let r;
  try {
    r = await post(ruta, {items: items});
  } catch (error) {
    r = {reason: "Atalaya no responde."};
  }
  if (!r.ok) abrirVentana("No se pudo guardar", textoCuerpo([r.reason || "Inténtalo otra vez."]), "");
  await cargar(true);
}

function abrirNormales(pagina) {
  const todas = (vigilancia && vigilancia.normales) || [];
  const caben = 6;
  const ultima = Math.max(0, Math.ceil(todas.length / caben) - 1);
  const pag = Math.min(pagina || 0, ultima);
  const lista = h("ul", {class: "marcas"});
  for (const i of todas.slice(pag * caben, (pag + 1) * caben)) {
    const b = h("button", {type: "button", class: "normal"}, "Quitar");
    b.addEventListener("click", async function () { await cambiarNormal("/api/normal/quitar", [i]); });
    lista.appendChild(h("li", null, h("span", null, describir(i)), b));
  }
  if (document.getElementById("ventana").open) cerrarVentana();
  abrirVentana("Lo que has marcado como normal", todas.length ? lista : textoCuerpo(["Todavía nada."]),
    ultima ? "Página " + (pag + 1) + " de " + (ultima + 1) + "." : "",
    ultima ? {texto: "Ver más", cerrar: "Cerrar", accion: function () { abrirNormales(pag >= ultima ? 0 : pag + 1); }} : null);
}

/* Un aviso con su boton. El enlace y el boton van uno al lado del otro. */
function filaAviso(a) {
  return h("div", {class: "con-boton"},
    h("a", {class: "punto " + a.nivel, href: a.ir ? enlace(a.ir) : enlace("vigilancia")},
      triangulo(),
      h("span", null, h("b", null, a.que || ""), h("span", {title: a.por || ""}, a.por || ""))),
    a.normal ? h("span", {class: "suave"}, "Normal para ti") : botonNormal(a.items));
}

/* La etiqueta y el camino a AI NetWatch, que es quien cuenta el detalle de la IA. */
function etiquetaIA() {
  const a = h("a", {class: "ia", target: "_blank", rel: "noopener", title: "El detalle, en AI NetWatch"}, "IA en la nube");
  a.setAttribute("href", document.getElementById("netwatch").getAttribute("href"));
  return a;
}

/* --- Puertas abiertas --- */
let puertas = null;
let esperaPuertas = null;
const LLEGA = {internet: "Internet", red: "Tu red", tailscale: "Tu Tailscale", quiza: "No se sabe"};

async function cargarPuertas(forzar) {
  if (puertas && !forzar) pintarPuertas();
  let r;
  try {
    r = forzar ? await post("/api/puertas/mirar", {}) : await (await fetch("/api/puertas", {cache: "no-store"})).json();
  } catch (error) {
    avisoError("No se pudieron leer las puertas.");
    return;
  }
  puertas = r;
  avisoError("");
  if (leerURL().vista !== "puertas") return;
  pintarPuertas();
  clearTimeout(esperaPuertas);
  if (r.mirando) esperaPuertas = setTimeout(function () { if (leerURL().vista === "puertas") cargarPuertas(false); }, 2000);
}

function consejo(p) {
  const out = [];
  if (p.alcance.indexOf("internet") >= 0) out.push("Está publicada en Internet" + (p.sitio ? " como " + p.sitio : "") + ". Llega cualquiera: tiene que pedir clave o ser algo público a propósito.");
  if (p.alcance.indexOf("red") >= 0) out.push("Llega cualquier aparato conectado a tu Wi-Fi o a tu cable, también los de las visitas.");
  if (p.ipv6) out.push("Tu equipo tiene una dirección de Internet propia (IPv6). Si tu router no la protege, también se podría llegar desde Internet. Casi todos la protegen.");
  if (p.alcance.indexOf("tailscale") >= 0) out.push("Llegan los aparatos de tu cuenta de Tailscale, por un camino cifrado. El riesgo es que alguien use uno de esos aparatos: ten bloqueo en todos y quita los que no uses.");
  if (p.alcance.indexOf("quiza") >= 0) out.push("No se pudo leer el cortafuegos, así que no se sabe quién puede llegar.");
  if (p.clave === "No pide clave") out.push("Contesta sin pedir clave: quien llegue puede usarlo.");
  else if (p.clave) out.push(p.clave + ".");
  else out.push("Atalaya no sabe si pide clave.");
  if (p.reglas && p.reglas.length) out.push("La abre en el cortafuegos: " + p.reglas.slice(0, 3).map(function (r) { return "«" + r + "»"; }).join(", ") + ".");
  out.push(p.alcance.indexOf("internet") >= 0 ? "Para cerrarla, quita esa dirección del túnel."
    : "Para cerrarla, haz que el programa escuche solo en 127.0.0.1, o quita su permiso en el cortafuegos de Windows.");
  return out;
}

function abrirPuerta(p) {
  abrirVentana(p.programa + ", puerto " + p.puerto, textoCuerpo((p.que ? [p.que + "."] : []).concat(consejo(p))), "",
    {texto: "Preguntar al modelo", cerrar: "Cerrar", accion: function () {
      cerrarVentana();
      abrirAyuda("¿Para qué sirve la puerta " + p.puerto + " de " + p.programa + " y me conviene cerrarla?");
    }});
}

function pintarPuertas() {
  const r = puertas;
  const url = leerURL();
  const todas = r.puertas;
  const revisar = todas.filter(function (p) { return p.nivel; }).length;
  const titulo = document.getElementById("pu-titulo");
  titulo.className = r.error ? "aviso" : "";
  titulo.textContent = r.error ? "No se pudieron mirar las puertas" : !r.ts ? "Mirando las puertas" :
    todas.length === 0 ? "Nadie de fuera puede llegar a este equipo" : plural(todas.length, "puerta") + (revisar ? ", " + revisar + " por revisar" : ", ninguna por revisar");
  document.getElementById("pu-frase").textContent = r.error ? "Motivo: " + r.error + "." : !r.ts ? "Tarda menos de medio minuto." :
    "Programas a los que otro aparato puede llegar." + (r.cerradas ? " Otras " + r.cerradas + " están abiertas, pero el cortafuegos las tapa o son internas." : "");
  const boton_ = document.getElementById("pu-mirar");
  boton_.disabled = r.mirando;
  boton_.textContent = r.mirando ? "Mirando" : "Mirar otra vez";

  const filtros = document.getElementById("pu-filtros");
  limpiar(filtros);
  const poner = function (texto, quien) {
    const b = h("button", {type: "button", "aria-pressed": (url.params.quien || "") === quien ? "true" : "false"}, texto);
    b.addEventListener("click", function () { location.hash = enlace("puertas", {quien: quien}); });
    filtros.appendChild(b);
  };
  poner("Todas (" + todas.length + ")", "");
  for (const q of ["internet", "red", "tailscale", "quiza"]) {
    const n = todas.filter(function (p) { return p.alcance.indexOf(q) >= 0; }).length;
    if (n || q === "internet") poner(LLEGA[q] + " (" + n + ")", q);
  }
  const filas = todas.filter(function (p) { return !url.params.quien || p.alcance.indexOf(url.params.quien) >= 0; });
  // El pie de la red va debajo de la tabla: se rellena antes de contar las filas que caben.
  const ts = r.tailscale;
  const partes = [];
  if (ts) partes.push("Tailscale: " + plural(ts.aparatos, "aparato") + " además de este, " + (ts.ajenos ? ts.ajenos + " de otra persona." : "todos tuyos.") +
    (ts.viejos.length ? " Sin conectarse hace más de 90 días: " + ts.viejos.slice(0, 4).join(", ") + (ts.viejos.length > 4 ? " y " + (ts.viejos.length - 4) + " más" : "") + ". Si no los usas, quítalos." : ""));
  for (const w of r.redes) if (w.publica) partes.push(w.nombre + ": Windows la trata como red pública y bloquea lo que no tenga permiso.");
  if (r.ts) partes.push("Mirado a las " + horaDe(r.ts) + ".");
  const pie = document.getElementById("pu-red");
  pie.textContent = partes.join(" ");
  const cuerpo = document.getElementById("pu-filas");
  limpiar(cuerpo);
  const caben = filasQueCaben(cuerpo, pie.getBoundingClientRect().height + 8);
  const pagina = Math.min(Math.max(1, Math.ceil(filas.length / caben)), Math.max(1, parseInt(url.params.pag || "1", 10) || 1));
  for (const p of filas.slice((pagina - 1) * caben, pagina * caben)) {
    const b = h("button", {type: "button", class: "pregunta"}, p.programa);
    b.addEventListener("click", function () { abrirPuerta(p); });
    cuerpo.appendChild(h("tr", null, h("th", {scope: "row", title: p.programa}, b), h("td", {class: "num"}, String(p.puerto)),
      h("td", {class: "sep ancho", title: p.sitio || p.que}, p.sitio && p.alcance[0] === "internet" ? p.sitio : p.que || "–"),
      h("td", {class: p.nivel ? "aviso" : ""}, p.alcance.map(function (a) { return LLEGA[a]; }).join(" y ").replace(" y Tu", " y tu")),
      h("td", {class: "ancho" + (p.nivel && p.clave === "No pide clave" ? " aviso" : "")}, p.clave || "Sin comprobar"),
      h("td", {class: "ancho"}, p.normal ? h("span", {class: "suave"}, "Normal para ti") : botonNormal(p.item ? [p.item] : []))));
  }
  if (!filas.length) cuerpo.appendChild(h("tr", null, h("td", {colspan: "6"}, r.ts ? "Ninguna." : "Todavía nada.")));
  pintarPaginas("pu", "puertas", filas.length, pagina, caben);
}

/* --- Copia de seguridad --- */
function haceCuanto(ts) {
  const dias = Math.floor((Date.now() / 1000 - ts) / 86400);
  return dias < 1 ? "hace menos de un día" : dias === 1 ? "hace 1 día" : "hace " + dias + " días";
}

function pintarBotonCopia() {
  const c = datos.copia || {};
  const b = document.getElementById("copia");
  b.textContent = "Copia de seguridad" + (c.ultima && !c.vieja ? "" : c.destino ? ": pendiente" : ": sin configurar");
  b.className = c.ultima && !c.vieja && !c.error ? "" : "falta";
}

function abrirCopia() {
  const c = datos.copia || {};
  const campo = h("input", {id: "co-destino", type: "text", autocomplete: "off", spellcheck: "false"});
  campo.value = c.destino || "";
  const guardar = h("button", {type: "button"}, "Cambiar");
  guardar.addEventListener("click", async function () { await pedirCopia("/api/copia", {destino: campo.value}, "Carpeta guardada"); });
  const cuerpo = h("div", null,
    h("p", null, !c.ultima ? "Todavía no hay ninguna copia." : "La última es de " + haceCuanto(c.ultima) + " y ocupa " + tamano(c.bytes) + "." +
      (c.cuantas ? " Hay " + plural(c.cuantas, "copia") + " guardada" + (c.cuantas === 1 ? "." : "s.") : "")),
    c.destino && !c.conectado ? h("p", {class: "aviso"}, "El disco no está conectado. Conéctalo para seguir copiando.") : null,
    c.error ? h("p", {class: "aviso"}, "La última vez falló: " + c.error + ".") : null,
    h("label", {for: "co-destino"}, "Carpeta donde se guarda"), h("div", {class: "campo"}, campo, guardar));
  abrirVentana("Copia de seguridad", cuerpo, "Una al día, sola, si el disco está conectado. No va cifrada: contiene con quién habla tu equipo.",
    c.destino && c.conectado ? {texto: "Copiar ahora", cerrar: "Cerrar", accion: function () { pedirCopia("/api/copia/ahora", {}, "Copia hecha y comprobada"); }} : null);
}

async function pedirCopia(ruta, cuerpo, bien) {
  cerrarVentana();
  let r;
  try {
    r = await post(ruta, cuerpo);
  } catch (error) {
    r = {reason: "Atalaya no responde."};
  }
  await cargar(true);
  if (!r.ok) return abrirVentana("No se pudo", textoCuerpo([r.reason || "Inténtalo otra vez."]), "");
  abrirVentana(bien, textoCuerpo([r.fichero && r.cuantos ? r.fichero + ", " + tamano(r.bytes) + ", " + r.cuantos + " ficheros." : "Las copias irán a " + r.destino + "."]), "");
}

/* --- Vigilancia continua --- */
let vigilancia = null;
let pidiendoFecha = null;

function horaDe(ts) {
  const d = new Date(ts * 1000);
  return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
}

function duracion(segundos) {
  const minutos = Math.round(segundos / 60);
  if (minutos < 1) return "menos de 1 min";
  if (minutos < 60) return minutos + " min";
  return Math.floor(minutos / 60) + " h" + (minutos % 60 ? " " + (minutos % 60) + " min" : "");
}

async function cargarVigilancia() {
  const f = leerURL().params.fecha || "";
  if (vigilancia && (vigilancia.pedida === f)) pintarVigilancia();
  pidiendoFecha = f;
  let r;
  try {
    const respuesta = await fetch("/api/vigilancia" + (f ? "?fecha=" + encodeURIComponent(f) : ""), {cache: "no-store"});
    if (!respuesta.ok) throw new Error("respuesta " + respuesta.status);
    r = await respuesta.json();
  } catch (error) {
    avisoError("No se pudo leer la vigilancia.");
    return;
  }
  if (pidiendoFecha !== f || leerURL().vista !== "vigilancia") return;
  vigilancia = r;
  vigilancia.pedida = f;
  avisoError("");
  pintarVigilancia();
}

function irVigilancia(extras) {
  location.hash = enlace("vigilancia", Object.assign({fecha: leerURL().params.fecha}, extras));
}

function pintarVigilancia() {
  const v = vigilancia;
  const url = leerURL();
  const hoy = v.dia === v.hoy;
  const pendientes = v.avisos.filter(function (a) { return !a.normal; });
  const titulo = document.getElementById("vi-titulo");
  const cuantos = pendientes.length === 1 ? "1 aviso" : pendientes.length + " avisos";
  titulo.textContent = hoy
    ? (v.vivo ? (pendientes.length ? "Vigilando. " + cuantos + " hoy" : "Vigilando. Todo tranquilo") : "La vigilancia está parada")
    : fecha(v.dia) + (pendientes.length ? ": " + cuantos : ": sin avisos");
  titulo.className = hoy && !v.vivo ? "aviso" : "";
  document.getElementById("vi-frase").textContent = v.error && hoy
    ? "Algo falla al mirar: " + v.error + "."
    : v.segundos ? (hoy ? "Hoy lleva " : "Vigiló ") + duracion(v.segundos) + (hoy ? " mirando" : "") + " qué programa habla con quién, cada 5 segundos. No graba el contenido."
                 : "No hay datos de este día.";

  const indice = v.dias.indexOf(v.dia);
  const previo = indice < 0 ? v.dias.find(function (d) { return d < v.dia; }) : v.dias[indice + 1];
  const siguiente = indice > 0 ? v.dias[indice - 1] : "";
  const antes = document.getElementById("vi-antes");
  const despues = document.getElementById("vi-despues");
  antes.disabled = !previo;
  despues.disabled = !siguiente;
  antes.onclick = function () { location.hash = enlace("vigilancia", {fecha: previo}); };
  despues.onclick = function () { location.hash = enlace("vigilancia", {fecha: siguiente === v.hoy ? "" : siguiente}); };

  pintarHoras(v);
  pintarTablaVigilancia(v, url);

  document.getElementById("vi-avisos-titulo").textContent = pendientes.length ? "Avisos (" + pendientes.length + ")" : "Avisos";
  const zona = document.getElementById("vi-avisos");
  limpiar(zona);
  const orden = pendientes.concat(v.avisos.filter(function (a) { return a.normal; }));
  if (!orden.length) zona.appendChild(h("p", {class: "nada"}, v.segundos ? "Nada serio. Nadie ha entrado desde Internet." : "Sin datos de este día."));
  for (const a of orden.slice(0, 3)) {
    const fila = filaAviso({que: a.que + ", " + horaDe(a.ts), por: a.por, nivel: a.nivel, normal: a.normal, items: a.item ? [a.item] : []});
    fila.querySelector("a").setAttribute("href", a.tipo === "captura" ? "#/historial" : a.tipo === "puerta" ? "#/puertas" : enlace("vigilancia", {fecha: url.params.fecha, programa: a.item ? a.item.programa : ""}));
    zona.appendChild(fila);
  }
  if (orden.length > 3) zona.appendChild(h("p", {class: "suave"}, "Y " + (orden.length - 3) + " más. Aparecen aquí al marcar estos."));

  document.getElementById("vi-ventanas").checked = !!v.ajustes.avisos;
  document.getElementById("vi-arranque").checked = !!v.arranque;
  document.getElementById("vi-cuando").textContent = v.arranque ? "Vigila siempre que el PC esté encendido."
    : "Ahora vigila desde que abres Atalaya hasta que apagas el PC, aunque cierres el navegador.";
  document.getElementById("vi-normales").textContent = "Marcado como normal (" + v.normales.length + ")";
}

function pintarHoras(v) {
  const zona = document.getElementById("vi-horas");
  limpiar(zona);
  const tope = Math.max(1, ...v.horas.map(function (x) { return x.contactos; }));
  let vigiladas = 0;
  for (const x of v.horas) {
    if (x.vigilada > 0) vigiladas += 1;
    const barra = document.createElementNS(SVG_NS, "svg");
    barra.setAttribute("viewBox", "0 0 10 100");
    barra.setAttribute("preserveAspectRatio", "none");
    barra.setAttribute("aria-hidden", "true");
    const r = document.createElementNS(SVG_NS, "rect");
    const alto = x.contactos ? Math.max(5, 100 * x.contactos / tope) : 0;
    r.setAttribute("width", "10");
    r.setAttribute("height", String(alto));
    r.setAttribute("y", String(100 - alto));
    barra.appendChild(r);
    const texto = x.hora + ":00. " + (x.vigilada > 0 ? x.contactos + " conexiones distintas" + (x.avisos ? ", " + x.avisos + (x.avisos === 1 ? " aviso" : " avisos") : "") : x.futura ? "Aún no ha llegado" : "Sin vigilar");
    zona.appendChild(h("div", {class: "hora" + (x.vigilada > 0 || x.futura ? "" : " sin") + (x.avisos ? " marcada" : ""), title: texto}, barra, h("span", null, String(x.hora))));
  }
  zona.setAttribute("aria-label", vigiladas + " de 24 horas vigiladas. La hora con más actividad tuvo " + tope + " conexiones distintas.");
  document.getElementById("vi-pie").textContent = "Con cuántos sitios distintos se habló cada hora. Rayado: Atalaya no estaba encendida.";
}

function pintarTablaVigilancia(v, url) {
  const programa = url.params.programa || "";
  const elegido = programa && v.programas.find(function (p) { return p.programa.toLowerCase() === programa.toLowerCase(); });
  const volver = document.getElementById("vi-volver");
  volver.hidden = !elegido;
  volver.setAttribute("href", enlace("vigilancia", {fecha: url.params.fecha}));
  document.getElementById("vi-que").textContent = elegido ? "Con quién habló " + elegido.programa : "Programas que hablaron con Internet";
  const cabeza = document.getElementById("vi-cabeza");
  limpiar(cabeza);
  const col = function (texto, clase) { return h("th", {scope: "col", class: clase}, texto); };
  cabeza.appendChild(elegido
    ? h("tr", null, col("Destino", ""), col("Desde", "a12 num"), col("Hasta", "a12 num"), col("Conectado", "a22 num"))
    : h("tr", null, col("Programa", ""), col("Destinos", "a18 num"), col("Desde", "a12 num"), col("Hasta", "a12 num")));
  const filas = elegido ? elegido.destinos : v.programas;
  const cuerpo = document.getElementById("vi-filas");
  limpiar(cuerpo);
  const caben = filasQueCaben(cuerpo);
  const ultima = Math.max(1, Math.ceil(filas.length / caben));
  const pagina = Math.min(ultima, Math.max(1, parseInt(url.params.pag || "1", 10) || 1));
  for (const f of filas.slice((pagina - 1) * caben, pagina * caben)) {
    if (elegido) {
      cuerpo.appendChild(h("tr", null,
        h("th", {scope: "row", title: f.destino + " (" + f.ip + ", puerto " + f.puerto + ")"},
          botonPregunta(f.destino, "¿Qué es " + f.destino + " y por qué habla " + elegido.programa + " con él?"),
          f.ia ? etiquetaIA() : null, f.sentido === "entra" ? h("small", {class: "alarma"}, "Entra") : null),
        h("td", {class: "num"}, horaDe(f.primera)), h("td", {class: "num"}, horaDe(f.ultima)), h("td", {class: "num"}, duracion(f.segundos))));
    } else {
      cuerpo.appendChild(h("tr", null,
        h("th", {scope: "row"}, h("a", {href: enlace("vigilancia", {fecha: url.params.fecha, programa: f.programa})}, f.programa),
          f.nuevo ? h("small", null, "Nuevo") : null),
        h("td", {class: "num"}, String(f.destinos.length)), h("td", {class: "num"}, horaDe(f.primera)), h("td", {class: "num"}, horaDe(f.ultima))));
    }
  }
  if (!filas.length) cuerpo.appendChild(h("tr", null, h("td", {colspan: "4"}, "Todavía nada.")));
  const inicio = (pagina - 1) * caben;
  document.getElementById("vi-rango").textContent = filas.length ? (inicio + 1) + " a " + Math.min(filas.length, inicio + caben) + " de " + filas.length : "Ninguno";
  const antes = document.getElementById("vi-pag-antes");
  const luego = document.getElementById("vi-pag-despues");
  antes.disabled = pagina <= 1;
  luego.disabled = pagina >= ultima;
  antes.onclick = function () { irVigilancia({programa: programa, pag: pagina - 1}); };
  luego.onclick = function () { irVigilancia({programa: programa, pag: pagina + 1}); };
}

async function ajustarVigilancia(cambio) {
  let r;
  try {
    r = await post("/api/vigilancia/ajustes", cambio);
  } catch (error) {
    r = {reason: "Atalaya no responde."};
  }
  if (!r.ok) abrirVentana("No se pudo guardar", textoCuerpo([r.reason || "Inténtalo otra vez."]), "");
  cargarVigilancia();
}

async function probarAviso() {
  const b = document.getElementById("vi-probar");
  b.disabled = true;
  let r;
  try {
    r = await post("/api/vigilancia/probar", {});
  } catch (error) {
    r = {reason: "Atalaya no responde."};
  }
  b.disabled = false;
  if (!r.ok) abrirVentana("No se pudo avisar", textoCuerpo([r.reason || "Inténtalo otra vez."]), "");
}

function filaDestino(d) {
  const clase = d.tipo === "Sin explicar" ? "aviso" : (d.tipo === "Fuga" || d.tipo === "Entrada") ? "alarma" : "";
  return h("tr", null,
    h("th", {scope: "row", title: d.destino + " (" + d.ip + ", puerto " + d.puerto + ")"},
      botonPregunta(d.destino, "¿Qué es " + d.destino + " y por qué habla mi equipo con él?")),
    h("td", null, d.programa || ""),
    h("td", {class: "ancho" + (clase ? " " + clase : "")}, d.tipo, d.ia ? etiquetaIA() : null, d.item && !d.normal ? botonNormal([d.item]) : null),
    h("td", {class: "num"}, tamano(d.sale)),
    h("td", {class: "num"}, tamano(d.entra)));
}

function pintarFrontera() {
  const url = leerURL();
  const dia = datos.dia;
  const todos = dia.destinos || [];
  const cabecera = "Captura del " + fecha(dia.fecha) + (dia.manual ? ", prueba" : "");
  const tipos = [];
  const cuenta = {};
  for (const d of todos) {
    if (!(d.tipo in cuenta)) { cuenta[d.tipo] = 0; tipos.push(d.tipo); }
    cuenta[d.tipo] += 1;
  }
  document.getElementById("fr-resumen").textContent = todos.length
    ? cabecera + ". " + todos.length + " destinos: " + tipos.map(function (t) { return cuenta[t] + " de " + t.toLowerCase(); }).join(", ") + "."
    : cabecera + ". No hay datos de Internet de este día.";

  const filtros = document.getElementById("fr-filtros");
  limpiar(filtros);
  filtros.appendChild(boton("Todos", !url.params.tipo && !url.params.programa, {tipo: "", programa: ""}));
  for (const t of tipos) filtros.appendChild(boton(t, url.params.tipo === t, {tipo: t, programa: url.params.programa || ""}));
  if (url.params.programa) filtros.appendChild(boton("Programa: " + url.params.programa, true, {tipo: url.params.tipo || "", programa: ""}));

  const elegidos = todos.filter(function (d) {
    return (!url.params.tipo || d.tipo === url.params.tipo) && (!url.params.programa || d.programa === url.params.programa);
  });
  const cuerpo = document.getElementById("fr-filas");
  limpiar(cuerpo);
  const caben = filasQueCaben(cuerpo);
  const pag = Math.max(1, parseInt(url.params.pag || "1", 10) || 1);
  const ultima = Math.max(1, Math.ceil(elegidos.length / caben));
  const pagina = Math.min(pag, ultima);
  for (const d of elegidos.slice((pagina - 1) * caben, pagina * caben)) cuerpo.appendChild(filaDestino(d));
  pintarPaginas("fr", "frontera", elegidos.length, pagina, caben);
}

function filaTabla(celdas) {
  const tr = h("tr", null);
  for (let i = 0; i < celdas.length; i++) {
    if (i === 0) tr.appendChild(h("th", {scope: "row"}, String(celdas[0][0])));
    else tr.appendChild(h("td", {class: celdas[i][1] || ""}, String(celdas[i][0])));
  }
  return tr;
}

function tablaVacia(cuerpo) {
  limpiar(cuerpo);
  cuerpo.appendChild(h("tr", null, h("td", {colspan: "4"}, "Nada en esta captura.")));
}

function pintarEquipo() {
  const dia = datos.dia;
  const checks = document.getElementById("checks");
  limpiar(checks);
  for (const c of dia.comprobaciones || []) {
    const clase = c.estado === "Revisar" ? "aviso" : c.estado === "Alarma" ? "alarma" : "";
    checks.appendChild(h("div", {class: "check"},
      botonPregunta(c.nombre || "", "¿Qué significa «" + (c.nombre || "") + "» en mi caso y qué hago?"),
      h("strong", {class: clase}, c.estado || ""),
      h("span", {title: c.por || ""}, c.por || "")));
  }
  const puertos = document.getElementById("puertos");
  if (!(dia.puertos || []).length) tablaVacia(puertos);
  else {
    limpiar(puertos);
    for (const p of dia.puertos) puertos.appendChild(filaTabla([[p.puerto, ""], [p.servicio, ""], [p.intentos, "num"], [p.rechazos, "num"]]));
  }
  const servicios = document.getElementById("servicios");
  if (!(dia.servicios || []).length) tablaVacia(servicios);
  else {
    limpiar(servicios);
    for (const s of dia.servicios) servicios.appendChild(filaTabla([[s.puerto, ""], [s.servicio, ""], [s.conexiones, "num"], [tamano(s.servido), "num"]]));
  }
}

function pintarHistorial() {
  const url = leerURL();
  const dias = datos.dias || [];
  recortarElegidas();
  let antigua = null;
  for (const x of dias) if (!antigua || x.fecha < antigua) antigua = x.fecha;
  const peso = Number(datos.disco_mb) || 0;
  document.getElementById("hi-resumen").textContent = dias.length
    ? dias.length + (dias.length === 1 ? " captura guardada" : " capturas guardadas") + " desde el " + fecha(antigua) + ". Ocupan " + (peso >= 1 ? dec(peso, 1) + " MB" : "menos de 1 MB") + "."
    : "No hay capturas guardadas.";

  const papelera = document.getElementById("papelera");
  const guardadas = (datos.papelera || {dirs: []}).dirs.length;
  if (guardadas) {
    papelera.textContent = "Papelera (" + guardadas + ")";
    papelera.hidden = false;
  } else {
    papelera.hidden = true;
  }
  actualizarElegir(dias);
  actualizarBorrar();
  pintarBotonCopia();

  const cuerpo = document.getElementById("hi-filas");
  limpiar(cuerpo);
  const caben = filasQueCaben(cuerpo);
  const pag = Math.max(1, parseInt(url.params.pag || "1", 10) || 1);
  const ultima = Math.max(1, Math.ceil(dias.length / caben));
  const pagina = Math.min(pag, ultima);
  visibles = dias.slice((pagina - 1) * caben, pagina * caben).map(function (x) { return x.dir; });
  document.getElementById("hi-todas").checked = visibles.length > 0 &&
    visibles.every(function (d) { return elegidas.has(d); });
  for (const x of dias.slice((pagina - 1) * caben, pagina * caben)) {
    const caja = h("input", {type: "checkbox",
      "aria-label": "Elegir la captura del " + fecha(x.fecha) + (x.manual ? ", prueba" : "")});
    caja.checked = elegidas.has(x.dir);
    caja.addEventListener("change", function () {
      if (caja.checked) elegidas.add(x.dir);
      else elegidas.delete(x.dir);
      actualizarElegir(dias);
      actualizarBorrar();
      document.getElementById("hi-todas").checked = visibles.length > 0 &&
        visibles.every(function (d) { return elegidas.has(d); });
    });
    const tr = h("tr", null,
      h("td", null, caja),
      h("th", {scope: "row"}, h("a", {href: "#/hoy?dia=" + encodeURIComponent(x.dir)}, fecha(x.fecha) + (x.manual ? ", prueba" : ""))));
    tr.appendChild(h("td", {class: "ancho"}, entero(x.ventana_s) + " s"));
    tr.appendChild(h("td", {class: "num"}, x.rechazos_min === null || x.rechazos_min === undefined ? "–" : dec(x.rechazos_min, 1)));
    tr.appendChild(h("td", {class: "sep" + (x.internet !== "ok" ? " aviso" : "")}, x.internet === "ok" ? x.destinos + " destinos" : "Sin datos"));
    const enlaces = h("td", null);
    if (x.pdf) enlaces.appendChild(h("a", {href: "/download/" + x.dir + "/" + x.pdf, download: x.pdf}, "PDF"));
    if (x.md) enlaces.appendChild(h("a", {href: "/download/" + x.dir + "/" + x.md, download: x.md}, "Texto"));
    tr.appendChild(enlaces);
    cuerpo.appendChild(tr);
  }
  pintarPaginas("hi", "historial", dias.length, pagina, caben);
}

const SUGERIDAS = {
  puertas: ["¿Cuáles debería cerrar primero?", "¿Es seguro lo que tengo en Tailscale?"],
  vigilancia: ["¿Hay algo raro hoy?", "Explícame estos avisos"],
  hoy: ["Explícame esta captura", "¿Qué debería hacer primero?"],
  frontera: ["¿Hay algo raro en estos destinos?", "¿Qué programa envía más y por qué?"],
  equipo: ["Explícame estas comprobaciones", "¿Cuál arreglo primero y cómo?"],
  historial: ["¿Cómo han ido estos días?", "¿Qué capturas puedo borrar sin perder nada?"]
};
const NOMBRES = {hoy: "Hoy", vigilancia: "Vigilancia", puertas: "Puertas", frontera: "Frontera", equipo: "Equipo", historial: "Historial"};
let turno = 0;        // cada pregunta nueva sube el turno: una respuesta vieja se ignora
function abrirAyuda(pregunta) {
  const dialogo = document.getElementById("ayuda");
  const vista = leerURL().vista;
  document.getElementById("ay-titulo").textContent = "Ayuda: " + (NOMBRES[vista] || "Hoy");
  for (const dl of document.querySelectorAll("#ayuda dl")) {
    if (dl.getAttribute("data-ayuda") === vista) dl.removeAttribute("hidden");
    else dl.setAttribute("hidden", "true");
  }
  const sugeridas = document.getElementById("ay-sugeridas");
  limpiar(sugeridas);
  for (const s of SUGERIDAS[vista] || []) {
    const b = h("button", {type: "button"}, s);
    b.addEventListener("click", function () { preguntar(s); });
    sugeridas.appendChild(b);
  }
  if (!dialogo.open) {
    limpiar(document.getElementById("ay-respuesta"));
    document.getElementById("ay-pie").textContent = "";
    document.getElementById("ay-pregunta").value = "";
    document.getElementById("ay-enviar").disabled = false;
    dialogo.showModal();
  }
  if (pregunta) preguntar(pregunta);
}

async function preguntar(texto) {
  const p = String(texto || "").trim().slice(0, 300);
  if (!p) return;
  const respuesta = document.getElementById("ay-respuesta");
  const pie = document.getElementById("ay-pie");
  const enviar = document.getElementById("ay-enviar");
  turno += 1;
  const mio = turno;
  limpiar(respuesta);
  respuesta.appendChild(h("b", null, p));
  pie.textContent = "El modelo está pensando. Suele tardar unos 15 segundos.";
  enviar.disabled = true;
  respuesta.scrollIntoView({block: "start"});
  let r;
  try {
    r = await post("/api/explicar", {
      vista: leerURL().vista,
      dia: datos && datos.dia ? datos.dia.dir : "",
      fecha: leerURL().params.fecha || "",
      pregunta: p
    });
  } catch (error) {
    if (turno === mio) {
      respuesta.appendChild(document.createTextNode("Atalaya no responde."));
      pie.textContent = "";
      enviar.disabled = false;
    }
    return;
  }
  if (turno !== mio || !document.getElementById("ayuda").open) return;
  if (r && r.ok) {
    respuesta.appendChild(document.createTextNode(r.texto || ""));
    pie.textContent = r.modelo
      ? "Lo escribe " + r.modelo + " en tu equipo y puede equivocarse. Tardó " + dec(r.segundos || 0, 1) + " s."
      : "Lo calcula Atalaya con tus capturas, sin preguntar al modelo.";
  } else {
    respuesta.appendChild(document.createTextNode((r && r.reason) || "No se pudo preguntar."));
    pie.textContent = "";
  }
  enviar.disabled = false;
  respuesta.scrollIntoView({block: "start"});
}

function cerrarAyuda() {
  document.getElementById("ayuda").close();
}

/* Las capturas elegidas para borrar sobreviven a la pagina y al refresco. */
const elegidas = new Set();
let visibles = [];

function recortarElegidas() {
  const validos = {};
  for (const x of (datos && datos.dias) || []) validos[x.dir] = true;
  for (const d of Array.from(elegidas)) if (!validos[d]) elegidas.delete(d);
}

function actualizarBorrar() {
  const b = document.getElementById("borrar");
  b.textContent = elegidas.size ? "Borrar " + elegidas.size : "Borrar";
  b.disabled = elegidas.size === 0;
}

function botonGrupo(texto, grupo) {
  const b = h("button", {type: "button"}, texto);
  b.setAttribute("aria-pressed", grupo.length && grupo.every(function (x) { return elegidas.has(x.dir); }) ? "true" : "false");
  if (!grupo.length) b.disabled = true;
  b.addEventListener("click", function () {
    const ya = grupo.every(function (x) { return elegidas.has(x.dir); });
    for (const x of grupo) {
      if (ya) elegidas.delete(x.dir);
      else elegidas.add(x.dir);
    }
    pintarHistorial();
  });
  return b;
}

function actualizarElegir(dias) {
  const zona = document.getElementById("hi-elegir");
  limpiar(zona);
  zona.appendChild(botonGrupo("Pruebas (" + dias.filter(function (x) { return x.manual; }).length + ")",
    dias.filter(function (x) { return x.manual; })));
  zona.appendChild(botonGrupo("Sin datos de Internet (" + dias.filter(function (x) { return x.internet !== "ok"; }).length + ")",
    dias.filter(function (x) { return x.internet !== "ok"; })));
}

function abrirVentana(titulo, cuerpo, pie, aceptar) {
  const dialogo = document.getElementById("ventana");
  document.getElementById("ven-titulo").textContent = titulo;
  const zona = document.getElementById("ven-cuerpo");
  limpiar(zona);
  if (cuerpo) zona.appendChild(cuerpo);
  document.getElementById("ven-pie").textContent = pie || "";
  const botonAceptar = document.getElementById("ven-aceptar");
  if (aceptar) {
    botonAceptar.textContent = aceptar.texto || "Aceptar";
    botonAceptar.onclick = aceptar.accion;
    botonAceptar.hidden = false;
  } else {
    botonAceptar.hidden = true;
  }
  document.getElementById("ven-cerrar").textContent = (aceptar && aceptar.cerrar) ? aceptar.cerrar : (aceptar ? "Cancelar" : "Cerrar");
  dialogo.showModal();
}

function cerrarVentana() {
  document.getElementById("ventana").close();
}

async function post(ruta, cuerpo) {
  const r = await fetch(ruta, {method: "POST", headers: {"Content-Type": "application/json"},
                               body: JSON.stringify(cuerpo || {})});
  return r.json();
}

function textoCuerpo(parrafos) {
  const div = h("div", null);
  for (const p of parrafos) div.appendChild(h("p", null, p));
  return div;
}

function pesoElegido(dias) {
  let total = 0;
  for (const x of dias) if (elegidas.has(x.dir)) total += Number(x.bytes) || 0;
  return total;
}

function plural(n, cosa) {
  return n + (n === 1 ? " " + cosa : " " + cosa + "s");
}

function confirmarBorrar() {
  const dirs = Array.from(elegidas);
  if (!dirs.length) return;
  const dias = datos.dias || [];
  const parrafos = ["Pasan a la papelera y dejan de salir en el panel. Ocupan " + tamano(pesoElegido(dias)) +
                    ". Puedes recuperarlas cuando quieras."];
  const diarias = dias.filter(function (x) { return !x.manual; });
  const aDiarias = dirs.filter(function (d) { return /^\d{4}-\d{2}-\d{2}$/.test(d); });
  const quedan = diarias.length - aDiarias.length;
  if (aDiarias.length && quedan < 7) {
    parrafos.push((quedan === 1 ? "Quedaría 1 captura diaria. Atalaya la usa para saber qué es normal en tu equipo: "
                                 : "Quedarían " + quedan + " capturas diarias. Atalaya las usa para saber qué es normal en tu equipo: ") +
                  "con pocas, los avisos serán menos fiables unos días.");
  }
  abrirVentana("¿Borrar " + plural(dirs.length, "captura") + "?", textoCuerpo(parrafos), "",
    {texto: "Borrar", cerrar: "Cancelar", accion: ejecutarBorrar});
}

async function ejecutarBorrar() {
  const dirs = Array.from(elegidas);
  cerrarVentana();
  let r;
  try {
    r = await post("/api/borrar", {dirs: dirs});
  } catch (error) {
    abrirVentana("No se pudo borrar", textoCuerpo(["Atalaya no responde."]), "");
    return;
  }
  elegidas.clear();
  await cargar(true);
  if (!r || !r.hechas) {
    abrirVentana("No se pudo borrar", textoCuerpo([(r && r.reason) || "No se pudo mover ninguna captura."]), "");
    return;
  }
  const cuerpo = h("div", null);
  cuerpo.appendChild(h("p", null, r.hechas.length === dirs.length
    ? "Ya no salen en el panel."
    : "No se pudieron mover " + (dirs.length - r.hechas.length) + ". " + (r.reason || "")));
  abrirVentana(plural(r.hechas.length, "captura") + " en la papelera", cuerpo, "",
    {texto: "Deshacer", cerrar: "Cerrar", accion: function () { deshacer(r.hechas); }});
}

async function deshacer(dirs) {
  cerrarVentana();
  try {
    await post("/api/recuperar", {dirs: dirs});
  } catch (error) {
    abrirVentana("No se pudo recuperar", textoCuerpo(["Atalaya no responde."]), "");
  }
  await cargar(true);
}

async function recuperarTodas() {
  const dirs = ((datos && datos.papelera) || {dirs: []}).dirs.slice();
  cerrarVentana();
  if (dirs.length) {
    try {
      await post("/api/recuperar", {dirs: dirs});
    } catch (error) {
      abrirVentana("No se pudo recuperar", textoCuerpo(["Atalaya no responde."]), "");
    }
  }
  await cargar(true);
}

async function vaciarPapelera() {
  cerrarVentana();
  try {
    await post("/api/vaciar", {});
  } catch (error) {
    abrirVentana("No se pudo vaciar", textoCuerpo(["Atalaya no responde."]), "");
  }
  await cargar(true);
}

function abrirPapelera() {
  const papelera = (datos && datos.papelera) || {dirs: [], bytes: 0};
  const n = papelera.dirs.length;
  if (!n) return;
  const cuerpo = h("div", null);
  cuerpo.appendChild(h("p", null, plural(n, "captura") + " esperando. Ocupan " + tamano(papelera.bytes) + "."));
  cuerpo.appendChild(h("p", null, papelera.dirs.map(function (d) { return fecha(String(d).slice(0, 10)); }).join(", ")));
  const vaciar = h("button", {type: "button"}, "Vaciar para siempre");
  vaciar.addEventListener("click", function () {
    abrirVentana("¿Vaciar la papelera?", textoCuerpo(["Se borran " + plural(n, "captura") + " del disco, con sus informes. No se pueden recuperar."]), "",
      {texto: "Vaciar para siempre", cerrar: "Cancelar", accion: vaciarPapelera});
  });
  cuerpo.appendChild(vaciar);
  abrirVentana("Papelera (" + n + ")", cuerpo, "",
    {texto: "Recuperar todas", cerrar: "Cerrar", accion: recuperarTodas});
}

async function capturar() {
  const botonCaptura = document.getElementById("capturar");
  botonCaptura.disabled = true;
  let respuesta;
  try {
    respuesta = await post("/api/run", {});
  } catch (error) {
    abrirVentana("No se pudo capturar", textoCuerpo(["Atalaya no responde. Ábrela otra vez desde el acceso directo del escritorio."]), "");
    botonCaptura.disabled = false;
    return;
  }
  if (!respuesta.started) {
    abrirVentana("No se pudo capturar", textoCuerpo([respuesta.reason || "No arranco la pasada."]), "");
  }
  await cargar(true);
}

document.getElementById("capturar").addEventListener("click", capturar);
document.getElementById("preguntar").addEventListener("click", function () { abrirAyuda(""); });
document.getElementById("netwatch").href = location.protocol + "//127.0.0.1:8790/";
document.getElementById("netwatch").addEventListener("click", function (evento) {
  if (!evento.currentTarget.classList.contains("apagado")) return;   // encendida: que abra su pestaña
  evento.preventDefault();
  abrirVentana("AI NetWatch está apagado", textoCuerpo(["Es la herramienta que vigila las salidas a la IA en la nube.",
    "Arráncala como siempre y vuelve a pulsar. Atalaya funciona igual sin ella."]), "");
});
document.getElementById("ay-cerrar").addEventListener("click", cerrarAyuda);
document.getElementById("ayuda").addEventListener("close", function () {
  turno += 1;
  document.getElementById("ay-enviar").disabled = false;
});
document.getElementById("ayuda").addEventListener("click", function (evento) {
  // Solo cierra si el clic cae en el fondo del propio diálogo. Intro no cierra nada.
  if (evento.target !== evento.currentTarget) return;
  const r = evento.currentTarget.getBoundingClientRect();
  if (evento.clientX < r.left) cerrarAyuda();
});
document.getElementById("ay-form").addEventListener("submit", function (evento) {
  evento.preventDefault();
  preguntar(document.getElementById("ay-pregunta").value);
});
document.getElementById("borrar").addEventListener("click", confirmarBorrar);
document.getElementById("vi-ventanas").addEventListener("change", function (e) { ajustarVigilancia({avisos: e.target.checked}); });
document.getElementById("vi-arranque").addEventListener("change", function (e) { ajustarVigilancia({arranque: e.target.checked}); });
document.getElementById("vi-probar").addEventListener("click", probarAviso);
document.getElementById("pu-mirar").addEventListener("click", function () { cargarPuertas(true); });
document.getElementById("copia").addEventListener("click", abrirCopia);
document.getElementById("vi-normales").addEventListener("click", function () { abrirNormales(0); });
document.getElementById("papelera").addEventListener("click", abrirPapelera);
document.getElementById("hi-todas").addEventListener("change", function (evento) {
  if (evento.target.checked) visibles.forEach(function (d) { elegidas.add(d); });
  else visibles.forEach(function (d) { elegidas.delete(d); });
  pintarHistorial();
});
document.getElementById("ven-cerrar").addEventListener("click", cerrarVentana);
document.getElementById("ventana").addEventListener("click", function (evento) {
  if (evento.target === document.getElementById("ventana")) cerrarVentana();
});
window.addEventListener("hashchange", function () {
  window.scrollTo(0, 0);
  cargar(false);
});
window.addEventListener("resize", function () {
  if (datos) pintar();
});
cargar(true);

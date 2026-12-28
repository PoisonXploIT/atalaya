"use strict";
/* El asistente. Sin librerias; el texto entra siempre como texto. */
const LLAVE = location.hash.slice(1);
const $ = function (id) { return document.getElementById(id); };
let equipo = null;
let paso = "inicio";
let quitando = false;

function el(tag, texto, clase) {
  const e = document.createElement(tag);
  if (texto) e.textContent = texto;
  if (clase) e.className = clase;
  return e;
}

async function pedir(ruta, datos) {
  let r;
  try {
    r = await fetch("/api/" + ruta, {method: "POST", headers: {"Content-Type": "application/json", "X-Llave": LLAVE}, body: JSON.stringify(datos || {})});
  } catch (error) {
    return {error: "El instalador se ha cerrado. Vuelve a abrirlo."};
  }
  return r.json();
}

function pasos() { return quitando ? [["quitar", "Qué se quita"], ["marcha", "Quitando"], ["fin", "Listo"]]
  : [["inicio", "Tu equipo"], ["opciones", "Opciones"], ["marcha", "Instalación"], ["fin", "Listo"]]; }

function ir(cual) {
  paso = cual;
  const lista = pasos();
  const yo = lista.findIndex(function (p) { return p[0] === cual; });
  $("pasos").replaceChildren(...lista.map(function (p, i) {
    const li = el("li", p[1], i < yo || cual === "fin" ? "hecho" : "");
    if (i === yo) li.setAttribute("aria-current", "step");
    return li;
  }));
  for (const s of document.querySelectorAll("main>section")) s.hidden = s.id !== "p-" + cual;
  $("atras").hidden = cual !== "opciones";
  $("cerrar").hidden = cual === "marcha";
  $("cerrar").textContent = cual === "fin" ? "Cerrar" : "Cancelar";
  $("seguir").hidden = cual === "marcha" || (cual === "fin" && quitando);
  $("seguir").disabled = false;
  $("seguir").textContent = {inicio: "Continuar", opciones: equipo && equipo.instalada ? "Actualizar" : "Instalar", quitar: "Quitar Atalaya", fin: "Abrir Atalaya"}[cual] || "";
  const h1 = document.querySelector("#p-" + cual + " h1");
  h1.tabIndex = -1;
  h1.focus({preventScroll: true});
}

function fila(que, valor, aviso) {
  $("in-equipo").append(el("dt", que), el("dd", valor, aviso ? "aviso" : ""));
}

async function empezar() {
  equipo = await pedir("equipo");
  if (equipo.error) {
    $("p-inicio").hidden = false;
    $("in-aviso").textContent = LLAVE ? equipo.error : "Abre el instalador otra vez: a esta dirección le falta su llave.";
    $("in-aviso").hidden = false;
    $("seguir").disabled = true;
    return;
  }
  quitando = equipo.modo === "quitar";
  $("version").textContent = quitando ? equipo.instalada : equipo.nueva;
  if (quitando) {
    document.title = "Quitar Atalaya";
    $("qu-donde").textContent = equipo.destino;
    return ir("quitar");
  }
  $("in-equipo").replaceChildren();
  fila("Sistema", equipo.sistema);
  fila("Python", equipo.python_vale ? equipo.python : equipo.python + ". Hace falta 3.10 o más nuevo.", !equipo.python_vale);
  fila("Wireshark", equipo.tshark ? "Instalado" : "No está. La vigilancia funciona sin él; la captura diaria, no.", !equipo.tshark);
  if (equipo.instalada) {
    fila("Atalaya", "Tienes la " + equipo.instalada + ". Tus datos se conservan.");
    $("in-titulo").textContent = equipo.instalada === equipo.nueva ? "Reinstalar Atalaya" : "Actualizar Atalaya";
  } else if (equipo.en_marcha) {
    fila("Atalaya", "Hay otra abierta, la " + equipo.en_marcha + ". Solo puede haber una abierta a la vez.", true);
  }
  $("op-destino").value = equipo.destino;
  $("op-tshark").textContent = equipo.tarea_ajena ? "Ya la hace otra Atalaya. No se cambiará." : equipo.tshark ? "A una hora distinta cada día." :
    equipo.sistema === "Windows" ? "Necesita Wireshark, gratis en wireshark.org." : "Necesita el paquete tshark y estar en el grupo wireshark.";
  $("op-captura").checked = equipo.tshark && !equipo.tarea_ajena;
  $("op-captura").disabled = !!equipo.tarea_ajena;
  $("op-rescate").hidden = !!equipo.instalada;
  $("op-copia").placeholder = equipo.sistema === "Windows" ? "Por ejemplo, E:\\Copias" : "Por ejemplo, /media/usb/copias";
  ir("inicio");
  $("seguir").disabled = !equipo.python_vale;
}

function fallo(texto) {
  $("op-error").textContent = texto ? texto.charAt(0).toUpperCase() + texto.slice(1) + "." : "";
  $("op-error").hidden = !texto;
}

async function hacer(ruta, datos) {
  $("seguir").disabled = true;
  fallo("");
  const r = await pedir(ruta, datos);
  if (r.error) {
    $("seguir").disabled = false;
    return fallo(r.error);
  }
  $("ma-titulo").textContent = quitando ? "Quitando Atalaya" : "Instalando Atalaya";
  $("ma-pasos").replaceChildren();
  $("ma-error").hidden = true;
  ir("marcha");
  const mirar = async function () {
    const e = await pedir("estado");
    if (e.pasos) {
      $("ma-pasos").replaceChildren(...e.pasos.map(function (t, i) {
        const li = el("li", t);
        li.append(el("span", i < e.pasos.length - 1 || (e.fin && !e.error) ? "Hecho" : e.error ? "No se pudo" : "En ello"));
        return li;
      }));
    }
    if (e.error) {
      $("ma-titulo").textContent = quitando ? "No se pudo quitar" : "No se pudo instalar";
      $("ma-error").textContent = e.error.charAt(0).toUpperCase() + e.error.slice(1) + ".";
      $("ma-error").hidden = false;
      $("cerrar").hidden = false;
      $("cerrar").textContent = "Cerrar";
      $("atras").hidden = quitando;
      return;
    }
    if (!e.fin) return setTimeout(mirar, 400);
    $("fi-titulo").textContent = quitando ? "Atalaya ya no está" : e.avisos.length ? "Atalaya está instalada, con avisos" : "Atalaya está lista";
    $("fi-texto").textContent = quitando ? ($("qu-datos").checked ? "También se han borrado tus datos." : "Tus datos siguen en " + equipo.destino + ".")
      : $("op-arranque").checked ? "Vigilará siempre que el equipo esté encendido." : "Vigila desde que la abres hasta que apagas el equipo, aunque cierres el navegador.";
    $("fi-avisos").replaceChildren(...e.avisos.map(function (t) { return el("li", t); }));
    ir("fin");
  };
  mirar();
}

async function cerrar() {
  await pedir("cerrar");
  document.body.replaceChildren(el("p", "Ya puedes cerrar esta pestaña.", "adios"));
}

$("seguir").addEventListener("click", async function () {
  if (paso === "inicio") return ir("opciones");
  if (paso === "quitar") return hacer("quitar", {datos: $("qu-datos").checked});
  if (paso === "fin") {
    await pedir("abrir");
    return cerrar();
  }
  hacer("instalar", {destino: $("op-destino").value, acceso: $("op-acceso").checked, captura: $("op-captura").checked, arranque: $("op-arranque").checked,
                     copia: $("op-copia").value, recuperar: $("op-recuperar").value});
});
$("atras").addEventListener("click", function () { ir(paso === "marcha" ? "opciones" : "inicio"); });
$("cerrar").addEventListener("click", cerrar);
$("op-destino").addEventListener("change", async function () {
  const r = await pedir("carpeta", {destino: $("op-destino").value});
  fallo(r.error || "");
  if (!r.error) { equipo.instalada = r.instalada; $("seguir").textContent = r.instalada ? "Actualizar" : "Instalar"; }
});
empezar();

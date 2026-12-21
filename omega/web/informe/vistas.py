"""Piezas de dibujo que comparten la web y el informe completo: íconos, etiquetas, tablas, el CSS y el contenido
de las páginas de cada escaneo (datos sensibles, criptografía, buenas prácticas, contrato).

Son funciones puras: reciben datos y devuelven HTML escapado. No leen variables de entorno ni importan la web, así el
procesamiento de un escaneo las puede usar para armar el informe sin levantar nada.
"""
from __future__ import annotations

import html

e = html.escape

ESTILO_BASE = """
*{box-sizing:border-box}
body{margin:0;font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;font-size:14px;color:#1B1F27;background:#F6F7F9;line-height:1.45}
a{color:#8C0A26}a:hover{color:#1E40AF}
code,pre,.mono{font-family:ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace;font-size:13px}
.app{display:flex;flex-wrap:wrap;min-height:100vh}
.lateral{flex:1 1 220px;max-width:260px;background:#fff;border-right:1px solid #E3E6EB;padding:20px 14px;display:flex;flex-direction:column;gap:4px}
.marca{display:flex;align-items:center;gap:10px;padding:4px 12px 20px}
.marca-logo{width:32px;height:32px;border-radius:8px;background:#1B1F27;color:#fff;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:600}
.marca-nombre{font-size:18px;font-weight:600;letter-spacing:.04em}
.marca-sub{font-size:12px;color:#5B6472}
.nav{display:flex;align-items:center;gap:10px;min-height:40px;padding:0 12px;border-radius:8px;color:#1B1F27;text-decoration:none}
.nav:hover{background:#F2F4F7;color:#1B1F27}
.nav.activo{background:#F6E7EA;color:#8C0A26;font-weight:600}
.pie{margin-top:auto;padding:16px 12px 0;border-top:1px solid #E3E6EB;font-size:12px;color:#5B6472;display:flex;flex-direction:column;gap:6px}
.punto{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:#98A2B3}
.punto.ok{background:#067647}.punto.mal{background:#B42318}.punto.aviso{background:#B54708}
main{flex:999 1 560px;min-width:0;padding:32px 40px 48px}
.contenido{max-width:1120px;margin:0 auto;display:flex;flex-direction:column;gap:24px}
.migas{font-size:13px;color:#5B6472}
.cabecera{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap}
h1{margin:0;font-size:26px;font-weight:600}
h2{margin:0;font-size:17px;font-weight:600}
h3{margin:0;font-size:15px;font-weight:600}
.bajada{margin:4px 0 0;color:#5B6472}
.acciones{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.tarjeta{background:#fff;border:1px solid #E3E6EB;border-radius:12px;padding:20px 24px}
.tarjeta.compacta{padding:16px 18px}
.tarjeta.destacada{border-color:#C7D4FB}
.tarjeta.info{background:#F6E7EA;border-color:#C7D4FB}
.tarjeta.alerta{background:#FEE4E2;border-color:#FDA29B}
.titulo-tarjeta{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px}
.grilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px}
.grilla.angosta{grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.grilla.ancha{grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}
.metrica-etiqueta{font-size:13px;color:#5B6472}
.metrica-valor{font-size:24px;font-weight:600;margin-top:4px}
.metrica-nota{font-size:13px;color:#5B6472;margin-top:2px}
.nota{font-size:13px;color:#5B6472}
.boton,button{display:inline-flex;align-items:center;gap:6px;white-space:nowrap;min-height:40px;padding:0 14px;border-radius:8px;font:inherit;font-weight:500;text-decoration:none;background:#fff;color:#1B1F27;border:1px solid #D0D5DD;cursor:pointer}
.boton:hover,button:hover{background:#F2F4F7;color:#1B1F27}
.boton.primario,button.primario{background:#8C0A26;border-color:#8C0A26;color:#fff}
.boton.primario:hover,button.primario:hover{background:#1E40AF;color:#fff}
.boton.chico,button.chico{min-height:34px;padding:0 10px;font-size:13px}
form.linea{display:inline}
.tabla{overflow-x:auto}
table{width:100%;border-collapse:collapse;min-width:720px}
th{text-align:left;font-size:12px;font-weight:500;color:#5B6472;padding:10px 12px;border-bottom:1px solid #E3E6EB;white-space:nowrap}
td{padding:12px;border-bottom:1px solid #E3E6EB;vertical-align:middle}
tr:last-child td{border-bottom:0}
.sub{display:block;font-size:13px;color:#5B6472}
.etiqueta{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:6px;font-size:12px;font-weight:500;white-space:nowrap;background:#EEF1F5;color:#475467}
.e-P0,.e-critico,.e-mal{background:#FEE4E2;color:#B42318}
.e-P1,.e-alto{background:#FFEAD5;color:#B93815}
.e-P2,.e-medio,.e-aviso{background:#FEF0C7;color:#93370D}
.e-P3{background:#EEF1F5;color:#475467}
.e-P4{background:#F2F4F7;color:#6B7280}
.e-bajo,.e-ok{background:#DCFAE6;color:#067647}
.e-info{background:#F6E7EA;color:#8C0A26}
.metodo{display:inline-block;min-width:60px;text-align:center;font-family:ui-monospace,Menlo,monospace;font-size:12px;font-weight:600;padding:2px 6px;border-radius:6px;background:#F6E7EA;color:#8C0A26}
.m-POST{background:#DCFAE6;color:#067647}.m-PUT,.m-PATCH{background:#FEF0C7;color:#93370D}.m-DELETE{background:#FEE4E2;color:#B42318}
.chips{display:flex;gap:8px;flex-wrap:wrap}
.chip{padding:4px 10px;border-radius:999px;border:1px solid #E3E6EB;background:#fff;font-size:13px}
.aviso{background:#FEF0C7;border:1px solid #FEC84B;color:#93370D;padding:10px 14px;border-radius:8px}
.error{background:#FEE4E2;border:1px solid #FDA29B;color:#B42318;padding:10px 14px;border-radius:8px}
.exito{background:#DCFAE6;border:1px solid #75E0A7;color:#067647;padding:10px 14px;border-radius:8px}
.formulario{display:flex;flex-direction:column;gap:18px}
label.campo{display:flex;flex-direction:column;gap:6px;font-weight:500}
label.campo .nota{font-weight:400}
input[type=text],input[type=url],input[type=password],input[type=number],input[type=date],input[type=time],input[type=search],select,textarea{min-height:40px;padding:0 12px;border:1px solid #D0D5DD;border-radius:8px;font:inherit;font-weight:400;background:#fff;width:100%}
input[type=file]{padding:8px;border:1px dashed #98A2B3;border-radius:8px;font:inherit;font-weight:400;background:#fff;width:100%}
input[type=file]::file-selector-button{margin-right:10px;padding:6px 12px;border:1px solid #D0D5DD;border-radius:6px;background:#F6F7F9;font:inherit;cursor:pointer}
textarea{padding:10px 12px;font-family:ui-monospace,Menlo,monospace;font-size:13px}
input:focus,select:focus,textarea:focus,button:focus-visible,.boton:focus-visible{outline:2px solid #8C0A26;outline-offset:1px}
label.casilla{display:flex;gap:10px;align-items:flex-start;font-weight:400}
label.casilla input{margin-top:3px;width:16px;height:16px;flex-shrink:0}
.marcos{display:flex;flex-direction:column;gap:6px;margin-top:10px;padding-top:10px;border-top:1px solid #E3E6EB}
.marcos .casilla{font-size:13px}
.opciones-prov{display:flex;gap:10px;flex-wrap:wrap}
.opcion-prov{flex:1 1 180px;display:flex;gap:10px;align-items:flex-start;padding:14px;border-radius:10px;border:1px solid #E3E6EB;background:#fff;cursor:pointer}
.opcion-prov:has(input:checked){border:2px solid #8C0A26;background:#F6E7EA}
.opcion-grupo{display:flex;gap:12px;align-items:flex-start;padding:16px;border-radius:12px;border:1px solid #E3E6EB;background:#fff;cursor:pointer}
.opcion-grupo:has(input:checked){border:2px solid #8C0A26;background:#F6E7EA}
.opcion-grupo input{margin-top:3px;width:16px;height:16px}
.opcion-titulo{display:block;font-weight:600;font-size:15px}
.opcion-herr{display:block;font-size:12px;color:#5B6472;margin-top:2px}
.opcion-desc{display:block;font-size:13px;margin-top:8px}
.opcion-nota{display:block;font-size:12px;color:#93370D;margin-top:6px}
details>summary{cursor:pointer;font-weight:500}
.columnas{display:flex;gap:20px;flex-wrap:wrap;align-items:flex-start}
.col-principal{flex:999 1 520px;min-width:0}
.col-lateral{flex:1 1 260px;display:flex;flex-direction:column;gap:16px}
.pasos{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.paso{display:flex;align-items:center;gap:8px;color:#6B7280}
.paso .num{width:28px;height:28px;border-radius:50%;border:1px solid #E3E6EB;background:#fff;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:600;color:#5B6472}
.paso.hecho{color:#067647}.paso.hecho .num{background:#067647;border-color:#067647;color:#fff}
.paso.actual{color:#1B1F27;font-weight:600}.paso.actual .num{background:#8C0A26;border-color:#8C0A26;color:#fff}
.paso.falla .num{background:#B42318;border-color:#B42318;color:#fff}
.separador{flex:1 1 24px;min-width:16px;height:1px;background:#E3E6EB}
.barra{height:8px;border-radius:4px;background:#F6E7EA;overflow:hidden}
.barra>span{display:block;height:8px;background:#8C0A26}
.estado{display:inline-flex;align-items:center;gap:6px;font-weight:500;white-space:nowrap}
.st-ok{color:#067647}.st-falla{color:#B42318}.st-corre{color:#8C0A26}.st-espera,.st-no{color:#6B7280}
.corre-nombre{font-weight:600}
.girando{animation:girar 1s linear infinite}
@keyframes girar{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.girando{animation:none}}
.consola{margin:12px 0 0;background:#0F172A;color:#CBD5E1;border-radius:8px;padding:14px 16px;line-height:1.7;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.consola .l-ok{color:#4ADE80}.consola .l-falla{color:#F87171}.consola .l-aviso{color:#FBBF24}.consola .l-titulo{color:#93C5FD;font-weight:600}
.secciones{display:flex;gap:4px;flex-wrap:wrap;border-bottom:1px solid #E3E6EB;padding-bottom:8px}
.secciones a{padding:8px 12px;border-radius:8px;color:#1B1F27;text-decoration:none}
.secciones a:hover{background:#F2F4F7}
.diagrama{height:110px;border-radius:8px;background:#F6F7F9;display:flex;align-items:center;justify-content:center;gap:8px;padding:0 10px;flex-wrap:wrap}
.caja{padding:6px 10px;border-radius:8px;border:1px solid #98A2B3;background:#fff;font-size:12px;font-weight:500}
.caja.mal{border-color:#B42318;color:#B42318;background:#FEE4E2}
.caja.aviso{border-color:#B54708;color:#93370D;background:#FEF0C7}
.caja.azul{border-color:#8C0A26;color:#8C0A26;background:#F6E7EA}
.flecha{color:#98A2B3}
.filtros{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.filtro{display:inline-flex;align-items:center;min-height:36px;padding:0 12px;border-radius:8px;text-decoration:none;background:#fff;color:#1B1F27;border:1px solid #E3E6EB}
.filtro.activo{background:#1B1F27;color:#fff;border-color:#1B1F27}
.buscador{margin-left:auto;display:flex;gap:8px;align-items:center}
.buscador input{width:200px}
.vacio{text-align:center;padding:32px;color:#5B6472}
fieldset{border:0;padding:0;margin:0;min-width:0}legend{padding:0;margin-bottom:8px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.lista{display:flex;flex-direction:column}
.fila-reciente{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:10px 0;border-top:1px solid #E3E6EB;color:#1B1F27;text-decoration:none}
.fila-reciente:hover{color:#8C0A26}
button.peligro{background:#B42318;border-color:#B42318;color:#fff}button.peligro:hover{background:#912018}
.vista-dg{color:#1B1F27;text-decoration:none;display:block}.vista-dg:hover{border-color:#C7D4FB;color:#1B1F27}
""" + "".join(f".w-{n}{{width:{n}%}}" for n in range(0, 101, 5))

def icono(nombre: str, clase: str = "") -> str:
    trazos = {
        "cal": '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 10h18"/>',
        "rayo": '<path d="M13 3L4 14h7l-1 7 9-11h-7l1-7z"/>',
        "hist": '<path d="M12 8v4l3 2"/><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
        "ajustes": '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
        "ok": '<circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/>',
        "falla": '<circle cx="12" cy="12" r="9"/><path d="M15 9l-6 6M9 9l6 6"/>',
        "corre": '<path d="M12 3a9 9 0 1 0 9 9"/>',
        "espera": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
        "no": '<circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/>',
        "bajar": '<path d="M12 3v12M7 10l5 5 5-5M5 21h14"/>',
        "abrir": '<path d="M14 4h6v6M10 14L20 4M19 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h6"/>',
        "candado": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
        "escudo": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/>',
        "mas": '<path d="M12 5v14M5 12h14"/>',
        "terminal": '<path d="M4 17l6-5-6-5M12 19h8"/>',
        "carpeta": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/>',
        "lupa": '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
        "basura": '<path d="M4 7h16M10 11v6M14 11v6M5 7l1 13h12l1-13M9 7V4h6v3"/>',
    }[nombre]
    return (f'<svg class="{clase}" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{trazos}</svg>')


def etiqueta(texto: str, clase: str = "") -> str:
    return f'<span class="etiqueta {clase}">{e(texto)}</span>'


def etiqueta_riesgo(nivel: str | None) -> str:
    if not nivel:
        return etiqueta("Sin datos")
    clase = {"Crítico": "e-critico", "Alto": "e-alto", "Medio": "e-medio", "Bajo": "e-bajo"}.get(nivel, "")
    return etiqueta(f"Riesgo {nivel.lower()}", clase)


def metrica(etiqueta_: str, valor: str, nota: str = "", clase_valor: str = "") -> str:
    return (f'<div class="tarjeta compacta"><div class="metrica-etiqueta">{e(etiqueta_)}</div>'
            f'<div class="metrica-valor {clase_valor}">{e(valor)}</div>'
            + (f'<div class="metrica-nota">{e(nota)}</div>' if nota else "") + '</div>')


def tabla(cabeceras: list[str], filas: list[str], vacio: str = "Todavía no hay nada para mostrar.") -> str:
    if not filas:
        return f'<p class="vacio">{e(vacio)}</p>'
    return ('<div class="tabla"><table><tr>' + "".join(f"<th>{e(c)}</th>" for c in cabeceras) + "</tr>"
            + "".join(filas) + "</table></div>")


def fila(*celdas: str) -> str:
    return "<tr>" + "".join(f"<td>{c}</td>" for c in celdas) + "</tr>"




# ------------------------------------------------------------------------------------- contenido de las páginas
# Lo usan la web (con su cabecera y su menú alrededor) y el informe completo (en una sección).

def cuerpo_datos_sensibles(datos: dict, repo: str, *, compacto: bool = False) -> str:
    tarjetas = "".join(
        f'<div class="tarjeta compacta"><div class="titulo-tarjeta">{etiqueta(d["dato"], "e-" + (d.get("peor") or "P4"))}'
        f'<span class="metrica-valor">{d["cantidad"]}</span></div><div class="nota">Prioridad más alta: {e(d.get("peor") or "—")}</div></div>'
        for d in datos.get("por_dato", []))
    terceros = "".join(
        f'<div class="tarjeta compacta"><h3>{e(repo)} <span class="flecha">→</span> {e(t["nombre"])}</h3>'
        f'<p class="nota">{e(t.get("tipo") or "Servicio de terceros")} · aparece en {len(t.get("lugares", []))} lugares</p>'
        + (f'<p class="nota mono">{e(", ".join(t["lugares"][:3]))}</p>' if t.get("lugares") else "") + '</div>'
        for t in datos.get("terceros", []))
    tipos_flujo = "".join(f'<span class="chip">{e(t["nombre"])} · {t["lugares"]}</span>' for t in datos.get("tipos_flujo", []))
    from .estructura import tapar
    filas = [fila(etiqueta(l["dato"], "e-" + (l.get("prioridad") or "P4")), e(tapar(str(l.get("titulo", "")), True)),
                  f'<code>{e(l.get("archivo", ""))}{":" + str(l["linea"]) if l.get("linea") else ""}</code>',
                  etiqueta(l.get("prioridad") or "—", "e-" + (l.get("prioridad") or "P4"))) for l in datos.get("lugares", [])[:200]]
    sin_flujo = '' if datos.get("hay_flujo") else ('<p class="nota">El flujo de datos (Bearer) no corrió en este escaneo: '
                                                    'no se puede determinar el flujo hacia terceros.</p>')
    if compacto:
        return ('<h3>Flujos hacia terceros</h3>' + sin_flujo
                + (f'<div class="grilla ancha">{terceros}</div>' if terceros else
                   ('<p class="nota">Sin destinos identificados en la evidencia disponible.</p>' if datos.get("hay_flujo") else ""))
                + (f'<div class="chips">{tipos_flujo}</div>' if tipos_flujo else "")
                + '<p class="nota">Las ubicaciones y alertas de datos sensibles están en el '
                  '<a href="#hallazgos">inventario consolidado</a>.</p>')
    return ((f'<div class="grilla">{tarjetas}</div>' if tarjetas else '<div class="tarjeta"><p>No se encontraron datos sensibles.</p></div>')
            + '<h2>Hacia qué terceros viajan</h2>' + sin_flujo
            + (f'<div class="grilla ancha">{terceros}</div>' if terceros else ('<p class="nota">No se detectaron servicios de terceros.</p>' if datos.get("hay_flujo") else ""))
            + (f'<div class="tarjeta compacta"><h3>Tipos de dato que maneja el código</h3><div class="chips">{tipos_flujo}</div></div>' if tipos_flujo else "")
            + f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Dónde aparecen</h2><span class="nota">{datos.get("total_lugares", 0)} lugares</span></div>'
            + tabla(["Dato", "Qué pasa", "Dónde", "Prioridad"], filas, "Sin lugares para mostrar.") + '</div>')


def cuerpo_practicas(scorecard: object, higiene_: object, grupos: object) -> str:
    from . import practicas
    if scorecard is None and higiene_ is None:
        pedida = "practicas" in grupos if isinstance(grupos, list) else None
        texto = ("En este escaneo no se pidieron las buenas prácticas. En el próximo, tildá <b>Buenas prácticas del repo</b>; "
                 "los escaneos programados las revisan siempre." if pedida is False else
                 "Este escaneo es anterior a 1.4.0, que es cuando se sumó esta revisión. Volvé a escanear el repo para verla."
                 if pedida is None else "La revisión no dejó resultados: mirá el detalle de la herramienta Scorecard.")
        return f'<div class="tarjeta info"><p>{texto}</p></div>'
    datos = practicas.resumir(scorecard, higiene_)
    sello_ = {"ok": ("Cumple", "e-ok"), "mal": ("No cumple", "e-P1"), "aviso": ("A medias", "e-P2"), "na": ("No aplica", "")}

    def problemas(lista: list[dict], mas: int) -> str:
        if not lista:
            return ""
        filas = "".join(f'<li>{e(p["texto"])}' + (f' <code>{e(p["archivo"])}{":" + str(p["linea"]) if p["linea"] else ""}</code>'
                                                    if p["archivo"] else "") + '</li>' for p in lista)
        return f'<ul class="cves">{filas}</ul>' + (f'<p class="nota">y {mas} más</p>' if mas else "")

    filas_sc = []
    for c in datos["scorecard"]:
        texto, clase = sello_[c["estado"]]
        detalle = (f'<details><summary class="nota">{len(c["problemas"]) + c["mas"]} caso(s)</summary>'
                   f'{problemas(c["problemas"], c["mas"])}</details>') if c["problemas"] else (
            "" if c["estado"] == "ok" else f'<span class="sub">{e(c["motivo"])}</span>')
        arreglo = f'<div class="nota">Cómo arreglarlo: {e(c["arreglo"])}</div>' if c["estado"] in ("mal", "aviso") else ""
        filas_sc.append(fila(f'<strong>{e(c["control"])}</strong><div class="nota">{e(c["que"])}</div>{arreglo}',
                             etiqueta(texto, clase) + (f'<div class="sub">{c["puntaje"]}/10</div>' if c["puntaje"] >= 0 else ""),
                             detalle))
    filas_hg = []
    for c in datos["higiene"]:
        texto, clase = sello_[c["estado"]]
        evidencia = ("<ul class=\"cves\">" + "".join(f"<li><code>{e(x)}</code></li>" for x in c["evidencia"]) + "</ul>"
                     + (f'<p class="nota">y {c["mas"]} más</p>' if c["mas"] else "")) if c["evidencia"] else ""
        arreglo = f'<div class="nota">Cómo arreglarlo: {e(c["arreglo"])}</div>' if c["estado"] in ("mal", "aviso") else ""
        filas_hg.append(fila(f'<strong>{e(c["control"])}</strong><div class="nota">{e(c["que"])}</div>{arreglo}',
                             etiqueta(texto, clase), evidencia or f'<span class="sub">{e(c["detalle"])}</span>'))
    metricas = ('<div class="grilla angosta">'
                + metrica("Controles que cumple", f'{datos["cumple"]} de {datos["evaluados"]}')
                + metrica("No cumple", str(datos["problemas"]), "los más importantes están primero")
                + metrica("Revisado con", "Scorecard + Omega", "sin red ni token, sobre el código") + '</div>')
    sc = ('<div class="tarjeta"><div class="titulo-tarjeta"><h2>OpenSSF Scorecard</h2><span class="nota">modo local</span></div>'
          + (tabla(["Control", "Resultado", "Dónde"], filas_sc, "") if datos["hay_scorecard"] else
             '<p class="nota">Scorecard no dejó resultados en este escaneo: mirá su detalle en la página del escaneo.</p>')
          + '</div>')
    hg = ('<div class="tarjeta"><div class="titulo-tarjeta"><h2>Higiene del repo</h2><span class="nota">revisión de Omega</span></div>'
          + tabla(["Control", "Resultado", "Dónde"], filas_hg, "No se revisó en este escaneo.") + '</div>')
    fuera = ('<div class="tarjeta info"><h2>Lo que no se puede ver desde el código</h2><p>'
             + e((lambda t: t[:1].upper() + t[1:])(", ".join(datos["no_locales"])))
             + '. Eso se configura en GitHub o GitLab y se revisa ahí, no en los archivos del repo.</p></div>')
    return metricas + sc + hg + fuera


def cuerpo_cripto(cbom: object, grupos: object, lenguajes: list[str]) -> str:
    """cbom: el contenido de cbom.cdx.json, o None si el archivo no está."""
    from . import cripto
    pedida = "cbom" in grupos if isinstance(grupos, list) else None
    if pedida is False or (pedida is None and cbom is None):
        return ('<div class="tarjeta info"><h2>En este escaneo no se pidió la CBOM</h2><p>Para tenerla, en el próximo escaneo '
                'tildá <b>Inventario de criptografía (CBOM)</b>. Los escaneos programados la hacen siempre.</p></div>')
    datos = cripto.resumir(cbom or {})
    if not datos["total"]:
        viejo = ('<p class="nota">Este escaneo es anterior a 1.4.0: no se puede saber si se pidió la CBOM o si salió vacía.</p>'
                 if pedida is None else "")
        return ('<div class="tarjeta info"><h2>La CBOM salió vacía</h2><p>cdxgen no encontró criptografía en este repo. Hoy detecta '
                'sobre todo <b>Java y Python</b>; en otros lenguajes suele no encontrar nada aunque el código cifre.</p>'
                f'<p class="nota">Lenguajes de este repo: {e(", ".join(lenguajes) or "no detectados")}.</p>{viejo}</div>')
    metricas = ('<div class="grilla angosta">' + metrica("Activos criptográficos", str(datos["total"]))
                + metrica("Claves privadas en el repo", str(datos["privadas"]), "deberían estar en un gestor de secretos")
                + metrica("Algoritmos débiles", str(datos["debiles"])) + '</div>')
    clase = {"critico": ("crítico", "e-critico"), "alto": ("alto", "e-alto"), "medio": ("revisar", "e-medio")}
    bloques = []
    for grupo in datos["grupos"]:
        filas = []
        for a in grupo["activos"]:
            riesgo = (etiqueta(clase[a["riesgo"]][0], clase[a["riesgo"]][1]) + f'<div class="nota">{e(a["motivo"])}</div>'
                      if a["riesgo"] else etiqueta("sin riesgo detectado", "e-ok"))
            lugares = "<br>".join(f'<code>{e(l["archivo"])}{":" + str(l["linea"]) if l["linea"] else ""}</code>'
                                  for l in a["lugares"][:3]) or '<span class="sub">sin ubicación</span>'
            detalle = f'<span class="sub">{e(a["detalle"])}{" · OID " + e(a["oid"]) if a["oid"] else ""}</span>' if a["detalle"] or a["oid"] else ""
            filas.append(fila(f'<strong>{e(a["nombre"])}</strong>{detalle}', e(a["que"]), lugares, riesgo))
        bloques.append(f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>{e(grupo["nombre"])}</h2>'
                       f'<span class="nota">{len(grupo["activos"])}</span></div>'
                       + tabla(["Nombre", "Qué es", "Dónde", "Riesgo"], filas, "") + '</div>')
    return metricas + "".join(bloques)


def cuerpo_contrato(contrato: dict, filtro: str = "", filtros_html: str = "", previa: list[str] | None = None) -> str:
    endpoints = contrato.get("endpoints", [])
    if filtro == "sin":
        endpoints = [x for x in endpoints if x.get("sin_documentar")]
    elif filtro == "hallazgos":
        endpoints = [x for x in endpoints if x.get("hallazgos")]
    if contrato.get("origen") == "especificacion-del-repo-y-codigo":
        explicacion = (f'<h3>{icono("escudo")} Especificación del repo + código</h3><p class="nota">La base es la especificación que '
                       f'trae el repo ({e(", ".join(contrato.get("especificaciones", [])))}). Se agregaron rutas encontradas en el '
                       'código que no están descritas en la especificación reconocida.</p>')
    else:
        explicacion = (f'<h3>{icono("escudo")} Inferido del código</h3><p class="nota">No se reconoció una especificación OpenAPI utilizable como base en esta evaluación. '
                       'OMEGA infirió las rutas del código. Los datos y la autenticación que no cuentan con evidencia quedan '
                       'sin determinar.</p>')
    explicacion += '<p class="nota">La dirección del servidor queda como variable para configurarla según el ambiente.</p>'
    filas = []
    for x in endpoints:
        if x.get("documentado"):
            doc = etiqueta("Documentado", "e-ok")
        elif x.get("sin_documentar"):
            doc = etiqueta("Sin documentar", "e-aviso")
        else:
            doc = etiqueta("Inferido", "e-info")
        metodo = x.get("metodo", "GET")
        filas.append(fila(f'<span class="metodo m-{e(metodo)}">{e(metodo)}</span>' + ('<span class="sub">método no seguro</span>' if x.get("metodo_incierto") else ""),
                          f'<code>{e(x.get("ruta", ""))}</code>', f'<span class="sub mono">{e(", ".join(x.get("archivos", [])[:2]))}</span>',
                          doc, etiqueta(str(x["hallazgos"]), "e-mal") if x.get("hallazgos") else "—"))
    vista_previa = (f'<div class="tarjeta compacta"><details><summary>Vista previa de openapi.json</summary>'
                    f'<pre class="consola">{e(chr(10).join(previa))}</pre></details></div>') if previa else ""
    return ((f'<div class="tarjeta info">{explicacion}</div>' if contrato.get("total") else
             '<div class="tarjeta"><p>No se encontraron endpoints en este repo, así que no hay contrato.</p></div>')
            + f'<div class="grilla">{metrica("Endpoints", str(contrato.get("total", 0)), ", ".join(contrato.get("frameworks", [])))}'
              f'{metrica("Sin documentar", str(contrato.get("sin_documentar", 0)) if contrato.get("especificaciones") else "Sin base", "Comparación con la especificación reconocida", "st-falla" if contrato.get("sin_documentar") else "")}'
              f'{metrica("Con hallazgos asociados", str(contrato.get("con_hallazgos", 0)), "No equivale a ausencia de hallazgos")}'
              f'{metrica("Formato", "OpenAPI " + str(contrato.get("version", "3.0.3")), "Estructura del documento generado")}</div>'
            + f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Endpoints</h2><div class="filtros">{filtros_html}</div></div>'
            + tabla(["Método", "Ruta", "Dónde está", "Documentación", "Hallazgos"], filas, "Sin endpoints para mostrar.") + '</div>'
            + vista_previa)

"""Panel e informe, generados a partir de resultados/. Aquí no se escribe ningún dato a mano."""

import hashlib
import json
from datetime import datetime
from html import escape
from pathlib import Path

import yaml

from .catalogo import ATAQUES, a_kql, cargar_ataques, leer_regla
from .evaluar import DETECTADO, NO_DETECTADO, SIN_REGISTRO

RAIZ = ATAQUES.parent
RESULTADOS = RAIZ / "resultados"
# Solo estos campos se publican: nada que identifique la cuenta de Azure.
CAMPOS = ("ataque", "inicio", "fin", "nombre", "regla", "veredicto", "retraso_registro_s",
          "retraso_alerta_s", "resistencia", "detectadas", "lanzadas", "casos")
TACTICAS = {"execution": "Ejecución", "persistence": "Persistencia",
            "privilege-escalation": "Escalada de privilegios",
            "exfiltration": "Exfiltración", "impact": "Impacto"}
TECNICAS = {"T1490": "Impedir la recuperación", "T1537": "Transferir datos a otra cuenta",
            "T1651": "Órdenes de administración en la nube",
            "T1098.001": "Credenciales adicionales", "T1098.003": "Roles adicionales"}
HUECO, CAMBIADA, SIN_PROBAR = "hueco", "regla_cambiada", "sin_probar"
ESTADOS = {  # icono, texto y color: el color nunca va solo
    DETECTADO: ("✓", "Detectado", "bien"),
    HUECO: ("◐", "Detectado, con un hueco", "aviso"),
    NO_DETECTADO: ("✕", "No detectado", "mal"),
    SIN_REGISTRO: ("?", "Sin conclusión", "aviso"),
    CAMBIADA: ("↻", "Repetir: la regla cambió", "aviso"),
    SIN_PROBAR: ("–", "Sin probar", "nada"),
}


def huella(regla: Path) -> str:
    return hashlib.sha256(a_kql(regla).encode()).hexdigest()[:12]


def archivar(resultado: dict, regla: Path, destino: Path = RESULTADOS) -> Path:
    """Guarda un resultado para el historial, con la huella de la regla que se probó."""
    limpio = {c: resultado[c] for c in CAMPOS if c in resultado} | {"huella_regla": huella(regla)}
    momento = datetime.fromisoformat(limpio["inicio"]).strftime("%Y-%m-%dT%H%M%S")
    tipo = "-resistencia" if "casos" in limpio else ""
    destino.mkdir(exist_ok=True)
    archivo = destino / f"{momento}-{limpio['ataque']}{tipo}.json"
    archivo.write_text(json.dumps(limpio, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return archivo


def leer_resultados(origen: Path = RESULTADOS) -> list[dict]:
    datos = [json.loads(f.read_text(encoding="utf-8")) for f in origen.glob("*.json")]
    return sorted(datos, key=lambda r: r["inicio"])


def ultimo_original(ataque_id: str, huella_regla: str, origen: Path = RESULTADOS) -> dict | None:
    """El último ataque (no variante) detectado con esta misma regla, si lo hay."""
    propios = [r for r in leer_resultados(origen)
               if r["ataque"] == ataque_id and "casos" not in r
               and r.get("veredicto") == DETECTADO and r.get("huella_regla") == huella_regla]
    return propios[-1] if propios else None


def estado(huella_actual: str, pruebas: list[dict], medida: dict | None) -> str:
    """El último resultado manda, y solo vale si probó la regla de hoy.

    Una medición de resistencia con la regla de hoy también prueba el original
    (es uno de sus casos): así, tras endurecer una regla, basta la resistencia
    para dar el ataque por detectado sin repetir la prueba suelta.
    """
    medida_actual = medida if medida and medida["huella_regla"] == huella_actual else None
    evidencia = [p for p in pruebas if p["huella_regla"] == huella_actual]
    if medida_actual:
        original = next((c for c in medida_actual["casos"] if c.get("id") == "original"), None)
        if original:
            evidencia.append(original)
    if not pruebas and not medida:
        return SIN_PROBAR
    if not evidencia:
        return CAMBIADA  # hay resultados, pero todos con una regla anterior
    if evidencia[-1]["veredicto"] != DETECTADO:
        return evidencia[-1]["veredicto"]
    if medida_actual and any(c["veredicto"] == NO_DETECTADO for c in medida_actual["casos"]):
        return HUECO
    return DETECTADO


def reunir(resultados: list[dict]) -> list[dict]:
    filas = []
    for ataque in cargar_ataques():
        propios = [r for r in resultados if r["ataque"] == ataque.id]
        pruebas = [r for r in propios if "casos" not in r]
        medidas = [r for r in propios if "casos" in r]
        medida = medidas[-1] if medidas else None
        etiquetas = [str(t) for t in leer_regla(ataque.regla).tags]
        textos = yaml.safe_load((ATAQUES / f"{ataque.id}.yml").read_text(encoding="utf-8"))
        filas.append({
            "nombre": ataque.nombre, "id": ataque.id,
            "tactica": next(t[7:] for t in etiquetas if t[7:] in TACTICAS),
            "tecnica": next(t[7:].upper() for t in etiquetas if t.startswith("attack.t")),
            "estado": estado(huella(ataque.regla), pruebas, medida),
            "pruebas": pruebas, "medida": medida,
            "casos": [c for m in medidas for c in m["casos"]],
            "riesgo": textos["riesgo"], "accion": textos["accion"],
        })
    return filas


def _minutos(segundos: int | None) -> str:
    return "–" if segundos is None else f"{int(segundos / 6 + 0.5) / 10:.1f}".replace(".", ",") + " min"


def _fecha(texto: str) -> str:
    return datetime.fromisoformat(texto).strftime("%d/%m/%Y")


ESTILO = """
:root{color-scheme:light;--fondo:#fff;--tinta:#191919;--suave:#666;--linea:#e2e2e2;--barra:#257de0;
--bien:#0aac23;--aviso:#fbb315;--mal:#dc3c3d;--nada:#9c9c9c}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--fondo:#191919;--tinta:#efefef;
--suave:#9c9c9c;--linea:#383838;--barra:#338ced}}
*{box-sizing:border-box}body{margin:0 auto;max-width:1100px;padding:32px 16px;background:var(--fondo);
color:var(--tinta);font:16px/1.5 system-ui,sans-serif}h1{margin:0;font-size:28px}
h2{margin:40px 0 12px;font-size:20px}p{max-width:70ch}.suave{color:var(--suave)}
.matriz{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:16px}
.matriz h3{margin:0 0 8px;font-size:15px;border-bottom:1px solid var(--linea);padding-bottom:6px}
.caso{border-left:4px solid var(--c);padding:2px 0 2px 10px;margin-bottom:14px;font-size:14px}
.caso b{display:block}.bien{--c:var(--bien)}.aviso{--c:var(--aviso)}.mal{--c:var(--mal)}
.nada{--c:var(--nada)}.icono{display:inline-block;width:1.2em;font-weight:700}
.tabla{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px;border-bottom:1px solid var(--linea)}th{color:var(--suave);font-weight:500}
td.n{white-space:nowrap;font-variant-numeric:tabular-nums}
.barra{display:inline-block;height:10px;border-radius:0 4px 4px 0;background:var(--barra);margin-right:8px}
"""


def _estado_html(clave: str) -> str:
    icono, texto, _ = ESTADOS[clave]
    return f'<span class="icono" aria-hidden="true">{icono}</span>{texto}'


def panel(filas: list[dict]) -> str:
    columnas = []
    for clave, titulo in TACTICAS.items():
        casos = "".join(
            f'<div class="caso {ESTADOS[f["estado"]][2]}"><b>{escape(f["nombre"])}</b>'
            f'<span class="suave">{f["tecnica"]} · {TECNICAS[f["tecnica"]]}</span><br>'
            f'{_estado_html(f["estado"])}</div>' for f in filas if f["tactica"] == clave)
        columnas.append(f"<section><h3>{titulo}</h3>{casos}</section>")
    pruebas = sorted(((f, p) for f in filas for p in f["pruebas"]),
                     key=lambda x: x[1]["inicio"], reverse=True)
    mayor = max((p.get("retraso_alerta_s") or 0 for _, p in pruebas), default=0) or 1
    historial = "".join(
        f'<tr><td class="n">{_fecha(p["inicio"])}</td><td>{escape(f["nombre"])}</td>'
        f'<td class="n">{_estado_html(p["veredicto"])}</td>'
        f'<td class="n">{_minutos(p.get("retraso_registro_s"))}</td><td class="n">'
        f'<span class="barra" style="width:{(p.get("retraso_alerta_s") or 0) / mayor * 140:.0f}px"></span>'
        f'{_minutos(p.get("retraso_alerta_s"))}</td></tr>' for f, p in pruebas)
    # Solo las variantes, no el caso original (ya está en la matriz de arriba).
    casos_var = [(f, c) for f in filas if f["medida"]
                 for c in f["medida"]["casos"] if c["id"] != "original"]
    variantes = "".join(
        f'<tr><td>{escape(f["nombre"])}</td><td>{escape(c["nombre"])}</td>'
        f'<td class="n">{_estado_html(c["veredicto"])}</td></tr>' for f, c in casos_var)
    pilladas = sum(c["veredicto"] == DETECTADO for _, c in casos_var)
    resumen_var = (f"De {len(casos_var)} formas distintas de conseguir un efecto parecido, "
                   f"las reglas detectan {pilladas}." if casos_var
                   else "Sin medir todavía.")
    bien = sum(f["estado"] in (DETECTADO, HUECO) for f in filas)
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Simulacro: estado de las detecciones</title><style>{ESTILO}</style></head><body>
<h1>{bien} de {len(filas)} ataques detectados</h1>
<p class="suave">Cada estado sale del último ataque real contra un laboratorio de Azure.
Si la regla cambia después, deja de contar hasta repetir el ataque.</p>
<h2>Técnicas de MITRE ATT&amp;CK</h2><div class="matriz">{"".join(columnas)}</div>
<h2>Variantes</h2><p class="suave">{resumen_var} Una regla resiste si detecta también el ataque hecho de otra forma.</p>
<div class="tabla"><table><thead><tr><th>Ataque</th><th>Otra forma de hacerlo</th><th>Resultado</th></tr></thead>
<tbody>{variantes or '<tr><td colspan="3">Sin medir todavía</td></tr>'}</tbody></table></div>
<h2>Historial</h2><div class="tabla"><table><thead><tr><th>Fecha</th><th>Ataque</th><th>Resultado</th>
<th>El registro tardó</th><th>La alerta tardó</th></tr></thead><tbody>{historial}</tbody></table></div>
</body></html>
"""


def informe(filas: list[dict]) -> str:
    bien = sum(f["estado"] in (DETECTADO, HUECO) for f in filas)
    fechas = [p["inicio"] for f in filas for p in f["pruebas"]]
    medidos = [r for f in filas for r in f["pruebas"] + f["casos"]]
    tiempos = [r["retraso_alerta_s"] for r in medidos if r.get("retraso_alerta_s")]
    lineas = ["# Informe para dirección", "",
              "> Lo genera `simulacro publicar` con los resultados de los ataques. No lo edites a mano.",
              "", f"**{bien} de {len(filas)} ataques hacen saltar la alerta.**"]
    if fechas:
        lineas.append(f"Pruebas del {_fecha(min(fechas))} al {_fecha(max(fechas))}, "
                      "en un laboratorio propio de Azure.")
    if tiempos:
        lineas.append(f"Cuando la alerta saltó, tardó entre "
                      f"{_minutos(min(tiempos))} y {_minutos(max(tiempos))}.")
    variantes = [c for f in filas if f["medida"]
                 for c in f["medida"]["casos"] if c["id"] != "original"]
    if variantes:
        pilladas = sum(c["veredicto"] == DETECTADO for c in variantes)
        lineas.append(f"Además se probaron {len(variantes)} variantes, otras formas de conseguir "
                      f"un efecto parecido: las reglas detectan {pilladas}.")
    lineas += ["", "## Qué requiere atención", ""]
    pendientes = [f for f in filas if f["estado"] != DETECTADO]
    for f in pendientes:
        lineas.append(f"- **{f['nombre']}**: {ESTADOS[f['estado']][1].lower()}.")
        if f["estado"] == HUECO:
            lineas += [f"  - Se escapa: {c['nombre']}." for c in f["medida"]["casos"]
                       if c["veredicto"] == NO_DETECTADO]
    if not pendientes:
        lineas.append("Nada pendiente en los ataques probados.")
    lineas += ["", "## Qué se probó", "",
               "| Ataque | Resultado | Qué arriesga la empresa | Qué hacer si salta |", "|---|---|---|---|"]
    lineas += [f"| {f['nombre']} | {ESTADOS[f['estado']][1]} | {f['riesgo']} | {f['accion']} |"
               for f in filas]
    lineas += ["", "## Relación con la normativa", "",
               "Este informe orienta: no certifica el cumplimiento de ninguna norma.", "",
               "| Norma | Qué pide | Qué aporta esta prueba |", "|---|---|---|",
               "| ENS, `op.mon.1` | Detección de intrusión | Comprueba con ataques reales que las alertas saltan |",
               "| ENS, `op.exp.7` | Gestión de incidentes | Mide cuánto tarda en llegar el aviso |",
               "| ENS, `op.exp.8` | Registro de la actividad | Comprueba que el registro llega, y cuánto tarda |",
               "| NIS2, artículo 21 | Medidas de gestión de riesgos, también para evaluar su eficacia | "
               "Da una prueba repetible de la eficacia de las alertas |", "",
               "- **ENS:** [Real Decreto 311/2022](https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191), anexo II.",
               "- **NIS2:** Directiva (UE) 2022/2555. A 1 de enero de 2027, la legislación consolidada del BOE "
               "no recoge ninguna ley española que la transponga.", "",
               "## Límites", "",
               "- Es un laboratorio con poca actividad: no mide cuántas falsas alarmas habría en una empresa.",
               "- Que se detecten estos ataques no significa que se detecten otros, ni todas sus variantes.",
               "- Sin probar: el enlace a un almacenamiento firmado con identidad de usuario.",
               "- La alerta avisa, pero no detiene el ataque.", ""]
    return "\n".join(lineas)


def publicar(destino: Path = RAIZ / "docs") -> list[Path]:
    filas = reunir(leer_resultados())
    salida = [destino / "panel.html", destino / "INFORME.md"]
    salida[0].write_text(panel(filas), encoding="utf-8")
    salida[1].write_text(informe(filas), encoding="utf-8")
    return salida

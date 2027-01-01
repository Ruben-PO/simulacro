"""El evaluador: ¿saltó la alerta de ESTE ataque, y cuánto tardó?

No basta con ver "una alerta": hay que demostrar que la causó el ataque. Azure
da a cada operación un CorrelationId, la regla lo copia dentro de la alerta y
aquí se comprueba que coinciden.
"""

import json
import time
from datetime import datetime, timedelta

from .catalogo import ENTRA, Ataque, a_kql, leer_regla, tabla

DETECTADO = "detectado"
NO_DETECTADO = "no_detectado"      # el registro llegó y la regla no saltó
SIN_REGISTRO = "sin_registro"      # el registro no llegó: no se puede juzgar la regla

MARGEN = timedelta(seconds=30)     # diferencia entre relojes

# La auditoría de Entra ID marca sus eventos con el momento en que los procesa,
# no el de la llamada: puede ir uno o dos minutos por detrás. Como la ventana se
# calcula una sola vez, un margen corto dejaría el evento fuera para siempre.
MARGEN_ENTRA_ANTES = timedelta(minutes=2)
MARGEN_ENTRA_DESPUES = timedelta(minutes=15)

# Azure Activity tarda de 3 a 20 minutos en llegar. Con los 5 minutos por
# defecto, la regla miraría una ventana que ya ha pasado y no vería nada.
RETRASO_REGISTROS = "1h"
FRECUENCIA = "5m"

TACTICAS = {"impact": "Impact", "persistence": "Persistence", "execution": "Execution",
            "exfiltration": "Exfiltration", "privilege-escalation": "PrivilegeEscalation"}


def cuerpo_regla(ataque: Ataque) -> dict:
    """La regla Sigma en el formato que pide la API de Sentinel."""
    detalles = {"Correlacion": "CorrelationId"}
    if tabla(ataque.regla) != ENTRA:
        detalles["Grupo"] = "ResourceGroup"
    regla = leer_regla(ataque.regla)
    tacticas = [TACTICAS[e.name] for e in regla.tags if e.name in TACTICAS]
    consulta = (
        f"{a_kql(ataque.regla)}\n"
        # Se mira una hora atrás, pero cada evento cuenta solo cuando llega:
        # así no se pierden los que tardan ni se repiten las alertas.
        f"| where ingestion_time() > ago({FRECUENCIA})"
    )
    return {
        "kind": "Scheduled",
        "properties": {
            "displayName": regla.title,
            "description": regla.description or "",
            "severity": regla.level.name.capitalize(),
            "enabled": True,
            "tactics": tacticas,
            "query": consulta,
            "queryFrequency": f"PT{FRECUENCIA.upper()}",
            "queryPeriod": f"PT{RETRASO_REGISTROS.upper()}",
            "triggerOperator": "GreaterThan",
            "triggerThreshold": 0,
            "suppressionDuration": "PT1H",
            "suppressionEnabled": False,
            "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
            "customDetails": detalles,
        },
    }


def _fecha(texto: str) -> datetime:
    return datetime.fromisoformat(texto.replace("Z", "+00:00"))


def consulta_rastro(ataque: Ataque, inicio: str, fin: str) -> str:
    es_entra = tabla(ataque.regla) == ENTRA
    antes = MARGEN_ENTRA_ANTES if es_entra else MARGEN
    despues = MARGEN_ENTRA_DESPUES if es_entra else MARGEN
    desde = (_fecha(inicio) - antes).isoformat()
    hasta = (_fecha(fin) + despues).isoformat()
    momento = f"| where TimeGenerated between (datetime({desde}) .. datetime({hasta}))\n"
    if es_entra:
        objetivo = (f"| where tostring(TargetResources) contains '{ataque.objetivo}'\n"
                    if ataque.objetivo else "")
        return (
            f"AuditLogs\n{momento}"
            # startswith: Entra ID deja un espacio al final de algunos nombres.
            f"| where OperationName startswith '{ataque.operacion}'\n{objetivo}"
            "| project TimeGenerated, Llegada=ingestion_time(), CorrelationId, Result"
        )
    return (
        f"AzureActivity\n{momento}"
        f"| where OperationNameValue =~ '{ataque.operacion}'\n"
        f"| where ResourceGroup startswith '{ataque.prefijo_grupo}'\n"
        "| project TimeGenerated, Llegada=ingestion_time(), CorrelationId, ActivityStatusValue"
    )


def consulta_alertas(titulo: str, inicio: str) -> str:
    # SecurityAlert no existe hasta la primera alerta; isfuzzy evita el error.
    vacia = "datatable(TimeGenerated:datetime, AlertName:string, ExtendedProperties:string)[]"
    titulo = titulo.replace("\\", "\\\\").replace("'", "\\'")
    return (
        f"union isfuzzy=true ({vacia}), SecurityAlert\n"
        f"| where TimeGenerated >= datetime({_fecha(inicio).isoformat()})\n"
        f"| where AlertName == '{titulo}'\n"
        "| project TimeGenerated, ExtendedProperties"
    )


def juzgar(rastro: list[dict], alertas: list[dict]) -> dict:
    """Compara el rastro del ataque con las alertas. Sin red: fácil de probar."""
    if not rastro:
        return {"veredicto": SIN_REGISTRO}
    ocurrio = min(_fecha(e["TimeGenerated"]) for e in rastro)
    llego = min(_fecha(e["Llegada"]) for e in rastro)
    resultado = {
        "veredicto": NO_DETECTADO,
        "retraso_registro_s": round((llego - ocurrio).total_seconds()),
    }
    ids = {e["CorrelationId"].lower() for e in rastro if e.get("CorrelationId")}
    propias = [
        a for a in alertas
        if any(i in (a.get("ExtendedProperties") or "").lower() for i in ids)
    ]
    if propias:
        alerta = min(_fecha(a["TimeGenerated"]) for a in propias)
        resultado["veredicto"] = DETECTADO
        resultado["retraso_alerta_s"] = round((alerta - ocurrio).total_seconds())
    return resultado


def evaluar(azure, ataque: Ataque, ejecucion: dict, limite_min: int = 45,
            pausa_s: int = 60, reloj=time.monotonic, dormir=time.sleep) -> dict:
    """Pregunta hasta que salte la alerta o se acabe el tiempo."""
    titulo = leer_regla(ataque.regla).title
    limite = reloj() + limite_min * 60
    while True:
        rastro = azure.consultar(consulta_rastro(ataque, ejecucion["inicio"], ejecucion["fin"]))
        alertas = azure.consultar(consulta_alertas(titulo, ejecucion["inicio"])) if rastro else []
        juicio = juzgar(rastro, alertas)
        print(f"  {ataque.id}: {juicio['veredicto']}", flush=True)
        if juicio["veredicto"] == DETECTADO or reloj() >= limite:
            return {**ejecucion, "nombre": ataque.nombre, "regla": titulo, **juicio}
        dormir(pausa_s)


def resumen_markdown(r: dict) -> str:
    frases = {
        DETECTADO: "✅ **Detectado.** La alerta saltó y corresponde a este ataque.",
        NO_DETECTADO: "❌ **No detectado.** Azure registró el ataque, pero la alerta no saltó.",
        SIN_REGISTRO: "⚠️ **Sin conclusión.** El registro no llegó a tiempo; "
                      "esto no dice nada de la regla.",
    }

    def minutos(clave: str) -> str:
        return f"{r[clave] / 60:.1f} min" if clave in r else "—"

    return "\n".join([
        f"## Simulacro: {r['nombre']}", "", frases[r["veredicto"]], "",
        "| Dato | Valor |", "|---|---|",
        f"| Técnica | `{r['ataque']}` |", f"| Regla | {r['regla']} |",
        f"| Ataque lanzado (UTC) | {r['inicio'][:19]} |",
        f"| El registro tardó | {minutos('retraso_registro_s')} |",
        f"| La alerta tardó | {minutos('retraso_alerta_s')} |", "",
    ])


def guardar(resultado: dict, carpeta) -> None:
    carpeta.mkdir(parents=True, exist_ok=True)
    (carpeta / "resultado.json").write_text(
        json.dumps(resultado, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (carpeta / "resumen.md").write_text(resumen_markdown(resultado), encoding="utf-8")

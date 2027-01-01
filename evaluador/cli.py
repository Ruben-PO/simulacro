"""Órdenes de Simulacro. `simulacro --help` las lista."""

import argparse
import json
import re
import sys
from pathlib import Path

from . import evaluar as ev
from .ataque import atacar
from .azure import Azure, ErrorAzure
from .catalogo import ACTIVIDAD, ENTRA, a_kql, buscar_ataque, cargar_ataques, leer_regla, tabla
from .sin_azure import falsos_conocidos, reglas_huerfanas, ruta_kql, validar_ataque

CODIGOS = {ev.DETECTADO: 0, ev.NO_DETECTADO: 1, ev.SIN_REGISTRO: 2}
_GUID = re.compile(r"\b[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I)
_CORREO = re.compile(r"[\w.+%-]+@[\w-]+(\.[\w-]+)+")
# El dominio de una cuenta personal suele llevar el nombre de su dueño.
_DOMINIO = re.compile(r"\b[\w-]+\.onmicrosoft\.com\b", re.I)
_IP = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")
# Solo estas columnas salen de Azure. Otras, como Claims o InitiatedBy, llevan el
# nombre completo de la persona y no se podrían anonimizar con seguridad.
COLUMNAS = {
    ACTIVIDAD: "TimeGenerated, OperationName, OperationNameValue, ActivityStatusValue, "
               "ResourceGroup, CorrelationId, Caller, CallerIpAddress, _ResourceId",
    ENTRA: "TimeGenerated, OperationName, Result, Category, LoggedByService, "
           "CorrelationId, TargetResources=tostring(TargetResources)",
}


def anonimizar(texto: str) -> str:
    """Quita identificadores, correos, dominios e IP. Aun así, revísalo antes de publicar."""
    vistos: dict[str, str] = {}

    def guid(m: re.Match) -> str:
        # El mismo GUID recibe siempre el mismo sustituto, para no romper relaciones.
        return vistos.setdefault(
            m[0].lower(), f"00000000-0000-0000-0000-{len(vistos) + 1:012d}")

    texto = _CORREO.sub("persona@ejemplo.com", _GUID.sub(guid, texto))
    return _IP.sub("192.0.2.1", _DOMINIO.sub("ejemplo.onmicrosoft.com", texto))


def validar(_args) -> int:
    malos = 0
    for ataque in cargar_ataques():
        fallos = validar_ataque(ataque)
        print(f"{'FALLO' if fallos else 'OK   '} {ataque.id}")
        for fallo in fallos:
            print(f"      - {fallo}")
        if conocidos := falsos_conocidos(ataque):
            print(f"      aviso: {len(conocidos)} falsos positivos conocidos")
        malos += bool(fallos)
    for regla in reglas_huerfanas():
        print(f"FALLO {regla}: ningún ataque la pone a prueba")
        malos += 1
    return 1 if malos else 0


def convertir(_args) -> int:
    for ataque in cargar_ataques():
        destino = ruta_kql(ataque.regla)
        destino.write_text(a_kql(ataque.regla) + "\n", encoding="utf-8")
        print(destino)
    return 0


def instalar(args) -> int:
    ataque, azure = buscar_ataque(args.ataque), Azure()
    azure.comprobar_laboratorio()
    azure.retirar_regla(leer_regla(ataque.regla).title)
    azure.instalar_regla(ev.cuerpo_regla(ataque))
    print("Regla instalada en Sentinel")
    return 0


def retirar(args) -> int:
    ataque, azure = buscar_ataque(args.ataque), Azure()
    azure.comprobar_laboratorio()
    print(f"Reglas retiradas de Sentinel: {azure.retirar_regla(leer_regla(ataque.regla).title)}")
    return 0


def lanzar(args) -> int:
    ataque = buscar_ataque(args.ataque)
    Azure().comprobar_laboratorio()
    ejecucion = atacar(ataque)
    args.salida.mkdir(parents=True, exist_ok=True)
    (args.salida / "ejecucion.json").write_text(json.dumps(ejecucion, indent=2) + "\n")
    return 0


def evaluar(args) -> int:
    ataque, azure = buscar_ataque(args.ataque), Azure()
    ejecucion = json.loads((args.salida / "ejecucion.json").read_text())
    if ejecucion["ataque"] != ataque.id:
        raise ValueError(f"ejecucion.json es de {ejecucion['ataque']}, no de {ataque.id}")
    resultado = ev.evaluar(azure, ataque, ejecucion, limite_min=args.limite)
    ev.guardar(resultado, args.salida)
    print(ev.resumen_markdown(resultado))
    return CODIGOS[resultado["veredicto"]]


def capturar(args) -> int:
    ataque, azure = buscar_ataque(args.ataque), Azure()
    ejecucion = json.loads((args.salida / "ejecucion.json").read_text())
    consulta = ev.consulta_rastro(ataque, ejecucion["inicio"], ejecucion["fin"])
    filas = azure.consultar(f"{consulta.rsplit(chr(10), 1)[0]}\n| project {COLUMNAS[tabla(ataque.regla)]}")
    for fila in filas:
        if fila.get("CallerIpAddress"):
            fila["CallerIpAddress"] = "192.0.2.1"  # también cubre IPv6
    texto = json.dumps({"origen": "captura real anonimizada", "eventos": filas},
                       indent=2, ensure_ascii=False)
    destino = args.salida / "ataque.json"
    destino.write_text(anonimizar(texto) + "\n", encoding="utf-8")
    print(f"{len(filas)} eventos en {destino}. Revísalo antes de moverlo a pruebas/registros.")
    return 0


def barrer(_args) -> int:
    azure = Azure()
    azure.comprobar_laboratorio()
    restos = sorted({g for a in cargar_ataques() if a.prefijo_grupo
                     for g in azure.grupos(a.prefijo_grupo)})
    for grupo in restos:
        print(f"Borrando {grupo}")
        azure.borrar_grupo(grupo)
    print("No quedaba nada" if not restos else f"Borrados: {len(restos)}")
    return 0


def main() -> None:
    p = argparse.ArgumentParser(prog="simulacro", description=__doc__)
    sub = p.add_subparsers(required=True, metavar="orden")

    def orden(nombre, funcion, ayuda, con_ataque=False, con_salida=False):
        s = sub.add_parser(nombre, help=ayuda)
        s.set_defaults(funcion=funcion)
        if con_ataque:
            s.add_argument("ataque", help="por ejemplo azure.impact.resource-lock")
        if con_salida:
            s.add_argument("--salida", type=Path, default=Path("salida"))
        return s

    orden("validar", validar, "prueba las reglas con registros guardados, sin Azure")
    orden("convertir", convertir, "regenera reglas/kql a partir de las reglas Sigma")
    orden("instalar", instalar, "instala la regla del ataque en Sentinel", True)
    orden("atacar", lanzar, "lanza el ataque y limpia sus recursos", True, True)
    e = orden("evaluar", evaluar, "comprueba si saltó la alerta", True, True)
    e.add_argument("--limite", type=int, default=45, help="minutos de espera")
    orden("capturar", capturar, "guarda los registros del ataque, anonimizados", True, True)
    orden("retirar", retirar, "quita la regla de Sentinel", True)
    orden("barrer", barrer, "borra los restos de ataques anteriores")

    args = p.parse_args()
    try:
        sys.exit(args.funcion(args))
    except (ErrorAzure, ValueError, RuntimeError) as error:
        sys.exit(f"Error: {error}")

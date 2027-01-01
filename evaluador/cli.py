"""Órdenes de Simulacro. `simulacro --help` las lista."""

import argparse
import json
import re
import sys
from pathlib import Path

from . import evaluar as ev
from .ataque import atacar
from .azure import Azure, ErrorAzure
from .catalogo import (ACTIVIDAD, ENTRA, a_kql, buscar_ataque, cargar_ataques,
                        como_ataque, leer_regla, tabla)
from .publicar import archivar, huella, publicar, ultimo_original
from .sin_azure import falsos_conocidos, reglas_huerfanas, ruta_kql, validar_ataque
from .variante import lanzar_variante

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


def resistencia(args) -> int:
    ataque, azure = buscar_ataque(args.ataque), Azure()
    if not ataque.variantes:
        raise ValueError(f"{ataque.id} no tiene variantes")
    azure.comprobar_laboratorio()
    titulo = leer_regla(ataque.regla).title
    azure.retirar_regla(titulo)
    azure.instalar_regla(ev.cuerpo_regla(ataque))
    casos = []
    try:
        if args.reutilizar_original:
            previo = ultimo_original(ataque.id, huella(ataque.regla))
            if not previo:
                raise ValueError("no hay un original detectado con esta regla en resultados/; "
                                 "lánzalo sin --reutilizar-original")
            casos.append({"id": "original", "nombre": ataque.nombre,
                          "ejecucion": {"inicio": previo["inicio"]},
                          "resuelto": {k: previo[k] for k in
                                       ("inicio", "veredicto", "retraso_registro_s", "retraso_alerta_s")
                                       if k in previo}})
        else:
            ej = atacar(ataque)
            casos.append({"id": "original", "nombre": ataque.nombre, "ataque": ataque,
                          "ejecucion": {**ej, "ataque": ataque.id}})
        for v in ataque.variantes:
            ej = lanzar_variante(azure, v)
            atq = como_ataque(ataque, v)
            casos.append({"id": v.id, "nombre": v.nombre, "ataque": atq,
                          "ejecucion": {**ej, "ataque": atq.id}})
        resultado = ev.resistencia(azure, ataque, casos, limite_min=args.limite)
    finally:
        azure.retirar_regla(titulo)
    args.salida.mkdir(parents=True, exist_ok=True)
    (args.salida / "resistencia.json").write_text(
        json.dumps(resultado, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.salida / "resistencia.md").write_text(ev.resumen_resistencia_markdown(resultado))
    print(ev.resumen_resistencia_markdown(resultado))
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


def guardar_resultado(args) -> int:
    ataque = buscar_ataque(args.ataque)
    resultado = json.loads(args.archivo.read_text(encoding="utf-8"))
    if resultado["ataque"] != ataque.id:
        raise ValueError(f"{args.archivo} es de {resultado['ataque']}, no de {ataque.id}")
    print(archivar(resultado, ataque.regla))
    return 0


def publicar_todo(_args) -> int:
    for archivo in publicar():
        print(archivo)
    return 0


def barrer(_args) -> int:
    azure = Azure()
    azure.comprobar_laboratorio()
    prefijos = {x.prefijo_grupo for a in cargar_ataques() for x in (a, *a.variantes)}
    restos = sorted({g for p in prefijos if p for g in azure.grupos(p)})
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
    r = orden("resistencia", resistencia, "mide cuántas variantes detecta la regla", True, True)
    r.add_argument("--limite", type=int, default=20, help="minutos de espera")
    r.add_argument("--reutilizar-original", action="store_true",
                   help="usa el último original detectado de resultados/ en vez de relanzarlo")
    orden("capturar", capturar, "guarda los registros del ataque, anonimizados", True, True)
    g = orden("archivar", guardar_resultado, "añade un resultado al historial público", True)
    g.add_argument("archivo", type=Path, help="resultado.json o resistencia.json")
    orden("publicar", publicar_todo, "genera docs/panel.html y docs/INFORME.md")
    orden("retirar", retirar, "quita la regla de Sentinel", True)
    orden("barrer", barrer, "borra los restos de ataques anteriores")

    args = p.parse_args()
    try:
        sys.exit(args.funcion(args))
    except (ErrorAzure, ValueError, RuntimeError) as error:
        sys.exit(f"Error: {error}")

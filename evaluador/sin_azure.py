"""Prueba las reglas con registros guardados. Es la puerta de cada cambio."""

import json
import sqlite3
from pathlib import Path

from .catalogo import REGISTROS, REGLAS, Ataque, a_kql, a_sql, cargar_ataques


def eventos_detectados(sql: str, eventos: list[dict]) -> list[dict]:
    """Ejecuta la regla sobre los eventos y devuelve los que hace saltar."""
    columnas = sorted({clave for evento in eventos for clave in evento})
    # NOCASE porque la consulta KQL tampoco distingue mayúsculas (=~, in~).
    definicion = ", ".join(f'"{c}" TEXT COLLATE NOCASE' for c in columnas)
    with sqlite3.connect(":memory:") as bd:
        bd.row_factory = sqlite3.Row
        bd.execute(f"CREATE TABLE logs ({definicion})")
        bd.executemany(
            f"INSERT INTO logs VALUES ({', '.join('?' * len(columnas))})",
            [[evento.get(c) for c in columnas] for evento in eventos],
        )
        return [dict(fila) for fila in bd.execute(sql)]


def _leer(ruta: Path) -> list[dict]:
    if not ruta.is_file():
        return []
    return json.loads(ruta.read_text(encoding="utf-8"))["eventos"]


def ruta_kql(regla: Path) -> Path:
    return REGLAS / "kql" / f"{regla.stem}.kql"


def validar_ataque(ataque: Ataque) -> list[str]:
    """Devuelve la lista de fallos; vacía si la detección aguanta."""
    fallos = []
    malos = _leer(REGISTROS / ataque.id / "ataque.json")
    normales = _leer(REGISTROS / ataque.id / "normal.json")
    if not malos:
        fallos.append("faltan registros del ataque (ataque.json)")
    if not normales:
        fallos.append("faltan registros normales (normal.json)")
    if fallos:
        return fallos

    sql = a_sql(ataque.regla)
    try:
        saltan = eventos_detectados(sql, malos)
        falsos = eventos_detectados(sql, normales)
    except sqlite3.OperationalError as error:
        return [f"la regla usa una columna que no está en los registros: {error}"]
    if not saltan:
        fallos.append("la regla NO detecta el ataque")
    for evento in falsos:
        fallos.append(f"falso positivo: {evento.get('OperationNameValue')}")

    kql = ruta_kql(ataque.regla)
    if not kql.is_file() or kql.read_text(encoding="utf-8").strip() != a_kql(ataque.regla).strip():
        fallos.append(f"{kql.name} no está al día: ejecuta «simulacro convertir»")
    return fallos


def falsos_conocidos(ataque: Ataque) -> list[dict]:
    """Actividad legítima que hace saltar la regla porque el registro no la distingue.

    Se guarda aparte de normal.json para contarla en vez de esconderla.
    """
    eventos = _leer(REGISTROS / ataque.id / "falsos-conocidos.json")
    return eventos_detectados(a_sql(ataque.regla), eventos) if eventos else []


def reglas_huerfanas() -> list[str]:
    """Reglas que ningún ataque pone a prueba."""
    probadas = {ataque.regla.name for ataque in cargar_ataques()}
    return sorted(
        r.name for r in REGLAS.glob("*.yml")
        if not r.name.startswith("mapeo_") and r.name not in probadas
    )

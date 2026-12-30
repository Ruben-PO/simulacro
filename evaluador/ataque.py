"""Lanza un ataque con Stratus Red Team y anota cuándo ocurrió."""

import re
import subprocess
import time
from datetime import datetime, timezone

from .catalogo import Ataque

# Limpiar también borra el bloqueo, y deja el mismo rastro que el ataque. Esta
# pausa separa los dos en el tiempo para que el evaluador no los confunda.
PAUSA_ANTES_DE_LIMPIAR = 60


def ahora() -> str:
    return datetime.now(timezone.utc).isoformat()


def tapar_enlaces(linea: str) -> str:
    """Quita la firma de los enlaces SAS.

    Algunos ataques escriben en pantalla un enlace que da acceso a los datos,
    y los registros de GitHub Actions de este repositorio son públicos.
    """
    return re.sub(r"https?://[^\s\"']+\?[^\s\"']+", "[enlace oculto]", linea)


def _stratus(orden: str, id_ataque: str) -> None:
    ejecucion = ["stratus", orden, id_ataque]
    with subprocess.Popen(ejecucion, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace") as proceso:
        for linea in proceso.stdout:
            print(tapar_enlaces(linea), end="", flush=True)
    if proceso.returncode:
        raise subprocess.CalledProcessError(proceso.returncode, ejecucion)


def atacar(ataque: Ataque, pausa: int = PAUSA_ANTES_DE_LIMPIAR) -> dict:
    """Prepara, ataca y limpia. La limpieza se hace aunque el ataque falle."""
    try:
        _stratus("warmup", ataque.id)
        inicio = ahora()
        _stratus("detonate", ataque.id)
        fin = ahora()
        time.sleep(pausa)
    finally:
        _stratus("cleanup", ataque.id)
    return {"ataque": ataque.id, "inicio": inicio, "fin": fin}

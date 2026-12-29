"""Lanza un ataque con Stratus Red Team y anota cuándo ocurrió."""

import subprocess
import time
from datetime import datetime, timezone

from .catalogo import Ataque

# Limpiar también borra el bloqueo, y deja el mismo rastro que el ataque. Esta
# pausa separa los dos en el tiempo para que el evaluador no los confunda.
PAUSA_ANTES_DE_LIMPIAR = 60


def ahora() -> str:
    return datetime.now(timezone.utc).isoformat()


def _stratus(orden: str, id_ataque: str) -> None:
    subprocess.run(["stratus", orden, id_ataque], check=True)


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

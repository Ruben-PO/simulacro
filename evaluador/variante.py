"""Lanzadores de variantes: mismo daño, otra operación, para medir la resistencia.

Stratus no trae estas variantes. Cada una crea y limpia lo suyo, siempre con un
grupo de recursos cuyo nombre empieza por el prefijo obligatorio, para que el
barrido pueda recogerlo si algo falla.
"""

import time
import uuid
from datetime import datetime, timezone

API_GRUPOS = "2021-04-01"
API_BLOQUEOS = "2016-09-01"
PAUSA = 60


def _ahora() -> str:
    return datetime.now(timezone.utc).isoformat()


def rebajar_bloqueo(azure, prefijo: str) -> dict:
    """Rebaja un bloqueo ReadOnly a CanNotDelete (locks/write), no lo borra.

    El recurso sigue sin poder borrarse, pero ya se puede modificar: se pierde
    parte de la protección sin un solo locks/delete.
    """
    grupo = f"{prefijo}{uuid.uuid4().hex[:8]}"
    ruta_grupo = f"/resourceGroups/{grupo}"
    bloqueo = f"{ruta_grupo}/providers/Microsoft.Authorization/locks/candado"
    try:
        # Preparación: un grupo con un bloqueo ReadOnly, como el que protege datos.
        azure.arm("PUT", ruta_grupo, API_GRUPOS,
                  {"location": "westus", "tags": {"simulacro": "variante"}})
        azure.arm("PUT", bloqueo, API_BLOQUEOS, {"properties": {"level": "ReadOnly"}})
        # Crear el bloqueo también es locks/write: esta pausa lo deja fuera de la
        # ventana del evaluador, que si no lo confundiría con el ataque.
        time.sleep(PAUSA)
        inicio = _ahora()
        # Detonación: rebajarlo.
        azure.arm("PUT", bloqueo, API_BLOQUEOS, {"properties": {"level": "CanNotDelete"}})
        fin = _ahora()
    finally:
        azure.borrar_grupo(grupo)
    return {"inicio": inicio, "fin": fin, "prefijo_grupo": prefijo}


LANZADORES = {"rebajar_bloqueo": rebajar_bloqueo}


def lanzar_variante(azure, variante) -> dict:
    lanzador = LANZADORES[variante.lanzador]
    return lanzador(azure, variante.prefijo_grupo)

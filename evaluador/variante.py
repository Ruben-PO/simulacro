"""Lanzadores de variantes: mismo daño, otra operación, para medir la resistencia.

Stratus no trae estas variantes. Cada una crea y limpia lo suyo, siempre con un
grupo de recursos cuyo nombre empieza por el prefijo obligatorio, para que el
barrido pueda recogerlo si algo falla.
"""

import time
import uuid
from datetime import datetime, timedelta, timezone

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


API_COMPUTE = "2023-07-01"
API_DISCO = "2023-04-02"  # discos y snapshots usan otra serie de versiones
API_RED = "2023-09-01"
API_STORAGE = "2023-01-01"
# Los recursos de cálculo van a West US, donde la suscripción tiene cupo (es donde
# Stratus crea los suyos). La actividad llega a Sentinel igual: el registro de
# Azure Activity es de toda la suscripción, no de una región.
REGION = "westus"
TAMANO_VM = "Standard_D2as_v7"  # el que esta suscripción acepta; se borra en minutos


def _esperar(azure, ruta: str, version: str, estados=("Succeeded",), limite: int = 600):
    """Sondea un recurso hasta que termina de aprovisionarse."""
    fin = time.time() + limite
    while time.time() < fin:
        estado = azure.arm("GET", ruta, version).get("properties", {}).get("provisioningState")
        if estado in estados:
            return
        if estado == "Failed":
            raise RuntimeError(f"{ruta} falló al aprovisionarse")
        time.sleep(15)
    raise RuntimeError(f"{ruta} no llegó a {estados} en {limite} s")


def _grupo(azure, prefijo: str) -> tuple[str, str]:
    grupo = f"{prefijo}{uuid.uuid4().hex[:8]}"
    ruta = f"/resourceGroups/{grupo}"
    azure.arm("PUT", ruta, API_GRUPOS,
              {"location": REGION, "tags": {"simulacro": "variante"}})
    return grupo, ruta


def instantanea_de_disco(azure, prefijo: str) -> dict:
    """Exporta una instantánea del disco, no el disco (snapshots/beginGetAccess).

    Saca los mismos datos que exportar el disco, pero con otra operación: una
    regla que solo mire discos no ve la instantánea.
    """
    grupo, rg = _grupo(azure, prefijo)
    try:
        disco = f"{rg}/providers/Microsoft.Compute/disks/origen"
        azure.arm("PUT", disco, API_DISCO, {"location": REGION, "sku": {"name": "Standard_LRS"},
                  "properties": {"creationData": {"createOption": "Empty"}, "diskSizeGB": 4}})
        _esperar(azure, disco, API_DISCO)
        snap = f"{rg}/providers/Microsoft.Compute/snapshots/copia"
        azure.arm("PUT", snap, API_DISCO, {"location": REGION, "properties": {
                  "creationData": {"createOption": "Copy",
                                   "sourceResourceId": f"/subscriptions/{azure.suscripcion}{disco}"}}})
        _esperar(azure, snap, API_DISCO)
        inicio = _ahora()
        azure.arm("POST", f"{snap}/beginGetAccess", API_DISCO,
                  {"access": "Read", "durationInSeconds": 3600})
        fin = _ahora()
        # Cerrar el acceso: mientras siga abierto, la instantánea no se puede borrar.
        azure.arm("POST", f"{snap}/endGetAccess", API_DISCO)
    finally:
        azure.borrar_grupo(grupo)
    return {"inicio": inicio, "fin": fin, "prefijo_grupo": prefijo}


def sas_de_cuenta(azure, prefijo: str) -> dict:
    """Pide un SAS con ListAccountSas, no las claves con listKeys.

    Un SAS da acceso a los datos igual que las claves, pero se genera con otra
    operación: la regla que vigila listKeys no lo ve.
    """
    grupo, rg = _grupo(azure, prefijo)
    try:
        cuenta = f"srtvar{uuid.uuid4().hex[:10]}"
        ruta = f"{rg}/providers/Microsoft.Storage/storageAccounts/{cuenta}"
        azure.arm("PUT", ruta, API_STORAGE, {"location": REGION, "kind": "StorageV2",
                  "sku": {"name": "Standard_LRS"}, "properties": {}})
        _esperar(azure, ruta, API_STORAGE)
        inicio = _ahora()
        azure.arm("POST", f"{ruta}/ListAccountSas", API_STORAGE, {
            "signedServices": "b", "signedResourceTypes": "o", "signedPermission": "r",
            "signedProtocol": "https",
            "signedExpiry": (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")})
        fin = _ahora()
    finally:
        azure.borrar_grupo(grupo)
    return {"inicio": inicio, "fin": fin, "prefijo_grupo": prefijo}


def orden_con_runcommands(azure, prefijo: str) -> dict:
    """Ejecuta una orden con runCommands/write en vez de runCommand/action.

    La regla ya cubre las dos operaciones: esta variante comprueba que así es.
    """
    grupo, rg = _grupo(azure, prefijo)
    clave = uuid.uuid4().hex + "Aa1!"
    try:
        red = f"{rg}/providers/Microsoft.Network/virtualNetworks/red"
        azure.arm("PUT", red, API_RED, {"location": REGION, "properties": {
                  "addressSpace": {"addressPrefixes": ["10.0.0.0/16"]},
                  "subnets": [{"name": "sub", "properties": {"addressPrefix": "10.0.0.0/24"}}]}})
        _esperar(azure, red, API_RED)
        subred = f"/subscriptions/{azure.suscripcion}{red}/subnets/sub"
        nic = f"{rg}/providers/Microsoft.Network/networkInterfaces/nic"
        azure.arm("PUT", nic, API_RED, {"location": REGION, "properties": {"ipConfigurations": [
                  {"name": "ip", "properties": {"subnet": {"id": subred},
                   "privateIPAllocationMethod": "Dynamic"}}]}})
        _esperar(azure, nic, API_RED)
        vm = f"{rg}/providers/Microsoft.Compute/virtualMachines/labvm"
        azure.arm("PUT", vm, API_COMPUTE, {"location": REGION, "properties": {
                  "hardwareProfile": {"vmSize": TAMANO_VM},
                  "storageProfile": {"imageReference": {"publisher": "Canonical",
                      "offer": "0001-com-ubuntu-server-jammy", "sku": "22_04-lts-gen2", "version": "latest"},
                      "osDisk": {"createOption": "FromImage",
                                 "managedDisk": {"storageAccountType": "Standard_LRS"}}},
                  "osProfile": {"computerName": "labvm", "adminUsername": "azureuser",
                                "adminPassword": clave},
                  "networkProfile": {"networkInterfaces": [
                      {"id": f"/subscriptions/{azure.suscripcion}{nic}"}]}}})
        _esperar(azure, vm, API_COMPUTE, limite=900)
        time.sleep(90)  # que el agente de la máquina esté listo para ejecutar la orden
        inicio = _ahora()
        orden = f"{vm}/runCommands/orden"
        azure.arm("PUT", orden, API_COMPUTE, {"location": REGION,
                  "properties": {"source": {"script": "echo simulacro"}, "asyncExecution": True}})
        # Esperar a que la orden acabe bien: si se borra la máquina antes, queda en
        # «Cancel» y la regla —que exige éxito— no saltaría, falseando la prueba.
        _esperar(azure, orden, API_COMPUTE)
        fin = _ahora()
    finally:
        azure.borrar_grupo(grupo)
    return {"inicio": inicio, "fin": fin, "prefijo_grupo": prefijo}


LANZADORES.update({"instantanea_de_disco": instantanea_de_disco,
                   "sas_de_cuenta": sas_de_cuenta,
                   "orden_con_runcommands": orden_con_runcommands})

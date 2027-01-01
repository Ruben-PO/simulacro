"""Lo mínimo para hablar con Azure, usando la sesión de Azure CLI."""

import json
import os
import subprocess
import time
import urllib.error
import urllib.request
import uuid

ARM = "https://management.azure.com"
LOGS = "https://api.loganalytics.io"
API_SENTINEL = "2025-09-01"
GRUPO = "rg-simulacro"
AREA = "log-simulacro"


class ErrorAzure(RuntimeError):
    def __init__(self, codigo: int, mensaje: str):
        super().__init__(f"Azure respondió {codigo}: {mensaje}")
        self.codigo = codigo


class Azure:
    def __init__(self, suscripcion: str | None = None):
        self.suscripcion = suscripcion or os.environ.get("AZURE_SUBSCRIPTION_ID", "")
        if not self.suscripcion:
            raise SystemExit("Falta la variable AZURE_SUBSCRIPTION_ID")
        self._tokens: dict[str, str] = {}

    def token(self, recurso: str) -> str:
        if recurso not in self._tokens:
            try:
                self._tokens[recurso] = subprocess.run(
                    ["az", "account", "get-access-token", "--resource", recurso,
                     "--subscription", self.suscripcion,
                     "--query", "accessToken", "-o", "tsv"],
                    check=True, capture_output=True, text=True,
                ).stdout.strip()
            except FileNotFoundError:
                raise SystemExit("No encuentro Azure CLI (az)") from None
            except subprocess.CalledProcessError as error:
                raise SystemExit(f"No hay sesión en Azure: {error.stderr.strip()}") from None
        return self._tokens[recurso]

    def _pedir(self, metodo: str, url: str, recurso: str, cuerpo: dict | None = None) -> dict:
        try:
            return self._enviar(metodo, url, recurso, cuerpo)
        except ErrorAzure as error:
            if error.codigo != 401:
                raise
            # El token caduca durante las esperas largas: se pide otro una vez.
            self._tokens.pop(recurso, None)
            return self._enviar(metodo, url, recurso, cuerpo)

    def _enviar(self, metodo: str, url: str, recurso: str, cuerpo: dict | None) -> dict:
        peticion = urllib.request.Request(
            url, method=metodo,
            data=json.dumps(cuerpo).encode() if cuerpo is not None else None,
            headers={"Authorization": f"Bearer {self.token(recurso)}",
                     "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(peticion, timeout=60) as respuesta:
                return json.loads(respuesta.read() or b"{}")
        except urllib.error.HTTPError as error:
            raise ErrorAzure(error.code, error.read().decode(errors="replace")[:800]) from None

    def arm(self, metodo: str, ruta: str, version: str, cuerpo: dict | None = None) -> dict:
        url = f"{ARM}/subscriptions/{self.suscripcion}{ruta}?api-version={version}"
        return self._pedir(metodo, url, ARM, cuerpo)

    @property
    def _area(self) -> str:
        return (f"/resourceGroups/{GRUPO}/providers/Microsoft.OperationalInsights"
                f"/workspaces/{AREA}")

    def comprobar_laboratorio(self) -> None:
        """Se niega a seguir si la suscripción no es la del laboratorio.

        Terraform pone esta etiqueta. Sin ella no se ataca ni se borra nada:
        es lo que evita lanzar un ataque con la sesión equivocada abierta.
        """
        try:
            grupo = self.arm("GET", f"/resourceGroups/{GRUPO}", "2021-04-01")
        except ErrorAzure as error:
            raise SystemExit(f"Esta suscripción no es el laboratorio: {error}") from None
        if (grupo.get("tags") or {}).get("simulacro") != "laboratorio":
            raise SystemExit(f"{GRUPO} no lleva la etiqueta simulacro=laboratorio. No sigo.")

    def consultar(self, kql: str) -> list[dict]:
        area = self.arm("GET", self._area, "2023-09-01")["properties"]["customerId"]
        datos = self._pedir("POST", f"{LOGS}/v1/workspaces/{area}/query", LOGS, {"query": kql})
        tabla = datos["tables"][0]
        nombres = [columna["name"] for columna in tabla["columns"]]
        # strict: si una fila no trae tantos valores como columnas, mejor fallar
        # que emparejar mal los datos en silencio.
        return [dict(zip(nombres, fila, strict=True)) for fila in tabla["rows"]]

    @property
    def _reglas(self) -> str:
        return f"{self._area}/providers/Microsoft.SecurityInsights/alertRules"

    def instalar_regla(self, cuerpo: dict) -> None:
        # Identificador nuevo cada vez: Sentinel responde 409 si se reutiliza
        # el de una regla borrada hace poco.
        self.arm("PUT", f"{self._reglas}/{uuid.uuid4()}", API_SENTINEL, cuerpo)

    def retirar_regla(self, titulo: str) -> int:
        """Borra todas las reglas con ese título, también las de ejecuciones cortadas."""
        reglas = self.arm("GET", self._reglas, API_SENTINEL)["value"]
        sobran = [r["name"] for r in reglas if r["properties"].get("displayName") == titulo]
        for nombre in sobran:
            self.arm("DELETE", f"{self._reglas}/{nombre}", API_SENTINEL)
        return len(sobran)

    def grupos(self, prefijo: str) -> list[str]:
        url = f"{ARM}/subscriptions/{self.suscripcion}/resourceGroups?api-version=2021-04-01"
        nombres = []
        while url:
            pagina = self._pedir("GET", url, ARM)
            nombres += [grupo["name"] for grupo in pagina["value"]]
            url = pagina.get("nextLink")
        return [n for n in nombres if n.lower().startswith(prefijo.lower())]

    def borrar_grupo(self, nombre: str, espera: int = 900) -> None:
        """Quita los bloqueos y borra el grupo, esperando a que desaparezca."""
        bloqueos = f"/resourceGroups/{nombre}/providers/Microsoft.Authorization/locks"
        for bloqueo in self.arm("GET", bloqueos, "2016-09-01")["value"]:
            url = f"{ARM}{bloqueo['id']}?api-version=2016-09-01"
            self._pedir("DELETE", url, ARM)
        limite = time.monotonic() + espera
        pedido = False
        while time.monotonic() < limite:
            try:
                if pedido:
                    self.arm("GET", f"/resourceGroups/{nombre}", "2021-04-01")
                else:
                    self.arm("DELETE", f"/resourceGroups/{nombre}", "2021-04-01")
                    pedido = True
            except ErrorAzure as error:
                if error.codigo == 404:
                    return
                # 409: el bloqueo recién quitado tarda unos minutos en soltar.
                if error.codigo != 409:
                    raise
            time.sleep(15)
        raise RuntimeError(f"{nombre} sigue existiendo tras {espera} s: bórralo a mano")

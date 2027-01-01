"""Lee los ataques (YAML) y convierte las reglas Sigma a KQL y a SQL."""

from dataclasses import dataclass
from pathlib import Path

import yaml
from sigma.backends.kusto import KustoBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule

RAIZ = Path(__file__).resolve().parent.parent
ATAQUES = RAIZ / "ataques"
REGLAS = RAIZ / "reglas"
REGISTROS = RAIZ / "pruebas" / "registros"
ACTIVIDAD, ENTRA = "AzureActivity", "AuditLogs"
TABLAS = {"activitylogs": ACTIVIDAD, "auditlogs": ENTRA}

# Todo lo que crea Stratus empieza de una de estas formas. Es también el freno
# del barrido: sin él, un error en un YAML podría borrar grupos ajenos al ataque.
PREFIJOS_PERMITIDOS = ("stratus-", "srt-")


@dataclass(frozen=True)
class Variante:
    """Otra forma de hacer el mismo daño, que puede esquivar la regla.

    No la lanza Stratus: cada una tiene su propio lanzador en variante.py.
    """
    id: str
    nombre: str
    operacion: str
    lanzador: str
    prefijo_grupo: str | None = None
    objetivo: str | None = None


@dataclass(frozen=True)
class Ataque:
    id: str
    nombre: str
    regla: Path
    operacion: str
    prefijo_grupo: str | None = None  # los ataques a Entra ID no siempre crean un grupo
    objetivo: str | None = None       # texto que identifica a la víctima en Entra ID
    espera_tras_preparar: int = 0  # segundos
    variantes: tuple[Variante, ...] = ()


def cargar_ataque(ruta: Path) -> Ataque:
    datos = yaml.safe_load(ruta.read_text(encoding="utf-8"))
    ataque = Ataque(
        id=datos["id"],
        nombre=datos["nombre"],
        regla=REGLAS / datos["regla"],
        operacion=datos["rastro"]["operacion"],
        prefijo_grupo=datos["rastro"].get("prefijo_grupo"),
        objetivo=datos["rastro"].get("objetivo"),
        espera_tras_preparar=datos.get("espera_tras_preparar", 0),
        variantes=tuple(
            Variante(
                id=v["id"], nombre=v["nombre"], lanzador=v["lanzador"],
                operacion=v["rastro"]["operacion"],
                prefijo_grupo=v["rastro"].get("prefijo_grupo"),
                objetivo=v["rastro"].get("objetivo"),
            )
            for v in datos.get("variantes", [])
        ),
    )
    if ataque.id != ruta.stem:
        raise ValueError(f"{ruta.name}: el id «{ataque.id}» no coincide con el archivo")
    grupos = [ataque.prefijo_grupo] + [v.prefijo_grupo for v in ataque.variantes]
    for prefijo in grupos:
        if prefijo is not None and not prefijo.startswith(PREFIJOS_PERMITIDOS):
            permitidos = " o ".join(PREFIJOS_PERMITIDOS)
            raise ValueError(f"{ruta.name}: prefijo_grupo debe empezar por {permitidos}")
    if not ataque.regla.is_file():
        raise ValueError(f"{ruta.name}: no existe la regla {ataque.regla.name}")
    if tabla(ataque.regla) == ACTIVIDAD and ataque.prefijo_grupo is None:
        raise ValueError(f"{ruta.name}: falta prefijo_grupo")
    return ataque


def como_ataque(ataque: Ataque, variante: Variante) -> Ataque:
    """La variante, vista como un ataque: misma regla, otra operación y grupo."""
    from dataclasses import replace
    return replace(ataque, id=f"{ataque.id}::{variante.id}", nombre=variante.nombre,
                   operacion=variante.operacion, prefijo_grupo=variante.prefijo_grupo,
                   objetivo=variante.objetivo, variantes=())


def cargar_ataques() -> list[Ataque]:
    return [cargar_ataque(ruta) for ruta in sorted(ATAQUES.glob("*.yml"))]


def buscar_ataque(id_ataque: str) -> Ataque:
    for ataque in cargar_ataques():
        if ataque.id == id_ataque:
            return ataque
    raise ValueError(f"No hay ningún ataque «{id_ataque}» en {ATAQUES}")


def _coleccion(regla: Path) -> SigmaCollection:
    return SigmaCollection.from_yaml(regla.read_text(encoding="utf-8"))


def _mapeo() -> ProcessingPipeline:
    return ProcessingPipeline.from_yaml(
        (REGLAS / "mapeo_azure.yml").read_text(encoding="utf-8")
    )


def leer_regla(regla: Path) -> SigmaRule:
    return _coleccion(regla).rules[0]


def tabla(regla: Path) -> str:
    """La tabla de Sentinel que lee la regla, según su «logsource»."""
    return TABLAS[leer_regla(regla).logsource.service]


def a_kql(regla: Path) -> str:
    """La consulta que se instala en Sentinel.

    El segundo pipeline comprueba que cada columna existe en la tabla: si falta
    un campo en el mapeo, la conversión falla aquí y no en Azure.
    """
    origen = tabla(regla)
    pipeline = _mapeo() + azure_monitor_pipeline(query_table=origen)
    consulta = KustoBackend(processing_pipeline=pipeline).convert(_coleccion(regla))[0]
    if origen == ENTRA:
        # Es una columna dinámica: sin pasarla a texto, buscar comillas no funciona.
        consulta = consulta.replace(
            f"{ENTRA}\n", f"{ENTRA}\n| extend TargetResources = tostring(TargetResources)\n", 1)
    return consulta


def a_sql(regla: Path) -> str:
    """La misma regla y el mismo mapeo en SQL, para probarla sin Azure."""
    return sqliteBackend(processing_pipeline=_mapeo()).convert(_coleccion(regla))[0]

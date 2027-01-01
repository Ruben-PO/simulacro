# Simulacro

[![Comprobar reglas](https://github.com/Ruben-PO/simulacro/actions/workflows/comprobar.yml/badge.svg)](https://github.com/Ruben-PO/simulacro/actions/workflows/comprobar.yml)

**Español** · [English](README.en.md)

Un simulacro de incendio para la nube: ataca un laboratorio de Azure con técnicas reales, comprueba si salta la alerta y bloquea los cambios que rompen una detección.

> **Estado:** primera detección comprobada con un ataque real el 29 de diciembre de 2026. Fase 1 terminada, y fase 2 en marcha con 5 de 10 ataques: un solo botón instala la regla, ataca, comprueba la alerta y limpia.

| Ataque | Ejecución | El registro tardó | La alerta tardó | Veredicto |
|---|---|---|---|---|
| Borrar un bloqueo | A mano, 29 dic 2026 | 4,1 min | 10,0 min | Detectado |
| Borrar un bloqueo | Desde GitHub, 29 dic 2026 | 7,9 min | 10,7 min | Detectado |
| Exportar un disco | A mano, 30 dic 2026 | 2,5 min | 9,2 min | Detectado |
| Puerta trasera en una identidad | A mano, 1 ene 2027 | 8,7 min | 12,3 min | Detectado |
| Ejecutar órdenes en una máquina | A mano, 1 ene 2027 | 2,8 min | 12,5 min | Detectado |
| Ejecutar código con una extensión | A mano, 1 ene 2027 | 5,7 min | 12,3 min | Detectado |

## El problema

Muchas empresas tienen alertas, pero no saben si funcionan: nadie las prueba hasta que hay un incidente, y un cambio pequeño puede romperlas sin que nadie lo note.

## Cómo funciona

```mermaid
flowchart LR
    A[Cambio en GitHub] --> B{¿La regla detecta<br/>el ataque guardado?}
    B -- No --> X[Se bloquea]
    B -- Sí --> C[Se acepta]
    C -. a mano .-> D[Stratus ataca<br/>el laboratorio]
    D --> E[Azure Activity]
    E --> F[Regla en Sentinel]
    F --> G{Evaluador}
    G --> H[Veredicto<br/>y tiempos]
    D --> I[Limpieza, siempre]
```

| Cuándo | Qué se comprueba | Dónde |
|---|---|---|
| En cada cambio | La regla detecta el ataque guardado y calla con la actividad normal | GitHub, sin Azure |
| Al pulsar el botón | Se lanza el ataque y la alerta salta de verdad en Sentinel | Laboratorio de Azure |

El evaluador da uno de tres veredictos:

- **Detectado:** la alerta saltó y lleva el mismo `CorrelationId` que el ataque.
- **No detectado:** Azure registró el ataque y la regla no saltó.
- **Sin conclusión:** el registro no llegó a tiempo, así que no se puede juzgar la regla.

## Falsos positivos conocidos

Azure no registra en qué emisor confía una credencial federada. Por eso, conectar GitHub con Azure deja el mismo rastro que la puerta trasera, y la regla salta en los dos casos. Los dos que dejó este laboratorio están guardados, y `validar` los cuenta en vez de esconderlos.

## La puerta en acción

En [esta propuesta](https://github.com/Ruben-PO/simulacro/pull/4) la regla del disco busca `Completed` en vez de `Success`. Parece correcto, pero dejaría de detectar el robo de un disco. La comprobación falla y GitHub no deja incorporarla.

## Probarlo sin Azure

```bash
uv sync
uv run simulacro validar
uv run pytest
```

Necesitas [uv](https://docs.astral.sh/uv/). Para ver la puerta en acción, cambia `LOCKS/DELETE` por otra cosa en `reglas/azure_activity_bloqueo_eliminado.yml` y repite `validar`.

## Carpetas

```
infra/      Terraform de la base del laboratorio
ataques/    un YAML por ataque: qué regla lo cubre y qué rastro deja
reglas/     reglas Sigma, su mapeo a Azure Activity y el KQL generado
evaluador/  Python: compara ataques y alertas
pruebas/    registros guardados y tests
docs/       plan revisado y puesta en marcha
```

Para montar el laboratorio: [docs/PUESTA-EN-MARCHA.md](docs/PUESTA-EN-MARCHA.md). El plan completo: [docs/PLAN.md](docs/PLAN.md).

## Aviso

Lanza ataques reales. Úsalo solo en una suscripción propia y vacía. El programa se niega a atacar si no encuentra la etiqueta `simulacro=laboratorio` que pone Terraform.

## Licencia

[MIT](LICENSE)

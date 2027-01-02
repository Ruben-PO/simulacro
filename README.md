# Simulacro

[![Comprobar reglas](https://github.com/Ruben-PO/simulacro/actions/workflows/comprobar.yml/badge.svg)](https://github.com/Ruben-PO/simulacro/actions/workflows/comprobar.yml)

**Español** · [English](README.en.md)

Un simulacro de incendio para la nube: ataca un laboratorio de Azure con técnicas reales, comprueba si salta la alerta y bloquea los cambios que rompen una detección.

> **Estado:** proyecto terminado, con las tres fases cerradas. Los 10 ataques del plan se detectan con un ataque real; un solo botón instala la regla, ataca, comprueba la alerta y limpia (los cinco de Entra ID, a mano). En cuatro de ellos se prueba además una variante, para ver si la regla resiste. Los resultados alimentan un panel y un informe para dirección. Primera detección: 29 de diciembre de 2026.
>
> El laboratorio se desmontó en enero de 2027 para no dejar recursos encendidos, así que el botón está desactivado. Se puede volver a montar con la [guía](docs/PUESTA-EN-MARCHA.md). Las pruebas sin nube siguen en marcha con cada cambio.

| Ataque | Ejecución | El registro tardó | La alerta tardó | Veredicto |
|---|---|---|---|---|
| Borrar un bloqueo | A mano, 29 dic 2026 | 4,1 min | 10,0 min | Detectado |
| Borrar un bloqueo | Desde GitHub, 29 dic 2026 | 7,9 min | 10,7 min | Detectado |
| Exportar un disco | A mano, 30 dic 2026 | 2,5 min | 9,2 min | Detectado |
| Puerta trasera en una identidad | A mano, 1 ene 2027 | 8,7 min | 12,3 min | Detectado |
| Ejecutar órdenes en una máquina | A mano, 1 ene 2027 | 2,8 min | 12,5 min | Detectado |
| Ejecutar código con una extensión | A mano, 1 ene 2027 | 5,7 min | 12,3 min | Detectado |
| Generar un enlace a un almacenamiento | A mano, 1 ene 2027 | 7,3 min | 11,9 min | Detectado |
| Añadir una contraseña a una aplicación | A mano, 1 ene 2027 | 3,9 min | 9,0 min | Detectado |
| Añadir una contraseña a una entidad de servicio | A mano, 1 ene 2027 | 3,5 min | 9,0 min | Detectado |
| Puerta trasera en una aplicación (FIC) | A mano, 1 ene 2027 | 2,4 min | 12,4 min | Detectado |
| Tomar el control de todas las suscripciones | A mano, 1 ene 2027 | 2,8 min | 5,1 min | Detectado |

**Variantes.** Probar cuatro ataques por otra vía, con un efecto parecido, destapó tres puntos ciegos. Dos se cerraron ampliando la regla; el del bloqueo se deja a propósito:

| Regla | Variante probada | Antes | Ahora |
|---|---|---|---|
| Ejecutar órdenes en una máquina | `runCommands/write` en vez de `runCommand` | Detectada | Detectada |
| Exportar un disco | Exportar una instantánea del disco | Se escapaba | **Detectada** |
| Generar un enlace a un almacenamiento | Pedir un SAS de la cuenta, sin las claves | Se escapaba | **Detectada** |
| Borrar un bloqueo | Rebajarlo a «no borrar» (`locks/write`) | Se escapa | Se escapa (a propósito) |

El bloqueo no se cubre porque crear un bloqueo legítimo es la misma operación (`locks/write`): la regla saltaría también con ellos. Rebajarlo permite modificar el recurso, pero no borrarlo. La «resistencia» de una regla —cuántas de esas formas detecta— la mide `simulacro resistencia` con ataques reales.

Queda sin probar el enlace firmado con identidad de usuario, que no pide las claves ni usa `ListAccountSas`.

El historial completo, con los intentos fallidos, está en [`resultados/`](resultados/). De ahí salen el [informe para dirección](docs/INFORME.md) y el panel (`docs/panel.html`, se abre en el navegador).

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

Hay actividad legítima que deja el mismo rastro que un ataque. Está guardada en `falsos-conocidos.json`, y `validar` la cuenta en vez de esconderla.

- **Credencial federada:** conectar GitHub con Azure hace saltar la regla. Azure Activity no dice en qué emisor se confía; la auditoría de Entra ID sí.
- **Claves de un almacenamiento:** Terraform las pidió 8 veces para crear y borrar uno solo.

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
resultados/ historial de ataques reales, también los fallidos
docs/       plan revisado y puesta en marcha
```

Para montar el laboratorio: [docs/PUESTA-EN-MARCHA.md](docs/PUESTA-EN-MARCHA.md). El plan completo: [docs/PLAN.md](docs/PLAN.md).

## Aviso

Lanza ataques reales. Úsalo solo en una suscripción propia y vacía. El programa se niega a atacar si no encuentra la etiqueta `simulacro=laboratorio` que pone Terraform.

## Licencia

[MIT](LICENSE)

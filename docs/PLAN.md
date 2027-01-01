# Plan y decisiones

Qué he cambiado de mi idea inicial al ponerme a construirla, y por qué. El objetivo y las tres fases se mantienen.

## Qué cambia y por qué

### Problemas que he encontrado

| Idea inicial | Problema | Solución |
|---|---|---|
| Convertir la regla con `sigma-cli` | El conversor no conoce Azure Activity y falla | Mapeo propio en `reglas/mapeo_azure.yml` |
| Instalar `sigma-cli` sin más | Las últimas versiones no son compatibles con el conversor de KQL | Versiones fijadas en `pyproject.toml` |
| La regla filtra solo por operación | Cada borrado deja varios eventos: alertas repetidas, y también por intentos fallidos | Solo cuenta el evento de éxito |
| «¿Hay alerta para este ataque?» | La limpieza de Stratus también borra un bloqueo y haría saltar la misma alerta | Se compara el `CorrelationId` del ataque, dentro de su ventana de tiempo |
| Permisos mínimos, sin concretar | `Contributor` no puede borrar bloqueos | Se añade el rol `Locks Contributor` |
| GitHub entra con OIDC | Los repositorios creados desde el 15 de julio de 2026 usan otro formato de identificador | La configuración ya usa el nuevo |

### Diseño

**El laboratorio no se crea desde cero cada vez.** La base (Log Analytics, Sentinel, identidades) se queda; lo que se ataca se crea y se borra en cada ejecución. Tres motivos:

- La prueba gratuita de Sentinel vale para 20 áreas de trabajo por cuenta: con una nueva por ejecución se agotaría en 20.
- El nombre de un área borrada queda reservado 14 días.
- Azure Activity es gratis en Sentinel también después de los 31 días, así que la base en reposo no debería costar nada. Las auditorías de Entra ID sí se cobran.

**La puerta usa registros guardados, no el ataque real.** Mi primera idea era lanzar todos los ataques en cada cambio, pero Azure Activity tarda de 3 a 20 minutos en llegar, y Sentinel añade unos 10 más.

**Hay un tercer veredicto, «sin conclusión».** Si el registro no llega, la regla no ha fallado.

### Las variantes de la fase 3

Es el cambio más importante, porque es lo que distingue al proyecto. Portal, Azure CLI, PowerShell y API acaban en la misma operación de Azure, con el mismo registro. La regla las detectaría todas y la resistencia saldría siempre 100 %. El ritmo tampoco afecta a una regla que mira un solo evento.

Una variante útil consigue **lo mismo con otra operación**:

| Ataque | Variante que puede escaparse |
|---|---|
| Borrar un bloqueo | Rebajarlo de `ReadOnly` a `CanNotDelete`: es `locks/write`, no `locks/delete` |
| `vm-run-command` | Usar `runCommands/write` en vez de `runCommand/action` |
| `disk-export` | Hacer una instantánea del disco y exportar la instantánea |
| `storage-sas-export` | Un SAS firmado con identidad de usuario, que no pide las claves de la cuenta |

La primera se escapa de la regla actual, comprobado el 1 de enero de 2027. No es exactamente el mismo daño: el recurso se puede modificar, pero sigue sin poder borrarse.

### Correcciones por ataque

- **2, `storage-sas-export`:** generar el SAS no deja rastro en Azure Activity. Lo que se ve es `listKeys`, que muchas herramientas legítimas llaman a diario: tendrá muchos falsos positivos. En el ataque 3, Terraform la llamó 8 veces solo para crear y borrar un almacenamiento.
- **3, `backdoor-managed-identity-fic`:**
  - Se lanza solo a mano. La preparación asigna un rol de Entra ID, y dar ese poder a GitHub sería peor que el ataque.
  - Azure Activity no dice en qué emisor se confía; la auditoría de Entra ID sí, también para identidades administradas. Conectar GitHub con Azure deja el mismo rastro que la puerta trasera: los dos casos de este laboratorio están en `falsos-conocidos.json`, y `validar` los cuenta. No los excluyo por nombre: sería un punto ciego justo en las identidades con más permisos.
  - Stratus escribe en pantalla los tokens robados. El programa los tapa.
- **5 y 6:** nombres confirmados con `stratus list` 2.39.0. Son las dos que crean una máquina virtual: 0,199 $ por hora en West US, a 1 de enero de 2027.
- **5, `vm-run-command`:** la regla ya cubre también `runCommands/write`, la variante que puede escaparse. Falta comprobarla con un ataque real en la fase 3.
- **6, `vm-custom-script-extension`:** Azure Activity no dice el tipo de extensión, solo el nombre, y ese lo elige el atacante. La regla salta con todas.
- **7 a 9:** la auditoría de Entra ID no pide licencia de pago; los inicios de sesión sí (P1 o P2). La identidad atacante necesitará permisos sobre toda la cuenta de Entra.
- **10:** la lanza un administrador global. Se hará a mano, sin dar ese permiso a GitHub.

### Normativa

- **ENS:** además de los artículos 24 y 25, el informe citará las medidas concretas del anexo II: `op.mon.1` (detección de intrusión), `op.exp.8` (registro de la actividad) y `op.exp.7` (gestión de incidentes). Es lo que mira un auditor.
- **NIS2:** a 22 de diciembre de 2026 España no había publicado la ley que la transpone, según una fuente no oficial. El informe debe decirlo, y hay que comprobarlo en el BOE antes de publicarlo.

### Otros

- Desde el 31 de marzo de 2027 Sentinel solo se maneja desde el portal de Defender.
- 1Password usa Threatest, de Datadog, para lanzar los ataques y comprobar el SIEM. Simulacro añade la puerta sin nube, las variantes y el informe para dirección (estas dos, en la fase 3).
- `droid` valida, convierte e instala reglas. No he visto en su presentación que lance ataques: esa es otra diferencia.

## Estado

### Fase 1: un ataque de principio a fin

- [x] Estructura del repositorio
- [x] Terraform de la base, aplicado
- [x] Regla Sigma y conversión a KQL
- [x] Evaluador con pruebas
- [x] Flujos de GitHub
- [x] Cuenta de Azure
- [x] Primer ataque real: detectado a los 10 minutos
- [x] Registros reales en las pruebas
- [x] Un botón lo hace todo: detectado en 10,7 minutos y sin restos

### Fase 2: diez ataques y bloqueo automático

La puerta funciona con los diez ataques y `main` está protegida. **Fase 2 cerrada.** Los diez se han detectado con un ataque real; los tiempos están en el README.

- [x] GitHub rechaza una regla estropeada a propósito: [propuesta 4](https://github.com/Ruben-PO/simulacro/pull/4)
- [x] 1, `resource-lock`
- [x] 2, `storage-sas-export`: 8 falsos positivos conocidos, todos de Terraform
- [x] 3, `backdoor-managed-identity-fic`
- [x] 4, `disk-export`
- [x] 5, `vm-run-command`
- [x] 6, `vm-custom-script-extension`
- [x] 7, `backdoor-application`
- [x] 8, `backdoor-application-sp`
- [x] 9, `backdoor-application-fic`
- [x] 10, `root-user-access-administrator`

Lo que enseñaron los ataques a Entra ID (7 a 10):

- La **auditoría de Entra ID se envía con la licencia gratuita**; solo los inicios de sesión piden P1 o P2. El laboratorio envía a Sentinel únicamente `AuditLogs`.
- Justo después de activar ese envío **se perdieron eventos**: dos ataques de las 15:02 no llegaron nunca a Sentinel. El veredicto correcto fue «sin conclusión», y hubo que repetirlos.
- El nombre de la operación del ataque 7 **acaba en un espacio**: comparar el nombre exacto no funciona.
- Añadir y quitar una credencial comparten operación y ambos llevan el `KeyIdentifier`; la regla distingue la adición porque la credencial pasa de vacía a llena.
- La auditoría de Entra ID **sí guarda el emisor** de una credencial federada, que Azure Activity no registra (ataque 3).

### Fase 3: variantes, panel e informe

- [x] Medir la resistencia de una regla con ataques reales
- [x] Rebajar un bloqueo: **se escapa**. Resistencia de la regla 1: 1 de 2
- [ ] **Decisión pendiente (de Rubén): endurecer las reglas con puntos ciegos.** Tres de cuatro se escapan:
  - Bloqueo → `locks/write`: cubrirlo daría falsos positivos, porque crear un bloqueo legítimo es la misma operación. Mejor dejarlo documentado.
  - Disco → instantánea (`snapshots/beginGetAccess`): cubrirlo es limpio y de bajo riesgo; exportar una instantánea es tan sospechoso como exportar el disco.
  - Almacenamiento → `ListAccountSas`: cubrirlo es limpio; pedir un SAS de la cuenta es tan sospechoso como pedir las claves.
- [x] `runCommands/write`: **la caza** (la regla ya la cubría; confirmado con ataque real, 2 de 2)
- [x] Instantánea de disco: **se escapa** (la regla solo mira discos, no instantáneas)
- [x] SAS de la cuenta (`ListAccountSas`) en vez de `listKeys`: **se escapa**
- [x] `resistencia --reutilizar-original`: evita relanzar el original cuando la limpieza de Stratus falla
- [x] Panel e informe generados desde `resultados/`
- [x] Un «detectado» caduca si la regla cambia después de la prueba

## Lo que enseñó el primer ataque real

- El borrado deja dos eventos, `Start` y `Success`, con el mismo `CorrelationId`.
- `OperationName` llega vacío: una regla que usara esa columna no saltaría nunca.
- La limpieza de Stratus disparó una segunda alerta idéntica, 3 segundos después de la buena. Sin comparar el `CorrelationId`, no se podrían distinguir.
- El registro tardó 4,1 minutos y la alerta 10. El límite de 45 minutos deja margen de sobra.
- Una suscripción nueva no puede crear recursos en cualquier región: West Europe la rechazó. Spain Central la acepta, pero no aparece entre las regiones de Sentinel.

## Fuentes

[Retraso de los registros](https://learn.microsoft.com/azure/azure-monitor/logs/data-ingestion-time) · [Costes de Sentinel](https://learn.microsoft.com/azure/sentinel/billing) · [Reglas y retraso](https://learn.microsoft.com/azure/sentinel/ingestion-delay) · [Borrar un área](https://learn.microsoft.com/azure/azure-monitor/logs/delete-workspace) · [Permisos de bloqueos](https://learn.microsoft.com/azure/azure-resource-manager/management/lock-resources) · [OIDC de GitHub](https://docs.github.com/en/actions/reference/security/oidc) · [Licencias de Entra ID](https://learn.microsoft.com/azure/sentinel/connect-azure-active-directory) · [Portal de Sentinel](https://techcommunity.microsoft.com/t5/microsoft-sentinel-blog/update-new-timeline-for-transitioning-sentinel-experience-to/ba-p/4490464) · [ENS](https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191) · [NIS2 en España](https://nis-solutions.eu/countries/spain/) · [1Password](https://1password.com/blog/ai-driven-adversary-emulation) · [droid](https://github.com/certeu/droid)

# Informe para dirección

> Lo genera `simulacro publicar` con los resultados de los ataques. No lo edites a mano.

**10 de 10 ataques hacen saltar la alerta.**
Pruebas del 29/12/2026 al 01/01/2027, en un laboratorio propio de Azure.
En la última prueba de cada ataque, la alerta tardó entre 5,1 min y 12,5 min.
Probando además otras formas de conseguir lo mismo, las reglas detectan 1 de 4.

## Qué requiere atención

- **Exportar un disco con un enlace**: detectado, con un hueco.
  - Se escapa: Exportar una instantánea del disco.
- **Generar un enlace a un almacenamiento**: detectado, con un hueco.
  - Se escapa: Pedir un SAS de la cuenta en vez de las claves.
- **Borrar un bloqueo de recursos**: detectado, con un hueco.
  - Se escapa: Rebajar el bloqueo de solo lectura a «no borrar».

## Qué se probó

| Ataque | Resultado | Qué arriesga la empresa | Qué hacer si salta |
|---|---|---|---|
| Ejecutar código con una extensión | Detectado | Alguien instala código en un servidor con el máximo permiso | Aislar la máquina y retirar la extensión |
| Ejecutar órdenes en una máquina | Detectado | Alguien ejecuta órdenes en un servidor con el máximo permiso | Aislar la máquina y revisar la orden ejecutada |
| Exportar un disco con un enlace | Detectado, con un hueco | Alguien puede descargar un disco entero con sus datos | Revocar el acceso al disco y averiguar quién lo pidió |
| Generar un enlace a un almacenamiento | Detectado, con un hueco | Con las claves se pueden leer o copiar los datos del almacenamiento | Renovar las claves y revisar los accesos |
| Borrar un bloqueo de recursos | Detectado, con un hueco | Se pierde la protección que impide borrar copias o datos | Reponer el bloqueo y revisar qué se borró después |
| Dejar una puerta trasera en una identidad | Detectado | Un tercero puede entrar sin contraseña como una identidad de la empresa | Quitar la confianza añadida y revisar qué hizo la identidad |
| Tomar el control de todas las suscripciones | Detectado | Una sola cuenta pasa a controlar los permisos de todas las suscripciones | Retirar el acceso y comprobar que la cuenta no está robada |
| Dejar una puerta trasera en una aplicación | Detectado | Un tercero puede entrar sin contraseña como una aplicación | Quitar la confianza añadida y revisar los accesos |
| Añadir una contraseña a una entidad de servicio | Detectado | El atacante conserva el acceso con una credencial poco visible | Borrar la credencial y revisar los accesos de la aplicación |
| Añadir una contraseña a una aplicación | Detectado | El atacante conserva el acceso con la contraseña de una aplicación | Borrar la credencial y revisar los accesos de la aplicación |

## Relación con la normativa

Este informe orienta: no certifica el cumplimiento de ninguna norma.

| Norma | Qué pide | Qué aporta esta prueba |
|---|---|---|
| ENS, `op.mon.1` | Detección de intrusión | Comprueba con ataques reales que las alertas saltan |
| ENS, `op.exp.7` | Gestión de incidentes | Mide cuánto tarda en llegar el aviso |
| ENS, `op.exp.8` | Registro de la actividad | Comprueba que el registro llega, y cuánto tarda |
| NIS2, artículo 21 | Medidas de gestión de riesgos, también para evaluar su eficacia | Da una prueba repetible de la eficacia de las alertas |

- **ENS:** [Real Decreto 311/2022](https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191), anexo II.
- **NIS2:** Directiva (UE) 2022/2555. A 1 de enero de 2027, la legislación consolidada del BOE no recoge ninguna ley española que la transponga.

## Límites

- Es un laboratorio con poca actividad: no mide cuántas falsas alarmas habría en una empresa.
- Que se detecten estos ataques no significa que se detecten otros.
- La alerta avisa, pero no detiene el ataque.

# AXYRON-CYBER-CORE — ARPS IMPLEMENTATION MASTER PLAN

## Objetivo general

Implementar AXYRON Atomic Recovery & Protection System (ARPS) en este repositorio, sobre `main`, reutilizando Security Kernel, Policy Engine, Identity, Permissions, Secrets, Audit y Licensing. No duplicar módulos ni reemplazar implementaciones funcionales sin justificación.

ARPS debe detectar manipulaciones, bloquear operaciones comprometidas, realizar limpieza selectiva y recuperar Cyber-Core únicamente mediante autorización administrativa firmada Ed25519.

## Reglas obligatorias

1. Trabajar exclusivamente en `main`; no crear ramas.
2. No modificar código fuera del alcance de la carrera autorizada.
3. No eliminar funcionalidades existentes ni introducir dependencias innecesarias.
4. No simular integraciones ni declarar implementada una interfaz/adaptador sin integración real.
5. No aumentar progreso por documentación, cosmética o funcionalidades planificadas.
6. Completar y verificar cada carrera antes de iniciar la siguiente.
7. Mantener Python 3.12 y compatibilidad con las plataformas declaradas.
8. Actualizar README y progreso solo con resultados demostrados.
9. No usar GitHub Actions ni CI durante estas carreras.
10. No desplegar ni modificar Railway sin autorización expresa.
11. No publicar secretos, claves privadas ni credenciales.
12. Antes de cada carrera, inspeccionar `main` y evitar sobrescribir cambios ajenos.
13. La limpieza automática solo puede ocurrir ante manipulación confirmada y afectar exclusivamente componentes propios; fallos de red/licencia desconocida nunca desencadenan borrado indiscriminado.

## Secuencia de carreras ARPS

### Carrera ARPS 1 — Inventario y contratos de seguridad

**Objetivo:** identificar qué componentes existentes se reutilizan y fijar contratos técnicos.

- Auditar Security Kernel, Policy Engine, Licensing/Runtime Gate, Identity/Permissions, Secrets/Audit Trail, procesos, servicios e instaladores.
- Identificar dependencias circulares y verificaciones incompletas.
- Definir interfaces, estados y transiciones ARPS.

**Entregables:** matriz de componentes existentes/pendientes, diagrama de arquitectura, contratos, matriz de riesgos y plan de integración.

**Aceptación:** componentes y dependencias identificados; contratos coherentes con la arquitectura existente.

### Carrera ARPS 2 — Integrity Guardian

**Objetivo:** detectar modificaciones no autorizadas de forma verificable.

- Manifiestos firmados de archivos críticos.
- SHA-256 y firmas Ed25519.
- Detección de sustitución de ejecutables/bibliotecas y cambios de configuración crítica.
- Verificación al inicio y durante ejecución.
- Distinguir actualizaciones oficiales de manipulación.
- Registrar evidencias.

**Aceptación:** modificaciones críticas detectadas con incidentes verificables y sin falsos positivos en actualizaciones legítimas.

### Carrera ARPS 3 — Incident Classifier

**Objetivo:** clasificar determinísticamente errores operativos, licencias y compromisos.

Estados mínimos: `LICENSE_MISSING`, `LICENSE_INVALID`, `LICENSE_EXPIRED`, `LICENSE_REVOKED`, `LICENSE_UNKNOWN`, `DEVICE_MISMATCH`, `SIGNATURE_INVALID`, `SERVER_UNAVAILABLE`, `LOCAL_STATE_CORRUPTED`, `INTEGRITY_TAMPERED`, `RECOVERY_REQUIRED`.

- Eliminar conversiones genéricas de excepciones a licencia inválida.
- Estados tipados, severidades, transiciones y auditoría.
- Fallos temporales no deben iniciar limpieza.

**Aceptación:** cada escenario tiene clasificación y respuesta determinista.

### Carrera ARPS 4 — Emergency Lockdown

**Objetivo:** bloquear operaciones peligrosas ante incidente confirmado.

- Controlador central de emergencia.
- Detener nuevas operaciones privilegiadas y cancelar tareas activas.
- Revocar credenciales comprometidas y bloquear herramientas sensibles.
- Aislar procesos propios cuando corresponda.
- Integrar Security Kernel/Policy Engine.
- Registrar incidente; ningún fallo de red/excepción reactiva operaciones automáticamente.

**Aceptación:** incidente crítico provoca bloqueo verificable de operaciones protegidas.

### Carrera ARPS 5 — Secure Cleanup

**Objetivo:** limpiar selectivamente componentes propios.

- Inventario de archivos propiedad del instalador.
- Identificar ejecutables, bibliotecas y servicios propios.
- Detención controlada.
- Eliminar secretos/credenciales locales comprometidos.
- Limpiar componentes afectados, conservar evidencia y registros.
- Proteger archivos personales/ajenos.
- Recuperación ante interrupciones; prohibidos borrados arbitrarios.

**Aceptación:** solo se eliminan componentes autorizados y se conservan datos ajenos.

### Carrera ARPS 6 — Recovery Authority

**Objetivo:** autoridad criptográfica administrativa independiente de licencias.

- Claves Ed25519 separadas de las claves de licencia.
- Privadas solo en infraestructura administrativa protegida.
- Autorizaciones firmadas vinculadas a dispositivo, instalación e incidente.
- Expiración, nonce anti-replay, `key_id`, acciones permitidas y rotación.
- Rechazar claves desconocidas y firmas inválidas.

**Aceptación:** solo autoridad administrativa reconocida puede autorizar recuperación.

### Carrera ARPS 7 — Recovery Manager

**Objetivo:** recuperar Cyber-Core de forma segura.

- Verificar autorización, identidad, expiración y no reutilización.
- Obtener paquetes oficiales y verificar manifiestos/firmas.
- Reinstalar componentes y restaurar servicios.
- Registrar recuperación y revalidar licencia.
- Mantener bloqueo ante fallos y no elevar privilegios.

**Aceptación:** autorización válida recupera la instalación; falsa, caducada o reutilizada se rechaza.

### Carrera ARPS 8 — Backend AXYRON ATOMIC

**Objetivo:** integración real con infraestructura central.

- Registrar instalaciones, identidades de dispositivo e incidentes.
- Suspender instalaciones comprometidas.
- Emitir/revocar autorizaciones y gestionar claves administrativas.
- Registrar recuperaciones.
- Endpoints autenticados, permisos administrativos, anti-replay y auditoría.
- Integrar panel administrativo cuando corresponda.

**Restricción:** no simular endpoints ni afirmar Railway conectado sin evidencia real.

**Aceptación:** Cyber-Core se comunica con backend real y verifica autorizaciones/revocaciones.

### Carrera ARPS 9 — Instaladores y autoprotección

**Objetivo:** integrar la protección y recuperación en instaladores/servicios de Windows, Linux y demás plataformas soportadas.

- Integrar Integrity Guardian, Emergency Lockdown, Secure Cleanup y Recovery Manager.
- Firmar instaladores y proteger servicios.
- Desinstalación segura y recuperación ante interrupciones.
- Almacenes nativos de secretos.
- Documentar diferencias por OS.

**Aceptación:** flujos reales de protección y recuperación en cada plataforma declarada compatible.

### Carrera ARPS 10 — Validación adversarial y cierre

Escenarios obligatorios:

- Modificación de ejecutable crítico, sustitución de biblioteca y modificación del Security Kernel.
- Licencia falsificada, desconocida o revocada; dispositivo no autorizado.
- Desconexión de Internet y caída del servidor.
- Firma de recuperación falsificada, autorización caducada/reutilizada y recuperación en otro dispositivo.
- Paquete de instalación modificado.
- Interrupción durante limpieza y recuperación.
- Actualización oficial sin falsos positivos.

**Aceptación:** todos los escenarios críticos tienen resultados reproducibles, evidencias y criterios de seguridad satisfechos.

## Relación con la Carrera 2 del roadmap de producción

La Carrera 2 existente en `PRODUCTION_100_GAP.md` es **Instaladores nativos y ciclo de vida por OS**; no equivale a ARPS Carrera 2 (Integrity Guardian). Se conservan ambos identificadores para evitar mezclar alcances:

- La Carrera 2 de producción continúa cubriendo empaquetado, runtime, actualización/rollback, desinstalación y matriz OS.
- ARPS Carrera 1–8 son dependencias funcionales y de seguridad para integrar ARPS.
- ARPS Carrera 9 es la integración de ARPS dentro de instaladores, servicios y desinstaladores. Sus tareas se incorporarán a los criterios de aceptación de la Carrera 2 de producción cuando las dependencias ARPS estén completadas.
- No se declarará completada la Carrera 2 de producción si la integración ARPS aplicable a cada OS queda pendiente.
- No se adelantará implementación de ARPS 2–8 dentro de la Carrera 2 de producción sin autorización para iniciar esa carrera ARPS. Se pueden auditar dependencias y registrar brechas, pero no saltar el orden.

## Protocolo por carrera

1. Inspeccionar `main`.
2. Revisar archivos afectados y componentes reutilizables.
3. Implementar el alcance autorizado e integrar con arquitectura existente.
4. Ejecutar validaciones específicas autorizadas y corregir fallos.
5. Revisar seguridad y compatibilidad.
6. Actualizar documentación y evidencias.
7. Crear un único commit coherente al completar la carrera.
8. Informar resultado y detenerse para aprobación.

No iniciar automáticamente la carrera siguiente. Respetar las restricciones del usuario sobre no ejecutar tests/builds/CI/Actions ni operaciones de despliegue sin autorización expresa.

## Informe obligatorio de cierre

Informar carrera completada, funciones reales, archivos modificados, componentes reutilizados, validaciones y resultados, pendientes, riesgos residuales, commit y progreso real acumulado.

Estados permitidos: `NOT_STARTED`, `IN_PROGRESS`, `PARTIAL`, `BLOCKED`, `COMPLETED`.

**No declarar COMPLETED si algún criterio de aceptación está incumplido.**

## Resultado final esperado

ARPS debe demostrar detección de manipulación, clasificación de incidentes, bloqueo automático, limpieza selectiva, recuperación administrativa firmada, integración real con AXYRON ATOMIC, protección multiplataforma, auditoría verificable, resistencia a autorizaciones falsificadas y recuperación segura ante fallos.

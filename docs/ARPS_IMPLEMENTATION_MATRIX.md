# AXYRON Recovery & Protection System (ARPS)

**Estado:** implementación parcial con persistencia, autorización firmada, cuarentena, restauración y rollback de archivos en Linux; ARPS todavía no está completo ni aceptado para producción.  
**Fecha:** 2026-12-05  
**Ámbito:** Axyron-Cyber-Core instalado y ejecutado localmente. No convierte Core en un servicio alojado en Railway.

## 1. Objetivo y límites obligatorios

ARPS debe proteger la instalación de Axyron-Core frente a manipulación confirmada y permitir que un administrador autorizado recupere esa instalación mediante una autorización administrativa Ed25519 independiente de la licencia.

Reglas que no se pueden debilitar:

1. **Manipulación confirmada:** bloquear la ejecución protegida y permitir limpieza selectiva de componentes cuya propiedad de Axyron-Core esté demostrada.
2. **Licencia desconocida, inválida, expirada, revocada o no verificable:** bloquear las funciones protegidas y exigir revisión/renovación administrativa. No iniciar limpieza.
3. **Red caída, Platform no disponible o error temporal:** aplicar únicamente la política de lease offline ya verificada. Si no se puede demostrar autorización vigente, bloquear y revisar; nunca interpretar el fallo temporal como prueba de manipulación.
4. **Recuperación:** requiere una autorización administrativa firmada con una clave Ed25519 específica de recuperación. No puede reutilizar la clave de licencia ni la clave de firma de releases.
5. **Separación de autoridad:** el modelo, los agentes, las skills, el contenido de documentos y las herramientas no pueden iniciar, aprobar ni ampliar una recuperación.
6. **Preservación:** no borrar datos del usuario, datasets, backups, evidencias, auditorías, registros de incidentes, configuración ajena ni credenciales que no estén identificadas como comprometidas.
7. **Licencia después de recuperar:** la autorización de recuperación restaura componentes y estado de instalación; no crea, renueva ni sustituye una licencia comercial.

## 2. Auditoría estática del estado actual

| Componente | Evidencia inspeccionada | Estado real |
|---|---|---|
| Verificación de integridad | `core/integrity/guardian.py` | Existe verificación de manifiesto Ed25519 y hashes; no repara ni elimina archivos |
| Integración con autorización | `core/service/security_runtime.py` | El runtime vuelve a verificar integridad y deniega tareas cuando el informe no está limpio |
| Verificación de licencia | `core/licensing/state.py`, `core/platform/connection.py` | Existe lease firmado y guard local; la denegación de tareas está integrada |
| Auditoría local | `core/audit/sqlite_trail.py`, `core/service/local_api.py` | Existe trail SQLite hash-chained y composición local |
| Activación/rollback de release | `core/service/lifecycle.py` | Cambia punteros de releases gestionadas; no constituye recuperación ARPS ni limpieza selectiva |
| Configuración del servicio | `core/service/config.py` y `serve()` | Acepta configuración de Guardian y licencia; el servicio local compone el runtime |
| Lockdown persistente | Búsqueda estática de las rutas inspeccionadas | No se ha verificado un coordinador ARPS con estados persistentes y recuperación |
| Limpieza selectiva | Guardian declara expresamente que no modifica ni elimina | No implementada como respuesta a incidentes |
| Recovery Authority/Manager | Revisión de los componentes de integridad/licencia/servicio | No se ha verificado un validador de autorizaciones de recuperación con nonce anti-replay |
| Adaptadores de recuperación nativos | scripts Linux/macOS/Windows y servicio local | Instalación/servicio existen parcialmente; no existe aceptación ARPS nativa completa |

Esta auditoría no equivale a una prueba de ejecución ni a una certificación de seguridad. Los estados de producción de cada sistema operativo siguen sujetos a aceptación nativa.

## 3. Clasificación de eventos y decisiones

La clasificación debe ser explícita y no inferirse de un único booleano genérico.

| Evento observado | Clasificación | Acción permitida | Limpieza |
|---|---|---|---|
| Manifiesto firmado con clave de confianza válida; todos los hashes coinciden | Integridad limpia | Operación normal, sujeta a licencia | No |
| Manifiesto válido; un archivo crítico inventariado falta o no coincide | Manipulación confirmada | Bloqueo inmediato, incidente y ARPS | Solo tras completar el journal y validar propiedad |
| Firma del manifiesto inválida | Raíz de confianza/manifest no confiable | Bloqueo y revisión administrativa | No automática |
| Clave pública ausente, ilegible, no confiable o sustituida | Raíz de confianza desconocida | Bloqueo y revisión administrativa | No |
| Licencia inválida, desconocida, expirada o revocada | Incidente de licencia | Bloqueo de funciones protegidas y revisión/renovación | Nunca |
| Platform/red no disponible | Fallo de conectividad | Respetar lease offline; si no es verificable, bloquear | Nunca |
| Error del almacén de credenciales, base de datos o auditoría | Fallo operativo/seguridad | Fallar cerrado y requerir recuperación operativa | Nunca |
| Recuperación firmada válida y vinculada al incidente | Recuperación autorizada | Ejecutar solo las acciones incluidas | Solo acciones autorizadas |

**Distinción crítica:** un hash incorrecto bajo un manifiesto auténtico puede confirmar manipulación. Una firma inválida o una clave ausente no demuestra por sí sola qué archivo fue manipulado; por ello no autoriza borrar archivos.

## 4. Máquina de estados requerida

Estados propuestos:

- `NORMAL`: integridad verificada y licencia vigente.
- `OFFLINE_LEASE`: Platform no disponible, pero el lease local firmado sigue dentro de su periodo offline permitido.
- `LICENSE_REVIEW`: licencia desconocida, inválida, expirada, revocada o no verificable.
- `TRUST_REVIEW`: manifiesto o trust anchor no verificable.
- `TAMPER_CONFIRMED`: trust anchor y manifiesto válidos, con evidencia de discrepancia de un componente crítico inventariado.
- `LOCKDOWN`: operaciones protegidas detenidas; solo diagnóstico y recuperación autorizada.
- `CLEANUP_PENDING`: journal de limpieza creado y validado; acciones limitadas a componentes propios.
- `RECOVERY_PENDING`: desafío de recuperación emitido; aún no se ha consumido autorización.
- `RECOVERED_LICENSE_REQUIRED`: componentes recuperados, pero Core continúa bloqueado hasta comprobar una licencia válida.
- `RECOVERED`: integridad y licencia verificadas después de la recuperación.

Transiciones esenciales:

1. `NORMAL → OFFLINE_LEASE` solo cuando la comprobación remota falla y el lease cacheado sigue siendo válido.
2. `NORMAL/OFFLINE_LEASE → LICENSE_REVIEW` cuando la licencia no se puede validar. Nunca transicionar a `CLEANUP_PENDING` desde este estado.
3. `NORMAL/OFFLINE_LEASE → TRUST_REVIEW` cuando no se puede verificar la raíz de confianza o el manifiesto.
4. `NORMAL/OFFLINE_LEASE → TAMPER_CONFIRMED` solo con trust anchor y manifiesto autenticados y un finding de archivo crítico.
5. `TAMPER_CONFIRMED → LOCKDOWN → CLEANUP_PENDING` requiere auditoría disponible, inventario firmado y propiedad inequívoca de cada componente.
6. `LOCKDOWN/REVIEW → RECOVERY_PENDING` requiere una solicitud de recuperación autenticada y un desafío de un solo uso.
7. `RECOVERY_PENDING → RECOVERED_LICENSE_REQUIRED` solo después de validar y consumir la autorización, y completar las acciones firmadas.
8. `RECOVERED_LICENSE_REQUIRED → RECOVERED` requiere verificar de nuevo integridad, servicio y licencia.
9. Reinicios o interrupciones nunca reanudan automáticamente una limpieza ni una recuperación incompleta. Se reabre el incidente para revisión humana.

## 5. Contrato de autorización administrativa Ed25519

La autorización debe usar una clave de recuperación independiente de:

- claves Ed25519 de licencias;
- claves Ed25519 de firma de manifiestos de release;
- claves de integridad del paquete.

Campos obligatorios del payload canónico:

| Campo | Propósito |
|---|---|
| `schema_version` | Versión del contrato, con rechazo de versiones desconocidas |
| `key_id` | Identificador de la clave administrativa usada para firmar |
| `device_id` | Vincula la autorización al dispositivo |
| `installation_id` | Vincula la autorización a la instalación concreta |
| `incident_id` | Vincula la autorización al incidente abierto |
| `nonce` | Desafío aleatorio emitido por esa instalación y consumible una sola vez |
| `issued_at`, `expires_at` | Ventana temporal corta y validada |
| `actions` | Lista cerrada de acciones permitidas, nunca comodines |
| `recovery_sequence` | Número monotónico para impedir regresiones/replays |
| `target_release_digest` | Hash del artefacto o manifiesto de recuperación, cuando aplique |

Reglas del verificador:

- Firma Ed25519 sobre JSON canónico; rechazar claves duplicadas, campos desconocidos, tipos incorrectos y codificaciones no canónicas.
- Verificar `key_id` contra un keyring de recuperación localmente provisionado por canal independiente.
- Rechazar claves retiradas/revocadas, autorización expirada, nonce desconocido/consumido, IDs distintos, secuencia antigua y acciones fuera de allowlist.
- Consumir nonce y actualizar secuencia en una transacción durable atómica **antes** de ejecutar la primera acción.
- Repetir una solicitud ya consumida no debe repetir efectos; devolver estado del incidente o exigir un nuevo desafío.
- La clave privada administrativa permanece en el entorno protegido de AXYRON. Nunca se copia al cliente, instalador, repositorio, variables locales ni GitHub Actions.
- La autorización no cambia el estado de la licencia ni amplía permisos de agentes.

## 6. Limpieza selectiva: allowlist de propiedad

La limpieza no puede aceptar rutas arbitrarias procedentes de una solicitud, modelo o manifiesto descargado sin autenticar. Requiere un inventario de propiedad firmado y versionado.

**Candidatos a limpieza, solo cuando el inventario demuestre propiedad y la autorización/estado lo permitan:**

- ejecutables y bibliotecas instalados por Axyron-Core;
- servicios y tareas de inicio creados por el instalador de Core;
- temporales y staging de releases propios;
- secretos o credenciales de servicio identificados individualmente como comprometidos.

**Elementos que deben preservarse:**

- archivos y directorios del usuario;
- datasets, informes, casos, evidencias y logs de auditoría;
- backups y datos necesarios para recuperación;
- identidad y credenciales no comprometidas;
- estado de licencia, trust anchors y claves públicas de recuperación;
- configuraciones o servicios que no estén demostrablemente bajo propiedad de Core.

Requisitos de ejecución:

1. Generar un plan determinista con rutas, hashes, propietario, tipo de componente y acción.
2. Verificar que cada ruta está bajo el root de instalación esperado, sin symlinks/reparse points ni traversal.
3. Registrar incidente y plan en auditoría antes de tocar archivos.
4. Aplicar solo operaciones firmadas/allowlisted; no usar globbing amplio ni comandos destructivos genéricos.
5. Registrar resultado por componente; operaciones idempotentes y recuperables.
6. Si la auditoría, el inventario o la comprobación de propiedad falla, detener la limpieza y permanecer en `LOCKDOWN`.
7. No borrar la evidencia que explica por qué se activó ARPS.

## 7. Carreras de implementación y aceptación

| Carrera | Entregable | Criterios de aceptación |
|---|---|---|
| ARPS-0 — contrato y amenazas | Tipos, eventos, estados y matriz de propiedad | Todas las causas se clasifican sin confundir licencia/red con manipulación; transiciones inválidas rechazadas |
| ARPS-1 — clasificador de integridad/licencia | Adaptador sobre Guardian y LicenseGuard | Solo finding firmado de archivo crítico produce `TAMPER_CONFIRMED`; licencia/red producen revisión/bloqueo sin limpieza |
| ARPS-2 — lockdown persistente | Store transaccional de incidente/estado | Bloquea autorización y dispatch incluso tras reinicio; no replay automático |
| ARPS-3 — cleanup planner/executor | Planificador dry-run y executor Linux de cuarentena con journal/reanudación | Planificación y cuarentena Linux implementadas y cubiertas por CI; faltan adaptadores Windows/macOS, aceptación nativa y validación adversarial ampliada |
| ARPS-4 — Recovery Authority | Verificador Ed25519, desafíos anti-replay, keyring raíz firmado y Recovery Manager (puerta) | Integración keyring/nonce y gate de estado/secuencia implementados; provisión operacional del root trust anchor y ancla anti-rollback externa pendientes; no ejecuta acciones |
| ARPS-5 — ejecución de recuperación | Cuarentena, restauración de release firmado y rollback reversible Linux | Operaciones Linux implementadas con autorización, journal e identidad de inode; falta coordinación transaccional completa, validación integral posterior y transición ARPS/licencia |
| ARPS-6 — servicios nativos | Adaptadores systemd, LaunchAgent y Windows SCM | Bloqueo/recuperación probados en SO real; sin simular aceptación nativa |
| ARPS-7 — validación adversarial | Suite de seguridad y pruebas de recuperación | Cobertura de ataques, carreras, fallos de disco, reinicios, replay, claves rotadas y preservación |
| ARPS-8 — release acceptance | Instalación limpia, upgrade, recuperación y rollback | Artefactos firmados, trust anchors independientes y evidencia por cada SO soportado |

## 8. Bloqueos que deben resolverse antes de producción

- Existe persistencia transaccional opt-in de estados y eventos ARPS (`core/protection/sqlite_store.py`), startup assessment y gate en autorización/revalidación. La carrera ARPS-2 sigue parcial: falta demostrar todas las rutas de dispatch, anclaje externo y lockdown nativo.
- Existe executor Linux de cuarentena limitado a componentes del manifiesto firmado, además de restauración desde release firmado y rollback reversible; no equivale a limpieza completa ni a aceptación multiplataforma.
- Existe Recovery Authority/Manager Ed25519 con nonce anti-replay y keyring firmado por raíz; siguen pendientes la provisión operacional de la raíz, rotación/revocación operacional y ancla anti-rollback externa.
- La integración de Integrity Guardian tiene pruebas de CI y smoke installers en Linux, Windows y macOS, pero no aceptación ARPS nativa completa en equipos reales.
- El comportamiento de los servicios nativos ante lockdown, reinicio e interrupción no está aceptado en equipos reales.
- La firma de producción, la provisión independiente de claves y las pruebas E2E requieren el entorno protegido de publicación/administración; no se deben simular con claves de producción en CI.

## 9. Regla de progreso

Esta matriz documenta el diseño y la auditoría estática; no implementa ARPS ni cierra ninguna carrera. No se aumenta el porcentaje del proyecto por este documento. Cada carrera se marca completada solo cuando su código, pruebas, evidencia de aceptación y documentación correspondiente estén presentes.


### Estado de ARPS-0 — 2026-12-05

- Implementado el contrato puro en `core/protection/state_machine.py` y exportado desde `core/protection/__init__.py`.
- Clasificación y transiciones probadas: solo trust anchor + manifiesto válidos con mismatch crítico confirma tampering; fallos de licencia/red no abren limpieza; se exige lockdown antes del gate de limpieza y autorización antes de recuperación; tras recuperar se exige licencia e integridad válidas.
- CI #1365 (`47473780797`) SUCCESS, 4/4 jobs; 851 tests aprobados, incluidos 16 tests ARPS; instaladores smoke Linux/Windows/macOS aprobados.
- **ARPS-0 aceptado como contrato de estados/clasificación local.** No equivale a ARPS completo: no hay persistencia de estados, ejecución real de lockdown, cleanup executor, verificador de autorización Ed25519 ni integración nativa.


### Estado ARPS-1 y ARPS-2 — 2026-12-05

**ARPS-1 — aceptado por CI:** el adaptador evalúa el manifiesto/trust anchor y después el lease firmado. Solo un manifiesto autenticado con discrepancia crítica inventariada produce `TAMPER_CONFIRMED`; ausencia de verificador, firma inválida y licencia no verificable quedan en revisión. No se ejecuta ninguna acción destructiva.

**ARPS-2 — parcial/en curso:**

- Persistencia SQLite transaccional con journal SHA-256 encadenado, snapshot y detección de cambios inconsistentes.
- Configuración opt-in mediante `arps_db` o `axyron-core serve --arps-db PATH`.
- Evaluación al iniciar y gate de autorización/revalidación/catálogo; estados de revisión, lockdown y recuperación pendiente deniegan operaciones protegidas.
- CI #1393 (`47475098340`) SUCCESS, 4/4 jobs, 884 tests aprobados; smoke installers Linux/Windows/macOS aprobados; SBOM, auditoría de dependencias y build de paquete aprobados.

**Límites que siguen abiertos:** el hash-chain reside en la misma base local y no resiste a un atacante capaz de reescribirla y recalcular los digests; falta un ancla externa protegida. El lockdown implementado es una barrera lógica en las rutas de autorización cubiertas, no un stop nativo del proceso/servicio. No hay todavía cleanup planner/executor ni Recovery Authority.


### Estado ARPS-3 — planificador dry-run — 2026-12-05

- `ARPSCleanupPlanner` solo trabaja cuando el estado persistente y su hash-chain se verifican y el estado es `CLEANUP_PENDING`.
- Revalida la firma Ed25519 canónica del manifiesto, la versión del informe y el hash real del archivo; solo permite componentes declarados por el manifiesto firmado.
- Detecta symlinks/reparse points y no sigue rutas ambiguas. Un hash mismatch genera propuesta de cuarentena; un archivo ausente genera propuesta de restauración. No propone borrar datos no inventariados.
- El digest del plan vincula manifiesto, rutas/acciones/hashes y snapshot ARPS (secuencia y digest). No se ha implementado ningún executor: el planificador no escribe, mueve ni elimina archivos.
- CI #1414 (`47475747068`) SUCCESS, 4/4 jobs; 895 tests aprobados; smoke installers Linux/Windows/macOS aprobados; SBOM, auditoría de dependencias y build aprobados.
- **ARPS-3 sigue parcial** hasta implementar el executor firmado/autorizarlo, journal persistente de operaciones, revalidación justo antes de cada acción, recuperación de interrupciones y aceptación nativa.


### Estado ARPS-4 — verificador y consumo anti-replay local — 2026-12-05

- `RecoveryAuthorizationVerifier` valida JSON canónico firmado Ed25519, clave de confianza identificada por `key_id`, dispositivo, instalación, incidente, nonce, expiración, secuencia y acciones allowlisted. Rechaza campos desconocidos, claves duplicadas, firmas no canónicas y ventanas temporales superiores a diez minutos.
- `RecoveryChallengeStore` emite un nonce aleatorio y registra alcance/secuencia/expiración en SQLite. Al consumir, recupera el alcance desde la fila persistida, verifica el documento firmado y marca el nonce como consumido en la misma transacción `BEGIN IMMEDIATE`. La prueba con dos conexiones confirma un único consumo.
- CI run `47477312952`, commit `630b59306335f2c2d0ef516b52bb999e4cce55ab`: SUCCESS, 4/4 jobs; 911 tests aprobados; smoke installers Linux/Windows/macOS aprobados; SBOM y build sdist/wheel aprobados; `pip-audit` no encontró vulnerabilidades conocidas.
- El verificador acepta metadatos de activación, expiración y revocación por clave, aunque la distribución y rotación autenticada del keyring sigue pendiente. El almacenamiento SQLite local no es resistente a un atacante con control suficiente del usuario/root que pueda sustituir o reescribir la DB. POSIX aplica modo `0600`; ACL de Windows y protección externa/hardware siguen pendientes. La distribución/rotación autenticada del keyring todavía no está implementada.
- **ARPS-4 sigue parcial:** no hay provisión operacional del keyring, rotación/revocación de claves, Recovery Manager, ni ejecución de recuperación/limpieza. No se marca carrera completa.


### Ampliación ARPS-4 — keyring de recuperación firmado por raíz — 2026-12-05

- `RecoveryKeyringVerifier` verifica un documento canónico completo mediante una clave pública raíz Ed25519 que debe llegar por un canal independiente. El documento está limitado a 64 KiB, exige esquema y campos exactos, versión positiva, vigencia máxima de 90 días y entre 1 y 128 claves.
- Cada entrada contiene identificador único, clave pública Ed25519 raw de 32 bytes en base64 canónico y fechas UTC de activación, expiración y revocación. Rechaza IDs repetidos, material de clave repetido, JSON con claves duplicadas, campos desconocidos, firma inválida y ventanas temporales incorrectas.
- `RecoveryKeyringVersionStore` registra versión y SHA-256 en SQLite con transacción `BEGIN IMMEDIATE`; rechaza rollback y reutilización de una versión con otro digest. Los archivos SQLite y sidecars reciben modo `0600` en POSIX.
- Pruebas nuevas: firma raíz válida/incorrecta, campos y claves duplicados, material repetido, base64 inválido, ventanas de vigencia, emisión futura, persistencia y rollback de versión.
- Commits: `18fe58e736736d5b08f2b7d6f134b0268cec517b`, `66a89f655b141114366f243f349a9855a138e97b`, `0a1ed80269cff84c63eb7c99dd690b9356aaee10`, `dc3d5d2351a0860d7d19649f3c4b34f09dccc6a0`.
- **No equivale a un ancla fuerte:** el SQLite local puede ser reemplazado por un atacante con privilegios suficientes. No hay aún TPM/Secure Enclave, contador monotónico remoto ni provisión automatizada del trust anchor. Tampoco se ha conectado todavía el keyring verificado al flujo de consumo del nonce ni al Recovery Manager.
- El CI específico de estos cambios está pendiente; no se declara aceptado ni se aumenta progreso.


### Integración de ARPS-4 — Recovery Manager como puerta de autorización — 2026-12-05

- `RecoveryChallengeStore.consume_with_keyring()` valida la firma del keyring con la raíz independiente, acepta su versión/digest en el almacén anti-rollback local y después verifica/consume el nonce firmado. La ruta anterior que recibe un mapping de claves sigue disponible por compatibilidad, pero el nuevo camino con keyring debe usarse en producción.
- `RecoveryManager.authorize()` exige que el snapshot verificado esté en `RECOVERY_PENDING`. Después consume la autorización firmada con el keyring autenticado y exige que el `recovery_sequence` coincida con la secuencia exacta del journal ARPS. Vuelve a leer el snapshot y exige igualdad de estado, secuencia y digest.
- Un cambio concurrente de estado después de consumir el nonce causa rechazo y obliga a reconciliar/reemitir un desafío; la autorización no se recicla.
- Tests añadidos para el flujo integrado, claves revocadas, estado incorrecto y secuencia obsoleta.
- **Límite funcional:** este Recovery Manager es únicamente una puerta de autorización. No ejecuta operaciones, no cambia `RECOVERY_PENDING`, no mueve/restaura archivos ni reinicia servicios. No debe confundirse con ARPS-5 terminado.
- **Límite de confianza:** la clave raíz debe provisionarse por canal independiente. El version store SQLite local no es una defensa contra un atacante con privilegios suficientes; sigue pendiente un contador monotónico o ancla externa protegida.
- CI previo del keyring `47517712098`: SUCCESS, 4/4 jobs. CI de esta integración está pendiente de resultado.


### Endurecimiento adicional ARPS-4 — autorización ligada al plan — 2026-12-05

- El documento de autorización admite `target_plan_digest` (SHA-256 lowercase) y lo incluye en el payload firmado.
- `RecoveryManager.authorize()` exige un digest esperado proporcionado por el consumidor y compara el valor con el claim firmado. No basta con que la acción esté allowlisted: la autorización queda vinculada al plan exacto.
- La puerta verifica `RECOVERY_PENDING`, secuencia del journal, keyring raíz firmado, consumo atómico del nonce y estabilidad del snapshot ARPS. No ejecuta el plan ni cambia el estado.
- CI `47518341431`: SUCCESS, 4/4 jobs, 926 tests; smoke installers Linux/Windows/macOS aprobados; SBOM y auditoría de dependencias aprobados (`pip-audit`: no known vulnerabilities).
- ARPS-4 sigue parcial: trust anchor de raíz provisionado por canal independiente y anti-rollback externo pendientes. ARPS-5 no tiene executor.


### ARPS-5 — integración del plan de limpieza con Recovery Manager — 2026-12-05

- La transición `RECOVERY_CHALLENGE_ISSUED` está permitida desde `CLEANUP_PENDING`, pasando a `RECOVERY_PENDING`. El planificador acepta ambos estados; para autorización, el plan debe generarse sobre el snapshot final `RECOVERY_PENDING` (secuencia y digest exactos).
- `RecoveryManager.authorize_plan()` comprueba tipo/digest del plan, estado persistente, secuencia y digest del snapshot; deriva el conjunto de acciones requerido de cada item y exige que la autorización Ed25519 firmada cubra todas esas acciones y no incluya otras ajenas al plan (excepto revalidación).
- Se agregaron pruebas para el flujo válido, snapshot obsoleto y planificación ligada a `RECOVERY_PENDING`.
- CI `47518799420`: SUCCESS, 4/4 jobs, 929 tests aprobados, smoke installers Linux/Windows/macOS aprobados, SBOM y auditoría de dependencias sin vulnerabilidades conocidas.
- **No hay ejecución todavía:** el método solo autoriza; no modifica archivos, no realiza cuarentena/restauración y no cambia a `RECOVERED_LICENSE_REQUIRED`. El executor con journal transaccional, rollback y recuperación de interrupciones sigue pendiente. También sigue pendiente la raíz de confianza provisionada por canal independiente y el anti-rollback externo.


### ARPS-5 — journal durable de recuperación (sin ejecución de archivos) — 2026-12-05

- `RecoveryExecutionJournal` persiste la identidad/digest del plan y de la autorización, el snapshot ARPS y los items del plan. Las transiciones por item están restringidas y se guardan junto a eventos encadenados con SHA-256.
- La verificación reconstruye estados a partir del historial, compara el payload canónico del plan con las filas de acciones y rechaza alteraciones de cualquiera de esas capas. Los accesos/mutaciones fallan cerrados si la verificación del journal falla.
- Se exige autorización todavía vigente y ligada al digest y secuencia exactos del plan. Las pruebas incluyen persistencia tras reabrir, transiciones, rollback de estado de journal, expiración y manipulación de eventos/filas.
- CI `47519329236`: SUCCESS, 4/4 jobs; 936 tests aprobados; smoke installers Linux/Windows/macOS; SBOM generado y `pip-audit` sin vulnerabilidades conocidas.
- **Alcance actual:** el journal registra estados, pero no ejecuta acciones. No se puede declarar limpieza/restauración funcional. El executor aún necesita validación fresca de autorización, estado y rutas en cada operación, operaciones seguras contra symlink/reparse/TOCTOU, staging atómico, rollback y recuperación de interrupciones. La base SQLite local sigue sin ser ancla anti-tamper externa.


- `RecoveryManager.authorize_and_journal_plan()` integra la validación firmada del plan con el journal durable. El nonce se consume antes de registrar el plan; ante fallo de persistencia se deniega el flujo y el nonce no se reutiliza. No se ejecuta ninguna acción de filesystem.
- CI `47519571911`: SUCCESS, 4/4 jobs, 937 tests aprobados; smoke installers Linux/Windows/macOS aprobados; SBOM generado y auditoría `pip-audit` sin vulnerabilidades conocidas.


### ARPS-5 — ejecución inicial de cuarentena — 2026-12-05

**Implementado para Linux**
- `ARPSRecoveryExecutor.execute_quarantine_plan()` acepta solo planes compuestos enteramente por acciones de cuarentena de archivos con hash discrepante. Vuelve a validar el manifiesto firmado, el digest del plan, el snapshot ARPS y la autorización administrativa firmada.
- Usa `openat`-style descriptor-relative operations con `O_NOFOLLOW`, rechaza symlinks y hard links, y requiere que los directorios de instalación no sean modificables por grupo/otros.
- Mueve mediante `renameat2(RENAME_NOREPLACE)` a un directorio de cuarentena privado, hace `fsync` y verifica hash e identidad del inode. No borra contenido.
- `RecoveryChallengeStore.verify_consumed_with_keyring()` y `RecoveryManager.resume_authorization()` permiten verificar de nuevo la autorización ya consumida para reanudar una interrupción mientras siga vigente, sin reutilizar el nonce como una autorización nueva.
- Pruebas: cuarentena real, reanudación después del rename y antes del evento de finalización, symlink, hard link, firma inválida y rechazo explícito de restauración no implementada.

**No implementado / límites**
- Windows y macOS: falta executor nativo seguro; los smoke tests del instalador no equivalen a validar operaciones de archivos.
- La autorización de recuperación expira como máximo a los 5 minutos; fuera de esa ventana no hay reanudación automática del mismo plan.
- Falta restauración desde artefactos de release firmados, rollback transaccional, recuperación automática de todos los estados de interrupción, validación completa posterior y transición a licencia pendiente de revalidación.
- SQLite local no es un ancla externa anti-tamper; procesos privilegiados o del mismo usuario siguen dentro del límite de confianza local.
- No se afirma resistencia completa a TOCTOU frente a un atacante con el mismo UID/privilegios del proceso. Se requiere endurecimiento nativo adicional y validación por plataforma antes de producción.

El executor vuelve a comprobar el snapshot ARPS después del movimiento; si ha cambiado, intenta revertir el rename sin sobrescribir el nombre original y no marca la acción como completada si no puede validar el estado.

CI final `47523842145`: SUCCESS, 4/4 jobs; **943 tests aprobados**; smoke installers Linux/Windows/macOS; SBOM y `pip-audit` sin vulnerabilidades conocidas.


### ARPS-5 — metadatos firmados y restauración Linux (CI aprobado)

- Nuevo `recovery_release.py`: esquema estricto para metadatos firmados Ed25519, con key ID de release, release/version, digest del manifiesto de integridad y entradas con ruta, hash, tamaño y modo permitido.
- Firma canónica, expiración, parser JSON sin claves duplicadas ni campos adicionales, límites de tamaño/cantidad, validación de rutas y modos, correspondencia exacta de rutas/hashes con el manifiesto de integridad.
- Verificación de archivos staged POSIX con apertura descriptor-relative y `O_NOFOLLOW`; rechaza symlinks y hard links, y verifica tamaño/hash.
- Tests añadidos para firma, expiración, alteración, binding, parser estricto, metadatos inseguros, contenido y symlink.
- El módulo de manifiesto no modifica la instalación; la ejecución está separada en `recovery_restore_executor.py` y se limita a Linux. La clave de release procede del keyring root-signed con propósito `release_signing`, distinta de las claves administrativas. El restaurador exige autorización ligada al digest exacto del plan y del release, verifica artefactos antes de consumir el nonce y durante la copia, crea un temporal exclusivo, aplica modo firmado, hace `fsync` y usa `renameat2(RENAME_NOREPLACE)`. No sobrescribe destinos ni cambia ARPS/licencia. CI `47525787725`: SUCCESS, 4/4 jobs, compile y **955 tests aprobados**, smoke installers Linux/Windows/macOS, SBOM y `pip-audit` sin vulnerabilidades conocidas.


### ARPS-5 — restaurador Linux de releases firmados (validado)

- `ARPSReleaseRestoreExecutor` restaura únicamente elementos `RESTORE_MISSING_FILE` ligados a ambos manifiestos firmados.
- La clave release debe aparecer en el keyring firmado por la raíz con `purpose: release_signing`; las claves de recuperación administrativa usan `recovery_admin`. El verificador administrativo rechaza las claves de release.
- La autorización exige `target_plan_digest` y `target_release_digest`; resume vuelve a validar ambos.
- Validación staged antes de consumir nonce y revalidación descriptor-based al copiar. Sin symlinks, hard links, archivos no regulares ni directorios staged escribibles por grupo/otros.
- Escritura a temporal exclusivo, modo permitido firmado, `fsync`, comprobación hash/tamaño/modo y rename atómico `RENAME_NOREPLACE`. Nunca sobrescribe el destino.
- Reanudación crash probada tras rename y antes de completar journal. Temporales parciales/ambiguos se bloquean para reconciliación manual.
- Antes del rename se registra en la cadena hash del journal la identidad del temporal (device, inode, tamaño, modo y SHA-256). En resume se exige esa identidad tanto para el temporal como para el destino final; un archivo sustituido con los mismos bytes y modo, pero inode distinto, se rechaza.
- Pruebas verifican identidad persistida y sustitución por inode diferente. CI `47529257903`: SUCCESS, 4/4 jobs; **969 tests aprobados** (4 skipped), smoke installers Linux/Windows/macOS, SBOM, `pip-audit` sin vulnerabilidades conocidas y wheel/sdist construidos.
- CI `47526964202`: SUCCESS, 4/4 jobs; `test (3.12)` ejecutó **956 tests aprobados**, smoke installers Linux/Windows/macOS aprobados, SBOM generado y `pip-audit` informó `No known vulnerabilities found`. Incluye aislamiento de propósito de claves y prueba de que un destino existente no consume el nonce. El preflight abre los directorios padre sin seguir enlaces y comprueba que destino/temporal no existan antes de consumir la autorización.
- Pendiente: ejecutores nativos Windows/macOS, rollback transaccional, verificación integral post-restauración, transición ARPS, revalidación de licencia y anclaje anti-rollback externo. Sin reactivación automática ni cambio de estado.


### Actualización de estado ARPS-5 — restauración y rollback reversible (2026-12-05)

- `ARPSReleaseRestoreExecutor` restaura en Linux únicamente archivos ausentes descritos por un release firmado y vinculados al manifiesto de integridad. La autorización administrativa exige `target_plan_digest` y `target_release_digest`; la clave de firma del release tiene propósito separado de la clave administrativa.
- El journal encadenado registra la identidad exacta del inode staged (device, inode, tamaño, modo y SHA-256) antes del rename. La reanudación exige esa misma identidad; contenido y modo idénticos con inode sustituido se rechazan.
- `ARPSReleaseRollbackExecutor` permite rollback reversible de los archivos restaurados: mueve el inode exacto a `.axyron-rollback/<plan_id>/` con `renameat2(RENAME_NOREPLACE)`, directorios privados, `fsync` y eventos durables de intención/movimiento/completado. No borra archivos, no sobrescribe destinos y no cambia el estado ARPS ni la licencia.
- El preflight de rollback es de solo lectura antes de consumir la autorización: una autorización inválida no crea el directorio por plan. Se añadió regresión para este caso.
- CI run `47534915423` (commit `179824a835eb9686aa5077dd8307368468c60547`): **SUCCESS, 4/4 jobs**. Suite Python 3.12: **982 tests aprobados, 4 skipped**, 43.570 s. Smoke installers Linux, Windows y macOS aprobados; verificación de almacenamiento nativo macOS Keychain aprobada; validación del catálogo, SBOM, auditoría de dependencias y build sdist/wheel completados. `pip-audit` no reportó vulnerabilidades conocidas, pero omitió auditar el paquete local `axyron-core` al no encontrarlo en PyPI; por tanto, ese resultado no cubre dependencias no publicadas/instalación local.
- Advertencias no bloqueantes observadas en build: metadato `project.license` usa tabla TOML deprecada y deberá migrarse a expresión SPDX antes del 18-02-2027; algunas GitHub Actions `v4` aún generan aviso de runtime Node 20.
- **Límites abiertos:** el rollback y restore solo ejecutan en Linux; no existe una transacción global multiarchivo con rollback automático garantizado; no hay defensa completa frente a atacante con el mismo UID/privilegios del proceso; SQLite local no es un ancla externa; no hay coordinación ARPS que pase a `RECOVERED_LICENSE_REQUIRED` tras verificación integral ni revalidación de licencia; no se acepta producción.
- No se aumenta el porcentaje global. Sin release ni despliegue.


### ARPS-5 — verificación de bloqueo de rollback y compatibilidad de plataforma (CI 1597)

- Se serializan los ejecutores cooperantes de rollback mediante `fcntl.flock` exclusivo sobre el descriptor del directorio de instalación. Tras esperar el bloqueo, se vuelve a comprobar el snapshot ARPS para no continuar con una autorización basada en un estado que haya cambiado.
- El bloqueo es advisory: no protege frente a procesos hostiles del mismo UID que lo ignoren. No se presenta como defensa completa contra concurrencia maliciosa local.
- `fcntl` se importa únicamente después de comprobar la plataforma Linux, evitando que la importación del módulo falle en Windows; la operación de rollback continúa siendo Linux-only.
- CI run `47535407992` (commit `049b9ceeae278442d891cc6e8fed6a28f65463ee`): **SUCCESS, 4/4 jobs**. Python 3.12: **983 tests aprobados, 4 skipped**. Smoke installers Linux, Windows y macOS aprobados; comprobación de Keychain macOS aprobada; lint/compile, validación de catálogo, SBOM, auditoría de dependencias y build wheel/sdist completados. `pip-audit` informó `No known vulnerabilities found`.
- Advertencias persistentes: el build informa que `project.license` usa una tabla TOML deprecada (migración SPDX antes del 18-02-2027); las Actions `v4` muestran aviso de runtime Node 20. No se cambia el metadato de licencia sin definir y añadir primero un archivo/licencia real.
- **Pendiente:** prueba específica de concurrencia multi-proceso para el bloqueo; transacción global multiarchivo; reconciliación final ARPS y licencia; defensa frente a procesos del mismo UID; ejecución nativa Windows/macOS. No se aumenta el progreso global ni se declara producción.


### ARPS-5 — preflight de alcance antes de consumir autorización (CI 1601)

- Se corrigió `RecoveryManager.authorize_plan()`: primero valida la firma, secuencia, digest del plan, digest de release cuando corresponde y alcance exacto de acciones mediante `verify_pending_with_keyring()` (preflight de solo lectura); solo después consume el nonce y repite la verificación criptográfica en la ruta atómica de consumo.
- Una autorización firmada pero con permisos insuficientes ya no inutiliza el desafío. Se añadió regresión `test_authorize_plan_rejects_wrong_scope_without_consuming_challenge` que verifica que el nonce sigue sin consumirse y ARPS permanece `RECOVERY_PENDING`.
- CI run `47536109172` para commit `d933f0a8a20ee06df8a5ee6e229c9904096883e5`: **SUCCESS, 4/4 jobs**. Python 3.12: **984 tests aprobados, 4 skipped**. Smoke installers Linux/Windows/macOS aprobados; validación de catálogo, SBOM, auditoría de dependencias y build de paquetes completados. `pip-audit` informó `No known vulnerabilities found`.
- El preflight no reserva el nonce: otra operación concurrente puede consumirlo entre preflight y consumo; la segunda validación atómica hará que la operación perdedora falle cerrada. No se ejecuta ninguna acción de filesystem en esta fase.
- Pendiente: transacción multiarchivo coordinada, recuperación post-crash integral y validación final de integridad/licencia antes de transición terminal. Sin incremento de progreso global, release ni despliegue.


### ARPS — barrera de finalización de acciones (CI 1607)

- `RecoveryManager.complete_recovery_actions()` valida el digest del plan, el snapshot persistido exacto `RECOVERY_PENDING`, la integridad del journal, el digest y secuencia vinculados, el estado global `verified` y la correspondencia de cada acción con el plan antes de emitir `RECOVERY_ACTIONS_COMPLETED`.
- Para cuarentena exige que el hash observado del journal coincida con el plan. Para restauración exige identidad de inode registrada y hash esperado. Una acción pendiente, fallida, incompleta o no verificada bloquea la transición.
- La transición solo lleva a `RECOVERED_LICENSE_REQUIRED`. No habilita operaciones protegidas ni reactiva la licencia. La verificación independiente posterior de integridad y licencia sigue siendo obligatoria.
- Pruebas de regresión: el journal incompleto no puede completar ARPS; un journal completo y verificado permite entrar únicamente en `RECOVERED_LICENSE_REQUIRED`.
- CI run `47537209136` (1607): **SUCCESS, 4/4 jobs**. Python 3.12: **986 tests aprobados, 4 skipped**. Smoke installers Linux/Windows/macOS aprobados; catálogo, SBOM, auditoría de dependencias y build de paquetes aprobados. `pip-audit` informó `No known vulnerabilities found`.
- Límite: esta barrera coordina la transición de finalización, pero no convierte SQLite/hash-chain local en almacenamiento resistente a un atacante con privilegios. Tampoco sustituye la verificación real del sistema de archivos ni la comprobación criptográfica/online de licencia. No hay despliegue ni release.

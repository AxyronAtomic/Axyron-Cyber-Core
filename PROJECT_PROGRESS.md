## ARPS-4 — verificador Ed25519 y desafío de recuperación de un solo uso — 2026-12-05

- Añadido `core/protection/recovery_authority.py`: verifica documentos Ed25519 con JSON canónico, rechazo de claves duplicadas/campos desconocidos, keyring por `key_id`, vinculación a dispositivo/instalación/incidente, nonce, ventana temporal máxima de diez minutos, allowlist de acciones y secuencia monotónica.
- Añadido `core/protection/recovery_store.py`: emite desafíos aleatorios de hasta cinco minutos y los persiste en SQLite. La verificación criptográfica del documento y el consumo del nonce se realizan dentro de una transacción `BEGIN IMMEDIATE`; una segunda conexión no puede consumirlo otra vez.
- El store obtiene el alcance esperado de la fila persistida, no de claims creados por el llamador. Esto evita tratar una instancia Python construida manualmente como autorización verificada.
- El fichero principal y los sidecars SQLite existentes se restringen a modo POSIX `0600`. Windows ACL y un ancla anti-manipulación externa todavía requieren validación/diseño específico.
- Pruebas nuevas cubren firma/alcance, expiración, secuencia, persistencia tras reabrir DB, consumo repetido, autorización alterada y dos conexiones concurrentes.
- GitHub Actions CI run `47477312952`, commit `630b59306335f2c2d0ef516b52bb999e4cce55ab`: **SUCCESS**, 4/4 jobs; **911 tests aprobados** en 43.344 s; smoke installers Linux, Windows y macOS aprobados; SBOM generado; `pip-audit` sin vulnerabilidades conocidas reportadas; sdist y wheel construidos.
- **Límite explícito:** la base SQLite ofrece consumo atómico dentro del límite de confianza local, pero un atacante con control suficiente del usuario/root puede alterar o sustituir la DB. No es un ancla hardware/externa. El componente no ejecuta recuperación ni limpieza y no emite autorizaciones administrativas. El verificador acepta metadatos de activación, expiración y revocación por clave, pero la distribución/rotación autenticada del keyring sigue pendiente.
- ARPS-4 sigue **parcial**: el verificador acepta metadatos de activación, expiración y revocación por clave, pero falta un keyring provisionado/actualizado por canal autenticado, rotación/revocación operacional, integración con un Recovery Manager y aceptación nativa en Linux/macOS/Windows. Sin limpieza real, despliegue ni release; **progreso porcentual sin cambio**.

## ARPS-3 — planificador de limpieza selectiva (dry-run) — 2026-12-05

- Añadido `core/protection/cleanup_plan.py` y exportado `ARPSCleanupPlanner`.
- El planificador exige un `ARPSStateStore` cuyo journal y snapshot se verifican en una lectura transaccional; solo acepta `CLEANUP_PENDING`. El plan queda vinculado al número de secuencia y digest exacto del estado persistente.
- Requiere un informe de integridad verificado y manifiesto Ed25519 firmado; comprueba versión del informe, firma base64 canónica de 64 bytes, ownership por entrada del manifiesto, rutas bajo el root, ausencia de symlinks/reparse points y hash real del archivo antes de proponer cuarentena. Los archivos ausentes solo generan una acción de restauración desde release firmada.
- El plan contiene rutas relativas, acción, hash esperado/observado, versión/digest del manifiesto, snapshot ARPS y digest SHA-256 propio verificable. Alterar el plan invalida su digest.
- **Solo genera un plan; no modifica ni elimina archivos.** No existe todavía executor, journal de ejecución, fuente de artefactos de restauración ni aceptación de recuperación.
- GitHub Actions CI #1414 (`47475747068`), commit `fb326590b38842a12142208530ba48c40a4dc6c5`: **SUCCESS**, 4/4 jobs; **895 tests aprobados** en 41.745 s; smoke installers Linux, Windows y macOS aprobados; SBOM generado; `pip-audit` no encontró vulnerabilidades conocidas; sdist y wheel construidos.
- ARPS-3 permanece **parcial** hasta implementar y validar un executor idempotente, seguro ante interrupciones, autorizado y probado en cada SO. No se ejecutó limpieza real. Sin despliegue ni release; **progreso porcentual sin cambio**.

## ARPS-2 — persistencia y gate de autorización — 2026-12-05

- Añadido `core/protection/sqlite_store.py`: snapshot de estado y journal append-only con transacciones `BEGIN IMMEDIATE`, secuencia, IDs únicos, digest SHA-256 encadenado, verificación antes de leer/transicionar, detección de alteración del journal/snapshot y permisos POSIX del fichero `0600`. Rechaza rutas de base de datos que sean symlinks o no sean archivos regulares.
- Añadido `default_arps_db_path()`, configuración JSON `arps_db` y CLI `axyron-core serve --arps-db PATH`.
- Añadido `core/protection/bootstrap.py`: evalúa integridad/licencia al iniciar y registra las transiciones permitidas. Un estado `LOCKDOWN`, `CLEANUP_PENDING` o `RECOVERY_PENDING` nunca se elimina automáticamente; `TAMPER_CONFIRMED` pasa a `LOCKDOWN`.
- Integrado el gate en `LocalSecurityRuntime`: el wrapper de autorización y revalidación deniega si el estado ARPS no es `NORMAL`, `OFFLINE_LEASE` o `RECOVERED`; el envío de tareas del catálogo aplica el mismo control. Errores al leer el estado persistente se deniegan.
- **Límite de seguridad:** el hash-chain local detecta alteraciones, pero no es un ancla externa resistente a un atacante con capacidad de reescribir la misma base de datos. El lockdown actual es una denegación lógica de operaciones protegidas; todavía no detiene procesos/servicios del sistema operativo ni limpia archivos.
- GitHub Actions CI #1393 (`47475098340`), commit `dd1df8e22746872dc2048f541f884a0638f1dea5`: **SUCCESS**, 4/4 jobs; **884 tests aprobados** en 42.826 s; smoke installers Linux, Windows y macOS aprobados; SBOM generado; `pip-audit` no encontró vulnerabilidades conocidas; sdist y wheel construidos.
- ARPS-0 y ARPS-1 aceptados por pruebas CI; ARPS-2 **parcial/en curso**, pendiente validar cobertura de todas las rutas de dispatch, anclaje externo y lockdown nativo. No se ejecutó limpieza ni recuperación real.
- No se desplegó ni publicó una release. **Progreso porcentual sin cambio.**

## ARPS-1 — adaptador de evaluación de evidencia — 2026-12-05

- Añadido `core/protection/assessment.py`: consulta el trust anchor mediante lectura segura, verifica Integrity Guardian y después evalúa el lease local mediante `license_guard.verify()`.
- La prioridad es integridad antes que licencia: un mismatch crítico bajo manifiesto firmado válido se clasifica como manipulación confirmada; trust anchor/manifiesto ausente o inválido pasa a revisión; licencia no verificable pasa a revisión; solo lease `active` o `offline_grace` con integridad limpia se considera utilizable.
- Es un evaluador de solo lectura: no bloquea servicios, no cambia estados persistentes, no borra archivos y no ejecuta recuperación.
- Añadidas pruebas de integridad limpia, lease offline, mismatch firmado, firma inválida, trust anchor ausente, licencia no verificable y findings operativos.
- CI del commit actual `ae180fe84fabda10bf673b667f46cdf6fdb2e79f`: run #1372 (`47474064122`) todavía en curso en la última comprobación. ARPS-1 no se marca aceptado hasta que finalice correctamente.
- Sin aumento porcentual ni despliegue.

## ARPS-0 — clasificador y máquina de estados inicial — 2026-12-05

- Añadido `core/protection/state_machine.py` con clasificación separada de integridad y licencia y transiciones explícitas para revisión, tamper confirmado, lockdown, limpieza pendiente y recuperación.
- La clasificación solo confirma manipulación cuando la trust anchor y la firma del manifiesto son válidas y existe un finding conocido de hash mismatch/archivo crítico ausente. Firma/clave desconocida, error operativo, licencia inválida y caída de red no autorizan limpieza.
- La máquina inicia en `UNVERIFIED`; bloquea operaciones hasta verificación inicial. Después de recuperación exige volver a verificar integridad y licencia antes de permitir operaciones.
- Añadidos `tests/core/test_arps_state_machine.py` con pruebas de clasificación, transición inválida, aislamiento de fallo de licencia/red y gates de recuperación.
- **Límite actual:** contrato puro en memoria; todavía no persiste estados, no ejecuta lockdown, no limpia archivos y no valida autorizaciones Ed25519 de recuperación. No es aún una frontera de seguridad integrada.
- GitHub Actions CI #1365 (`47473780797`), commit de tests `3bd5069098f39ae6a338fdbbcf851607c2695cc8`: **SUCCESS**, 4/4 jobs. Suite Python 3.12: **851 tests aprobados** en 42.592 s, incluidos los 16 tests ARPS; smoke installers Linux, Windows y macOS aprobados; Keychain CRUD macOS aprobado; SBOM generado; `pip-audit` sin vulnerabilidades conocidas reportadas; sdist/wheel construidos. Artefacto `dist`: ID `15913147166`, SHA-256 ZIP `baac01e7490609b4da9ebb36e04b0814582dcdb7e8b29c589e5c6923704d4aa2`.
- No se desplegó ni publicó una release. **Progreso porcentual sin cambio.**

## ARPS — auditoría estática y matriz de implementación — 2026-12-05

- Se inspeccionaron Integrity Guardian, LicenseGuard/lease local, Security Runtime, audit trail SQLite, lifecycle de releases, configuración e instaladores.
- Confirmado: Guardian verifica firma/hash y el Security Runtime deniega tareas ante integridad no limpia; Guardian no repara ni elimina archivos. El lifecycle de releases no equivale a recuperación ARPS.
- No se ha verificado un coordinador ARPS completo, lockdown persistente, limpieza selectiva con inventario de propiedad ni Recovery Authority/Manager Ed25519 independiente con nonce anti-replay.
- Creado `docs/ARPS_IMPLEMENTATION_MATRIX.md` con clasificación de eventos, estados, reglas de preservación, contrato de autorización, allowlist de limpieza y carreras ARPS-0 a ARPS-8.
- Este bloque fue revisión estática y diseño: no se modificó el comportamiento de ARPS ni se ejecutaron pruebas específicas de ARPS. No se aumentó el porcentaje del proyecto.

## Endurecimiento del verificador de releases — 2026-12-05

- Se endureció `core/service/update.py`: rechaza rutas de artefacto absolutas, traversal, segmentos normalizables ambiguos, rutas Windows y caracteres de control; exige hashes SHA-256 hexadecimales válidos y entradas tipadas.
- El parser JSON ahora rechaza claves duplicadas y campos desconocidos en manifiestos actuales y legacy. Las firmas Ed25519 requieren base64 canónico y exactamente 64 bytes; la verificación de artefactos abre el archivo sin seguir symlinks cuando el SO lo permite y rechaza archivos no regulares/reparse points.
- Se añadieron regresiones para firma válida PEM/raw, manipulación de metadatos, clave equivocada, firma ausente/malformada, JSON ambiguo, campos desconocidos, compatibilidad legacy, traversal, resolución exacta de rutas y symlinks.
- GitHub Actions CI run **47473268252** (#1359), commit `8210fdc9b2c5a0a98ba0f7fb8f28f5d6d987c21a`: **SUCCESS**, 4/4 jobs. Suite Python 3.12: **836 tests aprobados** en 40.783 s; smoke installers Linux, Windows y macOS aprobado; Keychain CRUD macOS aprobado; SBOM generado; `pip-audit` no encontró vulnerabilidades conocidas; sdist/wheel construidos.
- Artefacto CI `dist`: ID `15912542989`, SHA-256 ZIP `67544d68314f37f725f13ab12e6d8a13d5d151c0b8c8f22debd3d3a6f20de8b5`. Es un artefacto de CI, no una release de producción firmada ni aceptada para clientes.
- **Pendiente:** build con claves de publicación protegidas por Platform, validación del artefacto con las claves reales de publicación, instalación limpia/upgrade/rollback en equipos objetivo y aceptación nativa de firma/notarización. No se usó ni se generó ninguna clave privada de producción o de licencia.
- No se publicó una release ni se desplegó el Core como servicio remoto; mantiene instalación y ejecución local. **Progreso porcentual sin cambio.**

## Cierre de sesión remoto desde la GUI — 2026-12-05

- La pestaña AXYRON ATOMIC ahora ofrece **Cerrar sesión y revocar**; el botón permanece deshabilitado hasta que existe una sesión autenticada.
- La acción ejecuta `CorePlatformConnection.logout()` fuera del hilo de Tk, que solicita la revocación remota antes de limpiar el estado local.
- Si Platform devuelve un error transitorio, la GUI conserva la sesión y las credenciales locales y permite reintentar. Si la revocación remota ocurrió pero falla la limpieza del almacén local, la GUI deshabilita la inferencia y muestra el fallo de limpieza.
- La desconexión local por expiración sigue separada y no se presenta como revocación remota. La licencia local se conserva tras cerrar sesión.
- Añadido `tests/service/test_gui_remote_logout.py` para cubrir el despacho de la revocación y el fallo transitorio.
- **No ejecutado en este bloque:** tests, builds, instaladores ni CI. La prueba nueva está escrita, pero aún no verificada en ejecución.
- No se desplegó ni publicó una release. Carrera 2 permanece ABIERTA; progreso porcentual sin cambio.

## Revocación remota OAuth y cierre seguro de sesión Core — 2026-12-05

- `CorePlatformConnection.logout()` llama a `POST /api/core/oauth/revoke` con el bearer efímero vigente. Tras confirmación remota (o HTTP 401, que indica que ese bearer ya no es válido), elimina la credencial de refresh del almacén del sistema y limpia sesión/capacidades en memoria.
- Un fallo transitorio de red conserva la credencial local para permitir reintentar. `disconnect()` mantiene su semántica anterior de desconexión solo local; no se presenta como revocación remota.
- Se añadieron pruebas de logout remoto confirmado y de conservación de credenciales ante HTTP 503.
- Platform implementó el endpoint y lo desplegó en Railway producción: commit `75b24f351b0d1958b7cea721cb1793c22e160cff`, deployment `730dd74c-3d54-40ee-bdeb-12e0245f6eb9` SUCCESS, API Online y healthcheck 200.
- GitHub Actions CI run `47468708663` (#1352), commit `e5f967760eea55172e6f0b9e40003fb4e7378c61`: SUCCESS, 4/4 jobs. Pasaron lint/compile, suite de tests, validación del catálogo, SBOM, auditoría de dependencias, build de paquetes y smoke installers Linux/Windows/macOS; Keychain CRUD macOS también pasó.
- La integración sigue ABIERTA hasta ejecutar una prueba E2E autenticada Core↔Platform en un entorno de prueba y validar el flujo real de revocación en PostgreSQL y SQLite. No se aumentó el porcentaje de la carrera.

## Carrera 2 — validación estricta del contrato OAuth y recuperación ante respuesta perdida (2026-12-05)

- Se corrigió la validación del intercambio OAuth inicial: ahora rechaza respuestas que no sean objetos, tiempos de vida booleanos, expiraciones fuera de rango, tokens con caracteres de control y scopes distintos de `core_service`.
- Se corrigió el cliente de refresh para rechazar respuestas no-objeto y refresh tokens inválidos sin reemplazar la credencial segura ni avanzar el identificador de recuperación.
- Añadidas pruebas para metadatos inválidos en el intercambio inicial y en refresh, respuesta malformada, tokens con caracteres de control y recuperación simulada cuando Platform ya confirmó la rotación pero la respuesta se pierde. La prueba de respuesta perdida verifica que Core repite el mismo refresh token anterior y el mismo `requestId`; **simula el contrato remoto**, no sustituye una prueba E2E contra una instancia real de Platform.
- GitHub Actions run **47467141465** (#1348), commit `c897d87d556166cd90ad41176126848390e11b65`: **SUCCESS**, 4/4 jobs. Suite Python 3.12: **823 tests aprobados** en 42,127 s; compileall, lockfile verificado, dependency analyzer, validación del catálogo, SBOM, `pip-audit` (sin vulnerabilidades conocidas reportadas) y build sdist/wheel completados.
- Instaladores smoke Linux, Windows y macOS aprobados. En macOS también se completó el CRUD nativo de Keychain en el runner.
- Artefacto `dist`: ID `15909744523`, SHA-256 ZIP `dbb42a395da40fd7c08a28ddbfee968d2101b63e10d5b4a5134842dd0003d7c6`. No es un paquete firmado/notarizado para producción.
- Commits de este bloque: `d8618e83` (validador OAuth inicial), `b10a18e8` (pruebas OAuth), `b25f3b7e` (respuestas refresh malformadas), `c08c0545` (pruebas de payload malformado), `c897d87d` (recuperación de respuesta perdida simulada).
- **Pendiente:** integración E2E real contra Platform para rotación/replay, reuse detection, instalación vinculada, logout/revocación, cuenta/entitlement inactivos y migraciones PostgreSQL/SQLite; validación de credenciales en LaunchAgent/Secret Service/Windows SCM reales y concurrencia interproceso en cada SO. El middleware actual de Platform no incluye `/api/auth/logout` en el allowlist `core_service`; no se añadió una llamada de logout que vaya a fallar ni se modificó Platform.
- No se desplegó ni publicó release. Carrera 2 continúa ABIERTA; progreso porcentual sin cambio.

---

## Carrera 2 — validación del workflow endurecido (2026-12-05)

- GitHub Actions run **47466047794** sobre `main`: **SUCCESS** en los cuatro jobs.
- Linux/Python 3.12: **814 tests aprobados** en 42,165 s; compileall, lockfile verificado sin modificaciones, dependency analyzer, validación de aprobación del catálogo, catalog smoke, SBOM, `pip-audit` (sin vulnerabilidades conocidas reportadas) y build sdist/wheel completados.
- macOS: instalador smoke aprobado y prueba CRUD **real** con `keyring.backends.macOS`/Keychain completada; el test crea un elemento efímero, verifica lectura y lo elimina. La clave efímera del manifiesto aparece enmascarada en los logs de esta ejecución.
- Windows y Linux: instaladores smoke aprobados.
- El job de CI usa ahora `contents: read`; se eliminó la capacidad de empujar cambios a `main` desde el workflow. El lockfile se valida como archivo versionado y limpio.
- Artefacto `dist` del run: ID `15910216186`, SHA-256 ZIP `a5391827aa9f97a3a026ea50e79cd5f6e80aa3fac21ae961a6e946d2f4711c56`. Incluye sdist/wheel, SBOM y diagnósticos del build.
- Confirmación de seguridad: un run anterior imprimió la clave de firma efímera de test en sus logs; era una clave generada para esa ejecución, no una clave de producción ni de licencias. El workflow actual enmascara el valor antes de exportarlo y la nueva ejecución confirmó que el PEM no aparece sin enmascarar.
- **Alcance no cubierto:** Keychain validado bajo el usuario del runner, no desde un LaunchAgent cargado con licencia/credenciales reales; no valida ACL/consentimiento en instalaciones de clientes, rotación OAuth real contra Platform, SCM de Windows ni comportamiento de servicio tras reinicios.
- No se desplegó ni publicó una release a clientes. Los artefactos CI no equivalen a paquetes firmados/notarizados ni a aceptación de producción.
- **Progreso:** sin cambio porcentual. Carrera 2 sigue ABIERTA por las pruebas end-to-end restantes.

---

## Carrera 2 — primera validación CI y endurecimiento del workflow (2026-12-05)

- GitHub Actions run **47465675471** sobre el commit de código `3d4fdf5d8f71dc9b74f21f3856e4b86362d58fd3`: conclusión **SUCCESS**.
- Job Linux/Python 3.12: **814 tests ejecutados y aprobados**; compileall, análisis del grafo de dependencias, validación de herramientas con aprobación, smoke del catálogo, generación SBOM, `pip-audit` (sin vulnerabilidades conocidas reportadas) y build de paquete completados.
- Artefactos de build publicados en el run: sdist y wheel; SHA-256 del ZIP de artefactos: `69022943f82a35775c410afa017a8a4c47d59a53be3073994cf37d774714e46d`.
- Smoke de instalación completado con éxito en runners Linux, Windows y macOS. Esto valida los scripts de instalación en runners limpios, **no** la aceptación de servicios nativos, Keychain real, SCM ni el ciclo OAuth en equipos de clientes.
- **Hallazgo de seguridad en el workflow anterior:** el log del runner mostró la clave Ed25519 efímera de prueba creada para generar el manifiesto de Integrity Guardian. Era una clave temporal de CI, no la clave privada de producción ni la clave de licencias, pero no debía aparecer en logs.
- Corregido en `.github/workflows/ci.yml`: añadir máscara explícita antes de exportar la clave efímera; añadir smoke CRUD del Keychain nativo en macOS; reducir permiso de contenidos del job a lectura y eliminar el push automático de `uv.lock` desde CI.
- Commits del endurecimiento: `dc77043cd5cedc9914afb85977a9beda6e377275` y `381ca60d65071791840658fb0e2d8137c7e8e947`.
- **Pendiente de verificación:** no apareció un run de Actions asociado a esos dos commits de endurecimiento; por tanto, la máscara, el smoke nativo Keychain y el permiso reducido aún no están validados por una ejecución posterior.
- No se realizó despliegue ni publicación de release. El artefacto CI no es un instalador firmado/notarizado listo para clientes.
- **Progreso:** sin cambio porcentual. Carrera 2 permanece ABIERTA hasta completar Keychain real, OAuth/refresh en servicio, validación nativa y recuperación ante fallos.

---

## Carrera 2 — integración estática de credenciales macOS Keychain (2026-12-04)

- Confirmado en el código de `OSKeyringCredentialStore` que el allowlist admite el backend oficial `keyring.backends.macOS`, además de Windows Credential Manager y Linux Secret Service; los backends de archivo/chainer continúan rechazados.
- Añadida una prueba unitaria condicionada por mocks que cubre aceptación del backend macOS y ciclo get/put/delete. Esta prueba no invoca Keychain real ni demuestra permisos de usuario/servicio.
- Actualizada la matriz de plataformas para distinguir integración estática del backend de aceptación nativa.
- **Contexto del servicio confirmado:** `scripts/install/macos.sh` instala un LaunchAgent por usuario (`gui/<uid>`), por lo que el servicio actual se ejecuta bajo la identidad de la sesión interactiva y puede acceder al Keychain de ese usuario según su estado/ACL. Un futuro LaunchDaemon como root no compartiría automáticamente ese login Keychain y requeriría un diseño separado. No se copia el refresh token a archivos ni se debilita el almacén para sortearlo.
- **Pendiente:** verificar Keychain desbloqueado, ACL/consentimiento, persistencia tras reinicio, acceso desde el LaunchAgent real y rotación/revocación en macOS limpio; mantener bloqueado cualquier cambio futuro a LaunchDaemon hasta diseñar el acceso seguro a credenciales.
- **No ejecutado:** tests, Keychain real, macOS, launchd, builds, instaladores, CI/Actions ni despliegues. Revisión estática únicamente.
- **Progreso:** sin cambios; Carrera 2 permanece ABIERTA.

---

## Carrera 2 — bloqueo interproceso macOS para rotación OAuth (2026-12-04)

- Añadido backend macOS con `fcntl.flock`, separado de Linux y Windows, usando un archivo estable por UUID de instalación bajo `~/Library/Caches/Axyron-Core/locks`.
- La ruta se abre por descriptores de directorio, rechaza symlinks en los componentes abiertos, comprueba propiedad del usuario y permisos; los directorios propios de Axyron exigen modo privado y el archivo de lock exige archivo regular, propietario actual, modo privado y un único hard link.
- La adquisición comparte el bucle no bloqueante con timeout y el cierre del descriptor libera el lock incluso ante cancelación del contexto.
- Añadida prueba macOS condicionada a Darwin que comprueba permisos y contención entre dos clientes independientes. No ejecutada.
- **Hallazgo adicional corregido:** el backend Windows consultaba `ctypes.get_last_error()` dentro de su hilo de espera sin importar `ctypes` en el módulo. Ahora `ctypes` se importa a nivel de módulo; la ruta Win32 sigue pendiente de validación real.
- **Pendiente:** probar macOS en versión mínima soportada, instalación real, ejecución como LaunchDaemon/LaunchAgent y concurrencia multiproceso. Confirmar que el directorio home del servicio coincide con el usuario de la instalación y que el servicio conserva el mismo entorno.
- **No ejecutado:** tests, macOS, Windows, Linux runtime, builds, instaladores, servicios, CI/Actions ni despliegues. Revisión estática únicamente.
- **Progreso:** sin cambios; Carrera 2 permanece ABIERTA.

---

## Carrera 2 — bloqueo interproceso Windows para rotación OAuth (2026-12-04)

- Extendido `core/platform/refresh_lock.py` con mutex Win32 nombrado `Global\\AxyronCoreRefresh-<installation UUID>`; usa el DACL predeterminado del token creador y coordina procesos del mismo principal de servicio entre sesiones.
- La adquisición y liberación se ejecutan en el mismo hilo dedicado, requisito de propiedad de los mutex Windows. Se reconocen `WAIT_OBJECT_0`, `WAIT_ABANDONED`, timeout y error; la ruta Linux `flock` permanece separada.
- Añadida prueba de integración multiproceso condicionada a Windows; las pruebas Linux existentes se aíslan explícitamente a Linux.
- **Límite de seguridad:** el DACL predeterminado depende de la configuración del token de servicio. La prueba Windows real debe confirmar que el servicio y todos sus procesos usan el mismo SID y que el objeto global no queda accesible a identidades no autorizadas.
- **Validación:** revisión estática únicamente. No se ejecutaron tests, Windows, SCM, PowerShell, builds, instaladores ni Actions. No se afirma aceptación operacional.
- **Progreso:** sin cambios; Carrera 2 permanece ABIERTA.

---

## Carrera 2 — bloqueo interproceso Windows (nota de implementación anterior, supersedida)

- La nota previa describía un backend `LockFileEx` bajo `%LOCALAPPDATA%`, pero esa implementación no estaba presente en el código de `main` al iniciar esta continuación.
- La implementación vigente es el mutex Win32 global documentado en la sección inmediatamente anterior; no debe interpretarse esta nota histórica como código vigente ni como validación operacional.
- La seguridad ACL del mutex sigue pendiente de comprobación bajo la identidad real del servicio.

---

## Carrera 2 — Windows SCM runtime configuration gate (2026-12-04)

- Endurecido `core/service/windows_service.py`: antes de lanzar el proceso hijo, rechaza configuración no-JSON-object, archivos no regulares/reparse points o mayores de 64 KiB, binds distintos de `127.0.0.1`, licencia no obligatoria y rutas de keyring/Integrity Guardian ausentes o no absolutas.
- La comprobación es adicional a las validaciones del builder MSI; protege también el arranque del servicio frente a una configuración alterada después de instalar.
- **Validación:** revisión estática únicamente. No se ejecutaron PowerShell, Windows, SCM, MSI, tests, builds ni CI. No se afirma aceptación operacional.
- **Progreso:** sin cambios; Carrera 2 permanece ABIERTA.

## Carrera 2 — host de servicio Windows SCM (2026-12-03)

- Añadido `core/service/windows_service.py`: integración Win32 Service Control Manager, estados de servicio, proceso hijo para el CLI existente, health gate loopback antes de RUNNING y parada con timeout.
- `scripts/install/windows.ps1` registra el servicio en modo manual bajo LocalService y añade ACL de lectura/ejecución para el prefijo. Añadido `AXYRON_CORE_STATE_DIR` para que la activación interactiva y el servicio compartan la base de secretos/licencia cifrada; la ACL Modify queda limitada al directorio `state`. El prefijo predeterminado se movió a `%ProgramData%\\Axyron-Core`; el SCM recibe acciones de reinicio y control SHUTDOWN. La activación de licencia sigue siendo requisito antes del inicio.
- Documentación de release y matriz actualizada: el host SCM está implementado estáticamente, pero Windows no está aceptado ni se ha ejecutado.
- **Pendiente:** validación del ABI ctypes/SCM, permisos reales, arranque/parada, recuperación del servicio, MSI/EXE firmado, runtime autónomo, Authenticode, Guardian/manifiesto Windows, actualización/rollback y uninstall.
- Archivos: `core/service/windows_service.py`, `scripts/install/windows.ps1`, `docs/RELEASE.md`, `docs/INSTALL_MATRIX.md`, `PRODUCTION_100_GAP.md`.
- Commits: `97f70db`, `9468ff9`, `3246c00`, `f912a7f` (más documentación en este bloque).
- **No ejecutado:** tests, PowerShell, builds, instaladores, servicios, Actions. Solo revisión estática.
- **Progreso: sin cambios.** Carrera 2 sigue ABIERTA.

---

## Carrera 2 — generador de manifiestos para árboles nativos Windows/macOS (2026-12-04)

- Generalizado `scripts/release/build_integrity_manifest.py`: admite rutas explícitas repetidas con `--include` y versión `--version`, por lo que puede inventariar `core`, `security` e `integrations` desde un `site-packages` preparado, sin exigir `pyproject.toml` dentro del staging.
- El hashing abre cada archivo con `O_NOFOLLOW` cuando el sistema lo soporta y valida con `fstat` que sea un archivo regular.
- El escritor atómico no intenta abrir/fsync de directorios en Windows, donde `os.open` no ofrece el mismo mecanismo portable de POSIX.
- Documentado el contrato PowerShell/macOS en `docs/RELEASE.md`: el proceso de release firma después de instalar el wheel en staging; el cliente nunca recibe la clave privada.
- **Límite:** es una herramienta reutilizable, no un MSI/EXE ni un PKG terminado. No cubre Python runtime, dependencias de terceros, bootstrap ni servicio nativo. Windows/macOS siguen sin builders nativos conectados ni aceptación.
- Archivos: `scripts/release/build_integrity_manifest.py`, `docs/RELEASE.md`.
- Commits: `eb460e9`, `9aea13d`, `0e90dff`.
- **No ejecutado:** tests, builds, PowerShell, instaladores, servicios ni Actions. Solo revisión estática.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.

---

## Carrera 2 — confianza de clave y auditoría de integridad (2026-12-04)

- Añadido `read_trusted_public_key()` en `core/integrity/guardian.py`: abre el trust anchor sin seguir symlinks, valida descriptor de archivo regular, limita tamaño y rechaza contenido vacío.
- `core/cli.py` usa el lector seguro en lugar de `Path.read_bytes()`; evita cargar una clave pública desde un enlace simbólico final.
- `LocalSecurityRuntime` conserva el informe de verificación inicial y registra cada hallazgo de arranque en el AuditTrail existente. Si el guardián no puede producir un informe, registra un evento de fallo de verificación; las operaciones protegidas continúan denegadas.
- Archivos: `core/integrity/guardian.py`, `core/integrity/__init__.py`, `core/cli.py`, `core/service/security_runtime.py`.
- Commits de esta etapa: `2f10e08`, `5ca7e32`, `d7c2901`, `c00257d`.
- **No ejecutado:** tests, builds, instaladores, servicios ni Actions. Revisión exclusivamente estática.
- **Pendiente:** equivalentes Windows/macOS de manifiesto y trust anchor, validar el ciclo Debian en un entorno autorizado, inventario runtime/dependencias, pruebas de actualización legítima y manipulación, y validación multiplataforma de reparse points/TOCTOU.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.

---

## Carrera 2 — manifiesto de integridad firmado integrado en builder Debian (2026-12-04)

- Añadido `scripts/release/build_integrity_manifest.py`: calcula SHA-256 de los archivos de `core/`, `security/`, `integrations/` y `pyproject.toml`, genera el manifiesto canónico y lo firma Ed25519 usando exclusivamente `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY` del entorno de construcción.
- `scripts/release/build_deb.sh` genera el manifiesto sobre el árbol que empaqueta, deriva e instala la clave pública en `/etc/axyron-core/trust/integrity-public.pem`, crea `/etc/axyron-core/service.json` y configura la unidad systemd para iniciar con la verificación de integridad activada.
- La generación usa el Python 3.12 del runtime empaquetado, que ya contiene cryptography; no depende de la instalación de cryptography del host.
- La clave privada no se escribe en el paquete ni en el repositorio. El archivo de manifiesto queda fuera del conjunto que se hashea para evitar autorreferencia; la clave pública queda fuera del árbol de aplicación y bajo `/etc`.
- Archivos: `scripts/release/build_integrity_manifest.py`, `scripts/release/build_deb.sh`, `PRODUCTION_100_GAP.md`.
- Commits: `68e7a71`, `bcfaf99`, `6a4a472`, `7cca202`, `6e1a52d`, `fd4709f`, `255ded4`.
- **No ejecutado:** tests, builds, creación/instalación del .deb, servicios ni Actions. La integración está revisada estáticamente, no aceptada operacionalmente.
- **Endurecimiento estático adicional:** `IntegrityManifest.read` abre el manifiesto con `O_NOFOLLOW`, limita tamaño y valida descriptor regular; en POSIX, el hash de cada archivo recorre directorios mediante descriptores `dir_fd` y `O_NOFOLLOW`, reduciendo carreras de sustitución de componentes. El fallback Windows aún requiere manejo/validación nativa de reparse points y ACL.
- **Pendiente:** validar compatibilidad del formato y arranque real, cubrir binario Python/runtime y dependencias, integrar equivalente Windows/macOS, pruebas de actualización oficial y cambios maliciosos, completar revisión TOCTOU multiplataforma y comprobar evidencia de auditoría.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.

---

## CAREER 2 — ARPS Integrity Guardian baseline wired (2026-12-03)

- Añadido `core/integrity/guardian.py`: manifiesto canónico firmado Ed25519, hash SHA-256 de archivos declarados, detección de archivo crítico ausente/alterado, rechazo de rutas relativas inseguras y symlinks, e informe estructurado de hallazgos.
- Integración de runtime: `LocalSecurityRuntime` verifica al inicio y durante autorización/revalidación; si el manifiesto, la firma o un archivo crítico no se puede verificar, deniega operaciones protegidas y registra el rechazo en el audit trail.
- Configuración explícita: `integrity_manifest_path`, `integrity_public_key_path` e `integrity_installation_root`; CLI carga únicamente la clave pública provisionada localmente. No se incorpora ni genera clave privada en cliente.
- Archivos: `core/integrity/guardian.py`, `core/service/security_runtime.py`, `core/service/local_api.py`, `core/service/config.py`, `core/cli.py`.
- Commits: `2ce6ca1`, `e721a8b`, `9e2c1bf`, `cd2bd24`, `d89a9ca`, `34f12fb`, `816fce8`, `ab80532`.
- **No ejecutado:** tests, builds, instaladores, servicios ni Actions. Solo revisión estática de los cambios.
- **Pendiente antes de aceptar:** generador/provisión autenticada del manifiesto y trust anchor en los instaladores por OS; inventario de archivos críticos por release; pruebas de falsificación, sustitución, actualización legítima y cambios en runtime; revisión TOCTOU multiplataforma. Este baseline no habilita limpieza ni borrado automático.
- **Progreso: sin cambios.** La Carrera 2 permanece ABIERTA y la integración ARPS no está completa.

---

## CAREER 2 — Windows installer bootstrap correction (2026-12-03)

- Auditoría estática de `scripts/install/windows.ps1` detectó dos defectos: rutas de provisionamiento construidas con separadores duplicados y escritura de `service.json` con `Set-Content -Encoding UTF8`, que en Windows PowerShell 5.1 puede introducir BOM incompatible con lectores Python que usan UTF-8 estricto.
- Corregido: las rutas se construyen por segmentos con `Join-Path`; la configuración se escribe UTF-8 sin BOM en archivo temporal y se reemplaza al final.
- Esto solo corrige el bootstrap. Windows aún no tiene instalador MSI/EXE firmado ni registro de servicio Windows nativo; tampoco hay aceptación en equipo limpio.
- **No ejecutado:** PowerShell, tests, builds, paquetes, instalaciones ni Actions. Cambio revisado estáticamente.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.

---

## CAREER 2 — ARPS scope incorporated (2026-12-03)

- Se incorporó el plan maestro completo ARPS en `docs/ARPS_IMPLEMENTATION_MASTER_PLAN.md`.
- Se vinculó expresamente la integración ARPS de instaladores, servicios, autoprotección, limpieza y recuperación con la Carrera 2 de producción; la integración corresponde a ARPS Carrera 9 y depende de ARPS 1–8.
- Se documentó la distinción para evitar confusión: Carrera 2 de producción = instaladores/ciclo de vida OS; ARPS Carrera 2 = Integrity Guardian. No se mezclan ni se saltan las dependencias.
- La Carrera 2 de producción no puede cerrarse hasta aceptar la integración ARPS aplicable por OS. El plan ARPS no se considera implementado por haber sido documentado.
- **No ejecutado:** tests, builds, instaladores, borrados, despliegues ni Actions.
- **Progreso: sin cambios.** La Carrera 2 sigue ABIERTA.

---

## CAREER 2 — uninstall safety correction (2026-12-03)

- Auditoría de `core/service/uninstall.py` encontró un falso borrado seguro: sobrescribía como máximo los primeros 4096 bytes, ignoraba errores y luego eliminaba el archivo. Eso no garantiza sanitización, especialmente en SSD, snapshots o sistemas copy-on-write.
- Rehecho el plan: la eliminación destructiva requiere `managed_root` absoluto y existente; solo permite destinos dentro de esa raíz, rechaza symlinks y elimina lógicamente los archivos/directorios administrados. `secure_erase=True` falla explícitamente en vez de prometer algo que no puede garantizar.
- `scripts/service/uninstall_systemd_user.sh` ya no ignora errores al parar/deshabilitar el servicio: si falla, conserva la unidad y los datos y termina con error.
- No se encontraron uninstallers nativos Windows/macOS en las rutas auditadas. La integración CLI/GUI y el ciclo completo preserve/remove siguen pendientes.
- **No ejecutado:** tests, builds, instalaciones, borrados ni Actions.
- **Progreso: sin cambios.** Carrera 2 sigue ABIERTA; 2.6 está EN CURSO, no aceptada.

---

## CAREER 2 — atomic upgrade/rollback hardening (2026-12-03)

- Auditóse `core/service/lifecycle.py`: ya existían verificación de firma/hash, staging y cambio de punteros `current/previous`, pero el rollback automático no comprobaba que el puntero actual siguiera siendo el release que acababa de fallar y no validaba la salud del servicio restaurado.
- Corregido: `rollback-release` y `upgrade_release_with_health_check` rechazan un root de releases que sea symlink o no sea directorio; el rollback automático solo actúa si `current` sigue apuntando al release fallido; tras restaurar y reiniciar exige un segundo health check. Si falla, informa intervención manual en vez de afirmar recuperación.
- Sigue sin existir integración completa de descarga, activación y callbacks OS-specific en un actualizador de producción; tampoco hay aceptación frente a cortes, fallos del servicio o instalación limpia.
- **No ejecutado:** tests, builds, descargas, instaladores ni Actions.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA; 2.5 está EN CURSO, no completada.

---

## CAREER 2 — Debian service fail-closed correction (2026-12-03)

- Auditóse la unidad systemd generada por `scripts/release/build_deb.sh`: arrancaba `axyron-core serve` sin `--require-license`, por lo que el servicio empaquetado no exigía el gate de licencia que sí aplican los instaladores interactivos.
- Corregido: la unidad ahora exige `--require-license` y el keyring público `/etc/axyron-core/trust/core-license-keys.json`; el directorio de estado del usuario se prepara antes del arranque y el trust path se declara de solo lectura.
- La instalación queda deliberadamente bloqueada hasta que el operador provisiona el keyring por un canal autenticado. No se ha creado ni distribuido ninguna clave.
- **No ejecutado:** builds, tests, paquetes, instalaciones ni GitHub Actions. La corrección es estática y aún requiere aceptación en Debian limpio.
- **Progreso: sin cambios.** La Carrera 2 permanece ABIERTA; el .deb no está aceptado para producción.

---

## RELEASE 1.1 — integración de cuota y firma pendiente

- La ejecución de cada skill exige entitlement explícito de agente y skill antes del dispatch, además de los grants por herramienta y el Security Kernel.
- Se conectó la reserva y liquidación de unidades de ejecución al ledger de AXYRON Platform; las reservas usan idempotencia y vuelven a validar instalación, suscripción, revocaciones y límites en la transacción.
- Se endureció la respuesta de reserva para rechazar cuerpos malformados sin provocar excepciones de tipo.
- El script de release ahora falla antes de compilar si falta la clave Ed25519 protegida o si no es válida. El modo sin firma solo se permite con `AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=1`, explícitamente para artefactos de desarrollo. La firma generada se verifica localmente antes de escribir el manifiesto.
- **Estado 1.1: NO CERRADA.** La clave privada protegida no está disponible en el entorno local de Termux; no se debe copiar ni revelar en el chat. No se ha generado ni verificado el artefacto firmado.
- No se ejecutaron builds ni tests en esta continuación. El porcentaje del proyecto no aumenta por estos cambios sin evidencia de verificación.

---

# Project Progress — Axyron Cyber-Core

Registro por carreras. El porcentaje representa progreso funcional REAL verificado
por la suite de tests, no conteo de archivos ni documentación.

Estado inicial al comenzar este plan (commit `1b6417e`):
- Suite de regresión: 798 passed / **57 failed**.
- Roadmap: 119/199 ítems (implementation baseline), NO PRODUCTION VERIFIED.
- Causa dominante: endurecimiento fail-closed de producción (binding de principal,
  contexto autenticado, clasificación de riesgo) con ~56 tests desactualizados,
  más 3 bugs reales y 1 contracto a medias (binding principal Platform).

---

## CAREER 0 — Baseline Stabilization (test/core hardening alignment)
**Estado:** COMPLETA · **Fecha:** 2026-12-01 · **Commit:** `9a26b66` (ver git log)

### Funcionalidades completadas / corregidas
1. **Platform principal binding completado end-to-end** (Carrera 18/5 parcial):
   - `CorePlatformConnection` acepta `principal_binder` y re-bindea la snapshot de
     grants al principal autenticado en cada lectura (`capabilities` property).
   - `build_desktop_security_runtime` bindea los grants al `owner_id` autenticado.
   - `PlatformInferenceAgent` pasa `principal_id=task.requested_by` a
     `require()` — antes el hueco permitía consumir cuota sin principal.
2. **Contexto autenticado propagado en agentes de seguridad del producto**:
   `AssetDiscoveryAgent`, `NetworkExposureAgent`, `VulnerabilityScannerAgent`
   implementan `execute_with_context(task, context)` y adjuntan el AuthContext a
   cada `ToolInvocation` (antes el executor los denegaba con
   `tool-auth-context-invalid` — los agentes no podían ejecutarse bajo el kernel real).
3. **Clasificación de riesgo de tools first-party**: `asset.inspect`,
   `network.exposure.inspect`, `vulnerability.scan` añadidos como read_only en
   `core/catalog/tool_policy.py` (productos de inspección in-scope).
4. **Catálogo: 214 mappings skill→tool muertos reparados**: el allowlist del agente
   ahora es la unión de DOMAIN_TOOLS + tools declarados por sus skills
   (`core/catalog/registries.py`). Matriz: 394 DECLARED / 6 FALLBACK_REVIEW / 0 FAIL.
5. **Workspace isolation del memory manager**: el handler default rechaza
   `db_path`/`principal_id` caller-controlled con envelope `unavailable`
   explícito (antes ignoraba silenciosamente — vector de fuga latente).
6. **Target mismatch estructurado**: `CatalogTaskAgent._execute_skill` devuelve
   denial `blocked` auditable en vez de excepción no estructurada.
7. **`execute_plan` soporta `task_factory` asíncrono** para flujos de aprobación.
8. **Bug real corregido**: `InMemoryEvidenceStore.list_for_task` usaba `offset`
   no definido (`NameError` en runtime). Firma alineada al Protocol y al store SQLite.
9. **`_persist_final` y el flujo de planeación**: alineados; y los 3 test doubles
   (`_Allow`, `AllowAll`, `LegacyAuthorizer`) actualizados al contrato `revalidate`.

### Verificaciones
- Suite completa: **855 passed / 0 failed** (desde 57 failed).
- Ejecutada 2 veces completa para confirmar determinismo (también tras el fix
  del flake del approval store: determinista).

### Problemas encontrados
- 57 tests rojos con 7 causas raíz (ver arriba).
- Test flake en `test_sqlite_approval_consume_rejects_expired_approved_decision`
  (aparece solo en ejecución de paquete completo, no aislado; determinista tras
  alinear la suite; re-ejecutar en Career 25 para confirmar).
- `CorePlatformConnection.__new__` en tests de fail-closed requería getattr
  defensivo para `_principal_binder`.

### Problemas corregidos
- Todos los anteriores, sin reducir controles de seguridad (ningún allow-all,
  ninguna autenticación relajada; los tests se actualizaron al contrato estricto).

### Riesgos restantes
- Flake del approval store bajo concurrencia de paquete completo — monitorear.
- Los handlers default del catálogo (50 unavailable) siguen dependiendo de
  inyección de providers reales — es la frontera de diseño correcta, no un bug.

### Criterio de aceptación
**PASS** — suite verde, contrato de seguridad endurecido sin bypasses.

### Progreso real del proyecto
- **60%** (implementation baseline funcional; +1pt real por cierre del binding
  de principal y propagación de contexto autenticado en agentes del producto).

---

## CAREER 1-4 — Architecture/Identity/Authz/Policy (verification + completion pass)
**Estado:** COMPLETA · **Fecha:** 2026-12-01

### Funcionalidades completadas / corregidas
1. **API HTTP `/v1/catalog/submit` reparado (bug de producción)**: el handler
   desreferenciaba `session.principal` (inexistente) y todo submit autenticado
   real devolvía 500. Ahora usa el contrato `LocalClientSession`
   (`principal_id` + `context`). Test e2e sobre HTTP real: allow, deny por
   capability, principal-mismatch 403.
2. **Circular import licensing↔platform corregido**: `import
   core.licensing.activation` crasheaba el intérprete. `connection` resuelve
   activation perezosamente y `core.licensing.__init__` re-exporta vía
   `__getattr__`.
3. **GUI desktop conectada a datos reales**: `axyron-core desktop` arrancaba
   con `EmptyGuiDataProvider` (panel siempre vacío). Ahora compone
   `SQLiteGuiDataProvider` principal-scoped sobre state/evidence.
4. **Código muerto eliminado**: `core/catalog/skill_handlers.py` (226 líneas,
   0 importers, documentado como legacy no-operacional).
5. **Carreras 1-4 (arquitectura, identity, authorization, policy engine)
   verificadas por suite**: kernel fail-closed, capability exact-scope, tool
   permissions version/digest-pinned, revalidación pre/post-dispatch, audit
   chain — 202 tests re-ejecutados individualmente + suite completa verde x3.
6. **Roadmap reconciliado con evidencia de ejecución**: 19 ítems
   'local execution pending' ejecutados y marcados; 119/199 → 140/199
   (70.35% implementation baseline). Blockers externos quedan abiertos y
   documentados.

### Verificaciones
- Suite: 865 passed / 0 failed (incl. 9 tests de failure modes nuevos).
- Suite ejecutada 4 veces completas en el día, determinista.
- Smoke e2e real: serve + bootstrap-admin + catalog-provision + HTTP submit
  autenticado (allow + 2 denials verificados con curl).
- bandit: 0 high; 7 medium triaged como falsos positivos documentados en
  docs/SECURITY_SCAN.md.

### Criterio de aceptación
**PASS** — sin bypasses, sin allow-all, sin mocks como implementación real.

### Progreso real del proyecto
- **68%** (implementation baseline funcional; +8 por: API HTTP funcional
  end-to-end con auth real, GUI wired a datos reales, import cycle reparado,
  roadmap ejecutado, failure modes cubiertos).

---

## CAREERS 5-28 — Security hardening, DevSecOps, observability, release readiness, acceptance
**Estado:** COMPLETA · **Fecha:** 2026-12-01

### Funcionalidades completadas / corregidas
1. **Native Linux launcher compilable de nuevo** (Career 24/bloque sandbox):
   `#ifdef __NR_prctl` sin cerrar dejaba el filtro seccomp truncado; NUL
   mal escapados en validación strtol; incluye `sys/sysmacros.h` (makedev) y
   fallback del define Landlock ABI-5. Build con -Wall -Wextra -Werror OK;
   24 tests layout/adversarial + 13 make native-linux-test pasan.
2. **DevSecOps (Career 15)**: dependencia runtime única del producto
   (`cryptography`) con floor elevado a >=49.0.1 (parchea
   PYSEC-2026-3552/3553/3554); audit documentado en docs/DEPENDENCY_AUDIT.md;
   bandit baseline en docs/SECURITY_SCAN.md (0 high).
3. **Release readiness (Career 28)**: verificador de artefactos reparado
   (prefijos './' en SHA256SUMS no matcheaban); tar.gz y .deb verificados OK.
4. **Observabilidad (Career 23)**: `configure_logging` existía sin wire —
   `serve()` ahora instala logging JSON estructurado sin payloads.
5. **Acceptance E2E (Career 29)**: 6 escenarios requeridos contra composición
   real (HTTP loopback, identity SQLite, kernel, audit chain, state store):
   happy path login→…→storage, invalid-license denial, unauthorized agent
   denial+audit, wrong-principal denial, malformed-request 400s, health.
6. **Resilience (Career 26)**: 9 failure-mode regressions explícitos
   (provider offline, credencial inválida, licencia expirada, permiso
   denegado, input malformado, timeout, storage corrupto, red, partial
   failure) — todos fail-closed con reason auditado.
7. **Roadmap reconciliado**: 140/199 ítems (70.35%) con evidencia de
   ejecución; blockers externos documentados y sin cambios.

### Verificaciones
- Suite: **870 passed / 0 failed**, 7 corridas completas en el día
  (determinista; un flake transitorio observado 1 vez y no reproducible en
  4 corridas con --tb=line).
- make native-linux + native-linux-test OK.
- verify_installer.sh OK para tar.gz y deb.
- pip-audit: dependencia del producto limpia.

### Criterio de aceptación
**PASS** — los 6 escenarios de acceptance requieren PASS en la suite.

### Progreso real del proyecto
- **72%** (implementation baseline funcional).

---

## CAREER 27-29 FINAL — Documentation, release readiness audit, acceptance
**Estado:** COMPLETA · **Fecha:** 2026-12-01 · **HEAD:** `43bf9b7`

### Funcionalidades completadas
- README y ROADMAP_STATUS actualizados al comportamiento real (suite 870,
  GUI wired, evidencia de ejecución).
- Matriz 80x400x70 refrescada con evidencia verificada; snapshot 68 obsoleto
  eliminado.
- FINAL_PROJECT_AUDIT.md generado con el cierre completo.
- Todo subido a origin/main (1b6417e → 43bf9b7).

### Criterio de aceptación
**PASS**

### Progreso real del proyecto
- **72%** implementation baseline (140/199 ítems con evidencia de ejecución).
- **Producción: NO VERIFICADA** — los 59 ítems restantes son gates externos
  (firmas, instaladores, API de Platform en vivo, revisión independiente),
  documentados y sin ocultamiento.

---

## PASS ADICIONAL — Implementación de handlers locales baseline (post-auditoría)
**Estado:** COMPLETA · **Fecha:** 2026-12-01 · **HEAD:** `5b692b6`

### Funcionalidades implementadas (26 handlers con lógica real nueva)

1. **CVSS v3.1 completo**: ecuaciones ISS/Impact/Exploitability de la spec
   oficial, Roundup correcto, fórmula scope-changed, bandas de severidad —
   verificado contra 7 vectores de referencia oficiales de la API de NVD.
2. **CVE lookup**: set de referencia de alto impacto integrado (Log4Shell,
   Heartbleed, Zerologon, regreSSHion...) con not-found honesto.
3. **Log analyzer real**: extracción de niveles, timestamps, IPs, correlación
   de fuentes repetidas.
4. **Static analyzer**: análisis AST estructural (imports peligrosos, exec/
   eval, bare except, literales de credenciales) sobre sets acotados.
5. **Test generator**: skeletons deterministas por AST con paths de error por
   tipo de excepción levantada.
6. **Data validator**: validación JSON-Schema-style acotada (type/required/
   properties/additionalProperties/enum/min-max/pattern/items).
7. **Data transformer**: flatten/dedupe/sort/project/mask/normalize/to_json.
8. **DNS lookup / TLS inspector / SSL checker**: resolución real, inspección
   de certificados (vigencia, SANs), postura TLS con probe de protocolos
   deprecados (autorización requerida para conexión activa).
9. **Git manager**: lectura read-only por subprocess (status/log/branch/diff).
10. **Process manager**: enumeración /proc (pid/name/state), sin control.
11. **Log collector**: archivos workspace, directorios *.log, journalctl.
12. **Knowledge graph**: grafo en memoria request-scoped con BFS path.
13. **SQL executor**: queries read-only single-statement sobre SQLite local
    explícito (URI mode=ro), mutaciones rechazadas antes de ejecutar.
14. **Database manager**: schema/tables/stats read-only sobre path explícito.
15. **Profiler**: perfil estructural AST (funciones/clases/complejidad).
16. **Package manager**: inventario importlib.metadata read-only.
17. **Monitoring client**: métricas locales reales (CPU/RSS/fds/load).
18. **Vector search**: similitud coseno TF sobre documentos del caller.
19. **Embedding generator**: embedding TF hash-proyectado con L2, honesto
    sobre ser léxico (no modelo aprendido).
20. **Model evaluator**: métricas deterministas sobre predicciones provistas
    (exact-match, refusal rate, precision/recall/F1 binario).
21. **Model registry**: superficie de config de inferencia del runtime; el
    catálogo en vivo queda como frontera externa explícita.
22. **Policy engine**: preview del risk classifier (nivel, aprobación, razones)
    con el kernel nombrado como autoridad; el preview nunca otorga.
23. **Approval manager**: listado read-only de pendientes sobre gate inyectado.
24. **Incident manager**: listado read-only de casos SOC principal-scoped.
25. **YARA scanner**: evaluador de subconjunto de sintaxis YARA (reglas de
    string planas, any/all/N-of conditions) — parser por fragmentos con llaves,
    8 casos de referencia OK.
26. **Web scraper / HTML parser / DOM inspector**: parsing stdlib real
    (títulos, headings, links, handlers inline, selectores acotados).

### Restantes (20) — deliberadamente externos, no implementables sin recursos
externos: web_search/web_browser/http_client/whois (red), asset_discovery/
port_scanner/service_detector/vulnerability_scanner/nmap/http_security_tester
(escaneo activo autorizado), shell_executor/sandbox_executor/test_runner
(ejecución), docker/kubernetes/cloud/ci_cd/deployment (clientes externos).

### Verificaciones
- Suite: 873/873, 6+ corridas deterministas.
- CVSS contra NVD oficial: 7/7.
- Push a origin/main en cada carrera (0 commits sin pushear).

### Progreso real del proyecto
- **75%** implementation baseline — los handlers del catálogo pasaron de
  '50 unavailable por diseño' a '44 reales locales + 6 inyectados + 20
  externos deliberados'.

---


---

## CAREER 1 — Release trust chain (in progress)
**Estado:** EN CURSO · **Fecha:** 2026-12-03

### Trabajo realizado en este avance
- Se amplió `scripts/release/verify_installer.sh` para verificar firmas
  detached de Cosign mediante `cosign verify-blob`.
- Se añadió el modo de verificación de producción
  `AXYRON_RELEASE_REQUIRE_COSIGN=1`: falla cerrado si falta la clave pública
  provisionada, la firma del artefacto o el ejecutable Cosign.
- Se documentó el procedimiento de firma, publicación del archivo
  `.sig` junto al artefacto y verificación con clave pública provisionada
  fuera de banda en `docs/RELEASE.md`.

### Estado de los ítems de esta carrera
- **1.1:** se respeta el cierre declarado por el responsable del proyecto;
  no se reabre en este avance.
- **1.2:** PARCIAL — existe verificación Cosign en el script, pero falta
  generar/provisionar la clave del publicador, firmar artefactos reales y
  validar la verificación en los sistemas destino.
- **1.3:** PENDIENTE — falta provenance/attestation SLSA verificable. No se
  habilitó ni ejecutó GitHub Actions/CI.
- **1.4:** PENDIENTE — falta distribuir el keyring público de licencias
  mediante un canal de instalación confiable y probar el bootstrap de un
  cliente limpio.

### Verificaciones
- No se ejecutaron tests, builds, lint, CI ni verificaciones de artefactos.
- No se generaron claves ni firmas reales.
- No se afirma que la cadena de confianza esté lista para producción.

### Criterio de cierre
La carrera no se marcará completa hasta que los ítems aplicables tengan
evidencia verificable de firma, provenance y bootstrap de confianza.


### Continuación de CAREER 1 — 2026-12-03
- **1.2 — avance de implementación:** `stage_verified_linux.sh` ahora exige
  firma detached Cosign válida del wheel antes de invocar pip. La clave pública
  se obtiene de un path de confianza independiente; se mantienen además la
  verificación Ed25519 del manifiesto y el SHA-256 exacto. El verificador
  general también admite el modo Cosign fail-closed documentado previamente.
- **1.4 — mecanismo implementado, operación externa pendiente:**
  `scripts/install/provision_license_keyring.py` valida el keyring, comprueba
  las claves Ed25519, copia a un temporal, vuelve a validar y hace reemplazo
  atómico con permisos privados. `scripts/install/linux.sh` permite
  provisionarlo durante la instalación cuando el operador entrega una fuente
  independiente mediante `AXYRON_CORE_LICENSE_KEYRING_SOURCE`.
- Se documentó el procedimiento para Linux y la utilidad reutilizable en
  Windows/macOS en `docs/RELEASE.md`.
- **1.3 permanece pendiente:** no se generó provenance SLSA nivel 2+ ni se
  modificó/ejecutó GitHub Actions.
- **No se ejecutaron tests, builds, lint ni CI**, según la instrucción vigente.
  No se generaron claves, no se firmaron releases reales y no se conectó una
  fuente externa de keyring. Por tanto 1.2 y 1.4 aún no cumplen sus criterios
  completos de aceptación y la Carrera 1 continúa abierta.


### CAREER 1 — avance adicional de firma automática (2026-12-03)
- `scripts/release/build_release.sh` exige en modo producción una clave
  privada Cosign protegida y su clave pública correspondiente provisionada
  independientemente. Firma los artefactos finales y verifica cada firma
  inmediatamente después de generarla.
- La única excepción es el modo explícito de artefacto de desarrollo
  `AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=1`; no es aceptable para producción.
- `scripts/release/stage_verified_linux.sh` verifica Cosign antes de pasar
  el wheel a pip, además de verificar el manifiesto Ed25519 y el SHA-256.
- Se documentó la invocación del build firmado y el procedimiento de
  provisión de claves en `docs/RELEASE.md`.
- **1.2 sigue sin aceptación final:** falta ejecutar un release real con
  infraestructura de firma autorizada y comprobar firma/verificación en el
  entorno instalador/CI aplicable.
- **1.3 sigue pendiente:** SLSA 2+ requiere provenance emitida por un builder
  confiable; no se activó GitHub Actions ni se generó una attestation.
- **1.4 sigue parcialmente implementado:** el mecanismo de provisión existe,
  pero falta recibir una keyring real por canal independiente y completar
  activación en un cliente limpio.
- No se ejecutaron tests, builds ni CI; no se generaron ni utilizaron claves
  reales. No se incrementa el porcentaje.


### CAREER 1 — endurecimiento del gate de instalación (2026-12-03)
- **1.2 — más cobertura de ejecución:** `verify_installer.sh` ahora exige
  Cosign por defecto y rechaza clave pública, firma o binario ausentes,
  symlinks y firmas inválidas. El único bypass es el modo explícito de
  desarrollo sin distribución.
- Se eliminó el rechazo prematuro de MSI/PKG en el verificador genérico:
  ahora se comprueba la firma detached Cosign; la validación nativa
  Authenticode/Developer ID/notarización permanece separada y pendiente en
  sus carreras de sistema operativo.
- Se añadió `scripts/install/install_verified_deb.sh`, que verifica hash y
  firma antes de invocar `dpkg -i`, evitando ejecutar scripts del paquete
  antes de validar la autenticidad del publicador.
- Se consolidó `docs/RELEASE.md` para eliminar instrucciones antiguas que
  describían el verificador como opcional.
- **1.2 sigue sin aceptación completa:** no hay evidencia de un release real
  firmado con claves de producción ni de ejecución en instaladores/CI reales.
- **1.3 sigue pendiente:** no se generó attestation SLSA 2+; requiere un
  builder confiable y una ejecución de release autorizada. No se modificó
  ni ejecutó GitHub Actions/CI.
- **1.4 sigue parcialmente implementado:** la herramienta de provisión y el
  hook Linux existen; falta una keyring de licencias real autenticada por
  canal independiente y una activación comprobada en cliente limpio.
- No se ejecutaron tests, builds, lint, CI ni instaladores; tampoco se
  generaron/consumieron claves o firmas reales. El progreso porcentual no
  cambia.


### CAREER 1 — bootstrap de confianza multiplataforma (2026-12-03)
- **1.4 — avance de implementación:** los instaladores Linux, Windows y
  macOS aceptan ahora una fuente externa indicada por el operador mediante
  `AXYRON_CORE_LICENSE_KEYRING_SOURCE` y llaman al mismo provisionador
  validado, con escritura atómica y permisos restringidos.
- La fuente sigue siendo responsabilidad del operador y debe llegar por un
  canal autenticado independiente; no se descarga ni se confía en el keyring
  desde el mismo artefacto de release.
- **1.4 sigue sin aceptación final:** falta recibir el keyring real del
  publicador y comprobar activación en una instalación limpia en cada OS
  soportado.
- No se ejecutaron instaladores, tests, builds, lint ni CI.

### CAREER 1 — worker de firma integrado en GitHub Actions (2026-12-03)
- Se reutilizó el workflow existente `.github/workflows/ci.yml`; no se creó un
  workflow paralelo.
- Se añadió el job `release-signed`, condicionado a tags de versión `v*`.
  Depende de que terminen correctamente los jobs existentes de tests e
  instaladores Linux/macOS/Windows.
- El job instala Cosign, exige los secretos protegidos para la clave Ed25519
  del manifiesto y el par de claves Cosign, admite passphrase opcional para
  clave Cosign cifrada, ejecuta `scripts/release/build_release.sh`, verifica
  cada artefacto con `scripts/release/verify_installer.sh` y sube el bundle
  firmado como artefacto de Actions con retención de 90 días.
- Las claves Cosign se escriben con permisos restringidos en el directorio
  temporal del runner y se eliminan en un paso `always()`; la clave Ed25519
  del manifiesto solo se pasa por entorno.
- Se documentaron los secretos necesarios, la condición de ejecución por tag,
  el comportamiento fail-closed y el límite actual: el bundle queda como
  artefacto de Actions; no se publica automáticamente en GitHub Releases ni
  en un registry.
- **1.2: IMPLEMENTACIÓN DEL WORKER — PARCIAL.** Falta configurar los secretos
  reales, proteger los tags de producción y ejecutar una release etiquetada
  para demostrar firma, verificación y subida reales. No se afirma que exista
  ya una release firmada.
- No se ejecutó GitHub Actions, tests, builds ni instaladores desde esta
  sesión; no se generaron, leyeron ni publicaron claves reales. El porcentaje
  del proyecto no cambia.

## CAREER 1 — Release trust chain (continuation)

- **1.1:** treated as completed per the project owner's explicit status; not reopened here.
- **1.2:** the existing tag-triggered `release-signed` worker signs the release manifest with the protected Ed25519 publisher key and signs distributable artifacts with the independent Cosign publisher key. It verifies signatures before uploading the bundle. The worker has not been executed; operational acceptance remains pending.
- **1.3:** added GitHub artifact build-provenance attestation generation to the same release worker, using its OIDC identity and scoped `id-token: write` / `attestations: write` permissions. Added per-distributable `gh attestation verify` before upload. Implementation is committed; an actual tag release and independent verification are still required for closure.
- **1.4:** the validated atomic public-keyring provisioning utility and installer hooks exist. The real publisher keyring still must be delivered through an independently authenticated channel and verified on a clean client before closure.
- No tests, builds, or GitHub Actions workflows were run. No completion percentage was increased because runtime evidence is still outstanding.

### CAREER 1 — pendientes exactos para cerrar la cadena de confianza (2026-12-03)

Esta lista es el registro operativo de cierre de la Carrera 1. Complementa los
ítems 1.1–1.4 anteriores; no los sustituye ni declara completada la carrera.
La implementación de bootstrap de la clave pública de manifiestos ya está
registrada en `docs/RELEASE.md`. Lo que falta demostrar/terminar es:

- [ ] **C1.5 — instalación limpia y persistencia del trust anchor:** instalar
  desde cero en Linux, Windows y macOS; comprobar que cada instalador descarga
  la clave pública Ed25519 desde el endpoint HTTPS de AXYRON Platform, valida
  formato/algoritmo y la escribe atómicamente en la ruta de confianza esperada.
  Verificar permisos, actualización segura, comportamiento ante red caída,
  respuesta inválida, redirect, clave ausente y rutas personalizadas
  (incluido PREFIX en Linux). Confirmar que CLI y actualizador leen exactamente
  ese mismo archivo y no una copia o ruta alternativa.
- [ ] **C1.6 — publicación real firmada desde Platform:** completar y ejecutar
  el flujo autorizado de publicación para que, después de fijar los hashes
  finales de los artefactos, genere el manifiesto definitivo y lo firme con
  `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY` almacenada exclusivamente en Railway.
  La clave privada no se descarga al cliente, no se incorpora al artefacto y
  no se expone mediante un endpoint público de firma. Registrar evidencia de
  manifiesto, firma y hashes de una release real.
- [ ] **C1.7 — verificación end-to-end y gate del actualizador:** verificar una
  release real en Cyber-Core usando automáticamente la clave pública
  provisionada en C1.5. Confirmar aceptación de la release legítima y rechazo
  de manifiesto alterado, firma inválida/ausente, hash distinto, clave
  incorrecta y trust anchor ausente. Confirmar que el actualizador verifica
  antes de activar, instalar o ejecutar cualquier artefacto y que no existe
  ruta alternativa que omita el gate.

**Criterio de cierre de C1.5–C1.7:** evidencia reproducible en los tres sistemas
operativos soportados; una release real firmada por Platform; verificación
correcta desde una instalación limpia; rechazo fail-closed de todos los casos
negativos. Mantener la Carrera 1 ABIERTA hasta cumplirlo.

**Restricciones de ejecución:** trabajar en `main`; no ejecutar tests, builds,
instaladores ni GitHub Actions/CI sin autorización expresa. No incrementar el
porcentaje por documentación o implementación no verificada. Mantener todas
las claves privadas exclusivamente en sus entornos protegidos.

Referencia técnica: [docs/RELEASE.md](docs/RELEASE.md).


## CAREER 2 — Instaladores nativos y ciclo de vida por OS (2026-12-03)

- **Carrera iniciada en main.** Se auditó el empaquetador Debian existente y se
  detectó un fallo importante: los errores al copiar el código se ocultaban con
  `|| true`, permitiendo producir un paquete incompleto.
- **2.1 — EN CURSO, NO CERRADO:** `scripts/release/build_deb.sh` ahora falla
  ante fuentes obligatorias ausentes o errores de copia, valida versión y
  arquitecturas Debian permitidas, configura el lanzador con `PYTHONPATH`,
  incluye documentación/configuración cuando existen e inspecciona la metadata
  del .deb generado. Commit: `a97ad844af65a8c8c86d2c16248ea384020e504d`.
- **Bloqueo identificado:** el .deb todavía depende del Python del sistema y
  del paquete `python3-cryptography`; por tanto, no cumple instalación offline
  en máquinas limpias. Requiere resolver 2.4 (runtime embebido + wheels) antes
  de poder aceptar 2.1.
- **2.2–2.7:** siguen pendientes; no se declara ningún instalador nativo,
  servicio, actualización, desinstalación ni matriz OS como producción validada.
- Se actualizó el estado detallado de la sección 2 en
  `PRODUCTION_100_GAP.md`. Commit:
  `952c0d5ebcfb8bb756830fb81ea3b3f857f110cf`.
- No se ejecutaron tests, builds, instaladores ni GitHub Actions/CI. No se
  incrementa el porcentaje del proyecto; el cambio requiere validación
  posterior y evidencia de instalación real.


## CAREER 2 — Instaladores nativos y ciclo de vida por OS (continuación)
**Estado:** EN CURSO · **Fecha:** 2026-12-03 · Rama: `main`

### Corrección crítica y cambios
- Se detectó que `scripts/release/build_deb.sh` estaba físicamente truncado a mitad de una línea; no era ejecutable como script completo. Se reemplazó por una implementación íntegra fail-closed.
- El builder ya no acepta depender de Python del sistema ni de `python3-cryptography`: exige `AXYRON_PYTHON_RUNTIME_DIR`, CPython 3.12, `cryptography >=49.0.1` y arquitectura nativa coincidente; incluye el runtime dentro del paquete.
- Se añadió `docs/PYTHON_RUNTIME_BUNDLE.md` con el contrato de bundle relocatable, requisitos de confianza y la interfaz de empaquetado.
- Se actualizó `PRODUCTION_100_GAP.md`: 2.1 y 2.4 siguen abiertos; no se declara instalación ni runtime verificados.

### Límites y verificaciones pendientes
- No se adquirió ni fijó un runtime upstream; no se inventaron hashes ni firmas.
- No se ejecutaron tests, builds, paquetes, instaladores ni GitHub Actions/CI.
- No se incrementa el porcentaje. La firma del .deb, auditoría ABI, instalación limpia, upgrade, rollback y uninstall continúan pendientes.


## CAREER 2 — adquisición de runtime Linux x86_64
**Estado:** IMPLEMENTACIÓN AÑADIDA · **Fecha:** 2026-12-03 · Rama: `main`

- Se verificó el origen upstream: release inmutable `20261201` de `astral-sh/python-build-standalone`, CPython 3.12.16 para `x86_64-unknown-linux-gnu`. El asset de instalación tiene SHA-256 publicado por GitHub: `ed82eead6b80ced86c75b6c7ecaa204e2dc4cb5b780eea0475f68414595afe55`.
- Se añadió `scripts/release/fetch_python_runtime_linux_amd64.sh`: valida el SHA antes de extraer; restringe el root del tar y usa el filtro seguro de Python 3.12; descarga versiones fijas de cryptography 51.0.0, cffi 2.0.0 y pycparser 2.23; valida los hashes PyPI antes de instalar offline al bundle; verifica imports y versiones.
- Se documentó el procedimiento en `docs/PYTHON_RUNTIME_BUNDLE.md` y se actualizó el estado 2.4 en `PRODUCTION_100_GAP.md`.
- **No se ejecutó** el script, no se descargaron binarios, no se construyó el .deb ni se validó ABI/instalación en Debian/Ubuntu. La provenance/attestation upstream y la aceptación en máquinas limpias siguen pendientes. No se incrementa el porcentaje.


## CAREER 2 — systemd path escaping hardening (2026-12-03)

- Auditoría estática de core/service/systemd.py detectó que EnvironmentFile= interpolaba la ruta sin escapar espacios y que los paths no neutralizaban %, reservado para expansión de especificadores systemd.
- Corregido: EnvironmentFile utiliza el escapador común de rutas absolutas; los paths escapan % como %%, además de espacios, tabuladores y barras invertidas.
- Alcance limitado al renderizado de rutas. No crea ni registra servicios, no integra todavía el instalador Linux con systemd y no cierra ningún criterio de aceptación.
- No ejecutado: tests, builds, unidades systemd, instaladores ni Actions. Revisión estática únicamente.
- Progreso: sin cambios. Carrera 2 sigue ABIERTA.


## CAREER 2 — Debian launcher environment isolation (2026-12-03)

- Auditoría estática de scripts/release/build_deb.sh detectó que el wrapper del paquete heredaba PYTHONPATH del entorno del usuario/systemd, permitiendo importar módulos ajenos al paquete.
- Corregido: elimina PYTHONHOME/PYTHONUSERBASE, fija PYTHONPATH al directorio de la aplicación y desactiva el user site de Python.
- Esto endurece el launcher del .deb; no demuestra aislamiento total ni integra todavía instalación/activación del servicio. El paquete no está construido ni aceptado.
- No ejecutado: tests, builds, paquetes, instalaciones ni Actions. Revisión estática únicamente.
- Progreso: sin cambios. Carrera 2 sigue ABIERTA.


### CAREER 2 — systemd renderer input hardening (2026-12-03)

- Auditoría estática de `core/service/systemd.py` detectó que `ExecStart`
  aceptaba CR/NUL y permitía expansión de especificadores `%`; además, la
  validación de variables de entorno podía lanzar `IndexError` con una clave
  vacía y no rechazaba explícitamente tipos/valores con NUL.
- Corregido: valida `ExecStart`, `WorkingDirectory` y valores de entorno
  contra caracteres de control; neutraliza `%` en `ExecStart`; y valida los
  nombres de variables con el patrón `[A-Za-z_][A-Za-z0-9_]*`.
- Commits: código `44df35083b85d72639b15baf3cc173e2e35f54da`; registro de gap
  `ef853fe0236b146c4803a6f58f730a25e6e12bc1`.
- No se ejecutaron tests, builds, generadores de unidades, servicios ni
  instaladores. Revisión estática únicamente; no se incrementa el progreso.
  Carrera 2 continúa ABIERTA.


### CAREER 2 — protección de unidades systemd propiedad de Debian (2026-12-03)

- Auditoría estática detectó que `uninstall_systemd_user.sh` solo conoce la
  ruta de configuración del usuario, mientras que el paquete `.deb` instala
  `axyron-core.service` bajo `/usr/lib/systemd/user`. El script podía detener
  la unidad empaquetada y aun así anunciar que la había eliminado, aunque el
  archivo seguía bajo propiedad de dpkg.
- Corregido: consulta `FragmentPath` a systemd y verifica propiedad con
  `dpkg-query -S`; si la unidad pertenece a un paquete, no modifica nada y
  dirige al usuario a `apt remove`. Si no puede establecer propiedad para una
  unidad en rutas de sistema, falla cerrado. Solo elimina la unidad local
  administrada por el usuario.
- Commits: código `5e61d51e2bda6a4fdcf334485b9044120355c797`; gap
  `74ea07ec12518e575987e79bbd78c773a676a750`.
- No se ejecutaron shellcheck, tests, systemd, dpkg ni uninstallers. Revisión
  estática únicamente. No se incrementa el progreso; Carrera 2 sigue ABIERTA.

### CAREER 2 — Debian installer: impedir bypass de firma heredado (2026-12-03)
- Auditoría estática encontró que `install_verified_deb.sh` heredaba `AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=1`, permitiendo que un entorno de desarrollo omitiera Cosign aunque el usuario invocara el instalador «verified».
- Corregido: el wrapper fuerza `AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0` al ejecutar el verificador.
- Commit de código: `1e75c0d1b7ae9764c02476e5125349603a6a6b65`.
- No se ejecutaron tests, verificador, dpkg ni instalador. No se incrementa el progreso; Carrera 2 sigue ABIERTA.

### CAREER 2 — desinstalador systemd: propiedad estricta de la unidad (2026-12-03)

- Auditoría estática encontró que el desinstalador podía detener una unidad systemd llamada `axyron-core.service` aunque `FragmentPath` apuntara a una ruta ajena al instalador y no propiedad de dpkg.
- Corregido: exige coincidencia exacta con la ruta local administrada y rechaza symlink antes de deshabilitar/eliminar.
- Commit de código: `e8271300fe434a790bd91b5f2bb1de2701f8cb03`.
- No se ejecutaron tests, systemd, dpkg ni desinstaladores. No se incrementa el progreso; Carrera 2 sigue ABIERTA.

### CAREER 2 — Debian: instalar los mismos bytes que se verificaron (2026-12-03)

- Auditoría estática detectó una ventana TOCTOU: se verificaba el .deb en la ruta original y después `sudo dpkg` volvía a abrir esa ruta.
- Corregido: copia paquete, manifiesto y firma a un directorio temporal privado usando descriptores `O_NOFOLLOW`; verifica el paquete staged y entrega ese mismo archivo a dpkg. Rechaza paquetes fuera del directorio del manifiesto.
- Commit de código: `9e21905aa5be186547f33f9c1a2d4062bafa896a`.
- No se ejecutaron tests, verificador ni dpkg. La robustez ante carreras durante la copia sigue requiriendo pruebas; no se incrementa el progreso. Carrera 2 sigue ABIERTA.


### CAREER 2 — Debian: provisionamiento del keyring de licencia (2026-12-03)

- Auditoría estática detectó que la unidad systemd de usuario dependía de un keyring bajo `/etc`, pero el paquete no incluía el provisionador ni documentaba el paso para crearlo. El modo 0600 anterior tampoco permitía lectura por el servicio sin privilegios.
- Corregido: el .deb incluye `/usr/lib/axyron-core/provision_license_keyring.py`; el provisionador ofrece `--public-readable` (directorio 0755, archivo público 0644); `README.Debian` documenta el procedimiento con runtime embebido y fuente independiente autenticada.
- Commits de código: provisionador `ffe04972fafe0fc69f5d648b286d899c6b971a1d`; empaquetador `6cebfd475f9e48e87406f9045466b6180bbfcf1a`.
- No se construyó el .deb ni se ejecutaron tests, instalaciones o servicios. Se mantiene pendiente validar permisos/lectura con usuario real y revisar carreras TOCTOU del provisionador. No se incrementa el progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — Debian: activación ordenada del servicio de usuario (2026-12-03)

- El paquete instalaba la unidad systemd de usuario, pero el README no indicaba cómo activarla después de provisionar el trust anchor.
- Corregido: `README.Debian` documenta provisionamiento previo y luego `systemctl --user daemon-reload`, `enable --now` y `status`, ejecutados por el usuario propietario y sin sudo.
- Commit de código/documentación del paquete: `41e07deddc5b8f78f781ba4f68671b8ad4582d66`.
- No se ejecutó systemd, no se construyó ni instaló el .deb. No se incrementa el progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — provisionador del keyring: validar los mismos bytes que se copian (2026-12-03)

- Auditoría estática detectó que el provisionador validaba la ruta de origen y luego la abría de nuevo para copiarla, dejando una ventana para sustituir el archivo entre ambas operaciones.
- Corregido: abre una sola vez con `O_NOFOLLOW`, valida el descriptor con `fstat`, copia desde ese descriptor a un temporal exclusivo, valida el temporal y realiza reemplazo atómico. Añade límite de 16 KiB, rechaza destinos no regulares y limpia temporales en rutas de error.
- Commits de código: `72e7567d04e1abda30ef43f7d7c12be21da4373c` y `1913291c9cfa3d0da61027e951fd0cc1f8152561`.
- La carrera de sustitución de directorios ancestros del destino sigue sin una solución portable demostrada. No se ejecutaron tests ni provisiones. No se incrementa el progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — instalador Debian: abortar ante señales (2026-12-03)

- Auditoría estática detectó que los traps HUP/INT/TERM limpiaban el staging pero no garantizaban terminar el proceso antes de continuar hacia la instalación.
- Corregido: EXIT limpia; HUP, INT y TERM salen con códigos 129, 130 y 143, respectivamente, y después se ejecuta la limpieza EXIT.
- Commit de código: `bdafced82f3bc9eebe6db40503e398fc2ea7dbe9`.
- No se simularon señales ni se ejecutó el instalador/dpkg. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — provisionador: rechazar mutación concurrente de la fuente (2026-12-03)

- Se añadió comparación de identidad, tamaño, `mtime_ns` y `ctime_ns` antes/después de copiar desde el descriptor abierto; una fuente que cambie durante la copia provoca rechazo.
- Commit de código: `e9e0500c7e609195335f9902e184379d73f48b92`.
- No se ejecutaron pruebas concurrentes ni se realizó provisión. Las carreras de ancestros del destino continúan abiertas. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — endurecer ruta destructiva del builder Debian (2026-12-03)

- El builder rechaza enlaces simbólicos preexistentes en los componentes de su ruta de salida antes de eliminar el staging por versión.
- Commit de código: `68acedb22674ffb726144a73a93ba3b46bca5b60`.
- Revisión estática solamente; no se ejecutó el builder ni se creó un paquete. Las carreras concurrentes del filesystem no se consideran resueltas. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — abortar staging Debian si una escritura no progresa (2026-12-03)

- La copia de artefacto/manifiesto/firma ahora rechaza `os.write` con resultado no positivo en vez de repetir indefinidamente.
- Commit de código: `aaec639e0659009844524aca0bb91600f5e1560b`.
- Revisión estática; no se ejecutaron instalaciones, pruebas de señales, Cosign ni dpkg. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — desinstalador systemd: exigir propiedad demostrada (2026-12-03)

- Si systemd devuelve un `FragmentPath` vacío o distinto de la ruta local administrada, el desinstalador aborta sin ejecutar `disable --now`.
- Commit de código: `8deffd1434aabbbcb2fad25f12f773559f6da564`.
- Revisión estática; no se ejecutaron systemd ni el desinstalador. Las carreras concurrentes de rutas no se consideran resueltas. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — fijar endpoint exacto del trust anchor de releases (2026-12-03)

- El provisionador de la clave pública Cosign ahora rechaza puertos no estándar, rutas distintas, query, fragment y credenciales; solo acepta el endpoint HTTPS exacto de AXYRON Platform.
- Commit de código: `bf6acef3cc8b6fba102cfdc26df8675fa9ac1ffe`.
- Revisión estática; no se consultó la API ni se ejecutó el provisionador. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — Debian staging: EINTR y estabilidad de fuentes (2026-12-03)

- El staging de paquete, manifiesto y firma reintenta interrupciones EINTR en lectura/escritura; comprueba tamaño copiado e identidad/metadata del descriptor antes y después. Una fuente modificada durante la copia provoca aborto antes de verificación/instalación.
- Commit de código: `191a4c9df1910f34fd7316164307863d9b304e05`.
- Revisión estática únicamente. No se ejecutaron tests, Cosign, dpkg ni instaladores. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — alinear ruta del keyring en upgrades (2026-12-03)

- Detectado: las migraciones Linux/macOS/Windows dejaban intacta una ruta `license_public_keys_path` antigua aunque el instalador provisionara el keyring bajo el `PREFIX` actual.
- Corregido: los tres instaladores fijan ahora esa propiedad a la ruta administrada por la instalación actual, conservando el resto de la configuración.
- Commits de código: Linux `eb788ccc680d23e76663fb787ec9debc11beb61e`; macOS `2d4958a6bbdcfaef5950dd13e5ad6e07fbf8c645`; Windows `f075cca4443e2135506f33fb411f803314efa18c`.
- Revisión estática; no se ejecutaron instaladores ni pruebas de migración. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — Windows service config migration hardening (2026-12-03)

- Revisión estática encontró que el instalador PowerShell aceptaba rutas de configuración que fueran reparse points/directorios, no validaba que el JSON existente fuera un objeto y escribía a un temporal predecible con reemplazo no demostrado como atómico.
- Corregido: rechaza reparse points y no-archivos, valida JSON objeto, escribe UTF-8 sin BOM a un temporal exclusivo aleatorio en el mismo directorio, hace Flush(true) y usa File.Replace para actualizar o File.Move para crear.
- Commit de código: `8999e8f2a9227391bb0d6762a5c96df7145671b5`.
- No se ejecutó PowerShell ni se probaron ACL, reparse points, interrupciones o reemplazo concurrente. Revisión estática únicamente; Carrera 2 permanece ABIERTA y sin incremento de progreso.


## CAREER 2 — registrar bloqueo de bootstrap y dependencias reproducibles (2026-12-03)

- Auditoría estática de Linux/macOS/Windows encontró ejecución directa del instalador remoto de uv sin verificación independiente de digest/firma y resolución dinámica de dependencias mediante `uv lock` en cada equipo cliente.
- El repositorio no contiene `uv.lock`; el instalador genera/modifica ese archivo dentro del checkout. Esto impide atribuir a la release un conjunto de dependencias reproducible.
- Se registró el bloqueo en `PRODUCTION_100_GAP.md`. No se modificaron scripts porque no se ha fijado ni verificado todavía el artefacto upstream de uv ni existe un lockfile de release revisado; sustituirlo sin esas evidencias sería inventar una cadena de confianza.
- No se descargó/ejecutó uv, no se generó lockfile, no se ejecutaron tests/builds/instaladores/Actions. Revisión estática únicamente.
- **Progreso: sin cambios.** Carrera 2 sigue ABIERTA.


## CAREER 2 — bootstrap uv verificado por SHA-256 (2026-12-03)

- Reemplacé la ejecución de instaladores remotos de Astral en Linux/macOS/Windows por helpers que descargan el archivo binario de uv 0.13.6, validan el SHA-256 fijado por plataforma y extraen únicamente `uv`/`uvx` (o sus ejecutables Windows). Se rechaza arquitectura no soportada y destino inseguro; Windows usa temporales en el directorio de destino y reemplazo al final.
- Los hashes corresponden a los digest SHA-256 publicados por la API oficial de releases de GitHub; el tag 0.13.6 aparece inmutable y firmado/verificado. Referencia: `docs/UV_BOOTSTRAP.md`.
- Commits de helpers e integración registrados en `PRODUCTION_100_GAP.md`; documento de bootstrap: `0984d21c`.
- Sigue abierto el lockfile de dependencias: no existe `uv.lock` versionado y los scripts aún resuelven con `uv lock` en el cliente. No se modificó ese flujo sin un lockfile revisado generado en entorno controlado.
- No se ejecutaron scripts, descargas, PowerShell, tests, builds, instalaciones ni Actions. Revisión estática únicamente.
- **Progreso: sin cambios.** Carrera 2 continúa ABIERTA.


### CAREER 2 — dependencia de Python del sistema y cobertura parcial del runtime (2026-12-03)

- Auditoría estática confirmó que los bootstrap Linux/macOS ejecutan `python3 -m venv` y Windows ejecuta `python -m venv` antes de preparar el entorno. No instalan en equipos sin Python.
- El productor de runtime disponible solo cubre Linux x86_64, requiere Python 3.12 en el host de construcción y alimenta al builder Debian; faltan productores e integración de runtime para Windows/macOS. La ruta Debian aún necesita validación ABI/relocatability y aceptación en OS limpios.
- Se registró el gap en `PRODUCTION_100_GAP.md` (commit `3ba2fea24c6284e509cd4d5f0d7590802b1685c9`).
- No se ejecutaron scripts, builds, instalaciones, PowerShell ni tests. Revisión estática únicamente.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.


### CAREER 2 — provisionar runtime Python administrado en los tres bootstrap (2026-12-03)

- Los instaladores Linux/macOS/Windows ya no requieren un Python del sistema al inicio: instalan uv verificado por hash, provisionan CPython 3.12.16 administrado bajo el prefijo privado y crean el venv con `--managed-python`. Las migraciones JSON Linux/macOS también usan el Python del venv.
- Es runtime administrado descargado en instalación, no runtime embebido en MSI/EXE/PKG. Se documentó esa distinción y la cobertura de arquitecturas; la aceptación en OS limpios y el comportamiento real aún no están probados.
- Sigue abierto `uv.lock` y la resolución dinámica `uv lock` en clientes; los instaladores nativos, servicios y ciclo de vida OS también siguen pendientes.
- Commits de código: Linux `528c606b225a8463e5f694822def1e60b360f345`, `940acba91c25e8ef3dc63199c292ea6a05cc0dc9`; macOS `78d2ed79676ccad31717be64a197b363d84b1741`, `eb3dfabae1e2abbb4438fdb852595bae2558e9ec`; Windows `b564f2cf1918e93f0d022ae27ab80395c1769702`.
- No se ejecutaron scripts, descargas, PowerShell, tests, builds ni instalaciones. Revisión estática únicamente.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.


### CAREER 2 — quoting de intérprete administrado en rutas con espacios (2026-12-03)

- Detectado que la migración JSON en Linux/macOS invocaba el Python del venv sin comillas. El `PREFIX` macOS predeterminado incluye `Application Support`, por lo que el comando fallaba por word splitting.
- Corregido el quoting en ambos instaladores. Commits: Linux `5ec82ba02a16f749b9b4af81c05297585d07f482`; macOS `54cc517afb0aa3c07fd4d11ce7d546efb9695298`.
- No se ejecutaron scripts ni pruebas de rutas con espacios. Revisión estática únicamente.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.


### CAREER 2 — instalador Debian verificado sin Python del sistema (2026-12-03)

- Eliminada la dependencia de `python3` en el camino `.deb`: el instalador stagea paquete, manifiesto y firma con herramientas del sistema; el verificador calcula la ruta relativa con `realpath`/Bash. La firma Cosign y SHA-256 se verifican sobre el paquete staged que luego recibe `dpkg`.
- Se conserva la validación Python para `.whl` en el verificador genérico; no participa en la instalación Debian.
- Commits: `97654e21a18955070ec2f343f413c6c8fcc9f7ab`, `16741ae90e3d8014ea12fdeb222206071e5b6afc`, `9245ce5795d0148fc9822cc1125cfc3b97b89363`.
- No se ejecutaron scripts, Cosign, dpkg ni instalaciones. Revisión estática únicamente.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.


### CAREER 2 — endurecer renderizadores launchd y Windows Service (2026-12-03)

- Detectada interpolación XML insegura en el generador plist de macOS y quoting POSIX incorrecto para `sc.exe` en Windows.
- Corregido con `plistlib` y validación de valores/rutas; Windows ahora valida identificador/ruta y aplica quoting de línea de comandos nativo mediante `subprocess.list2cmdline`.
- Commits: `03ba8663335527da56234d9c77cff3ed71cec306`, `1cd2362b84da63d4ea12ed5e354b1f37d661e2fa`.
- Solo renderizadores; no se han integrado launchd ni Windows Service a los instaladores. Sin tests/servicios ejecutados y sin incremento de progreso.


### CAREER 2 — definición launchd integrada en instalador macOS (2026-12-03)

- El instalador macOS ahora crea un plist de usuario en `~/Library/LaunchAgents` usando `plistlib`, verifica ownership de una definición previa, valida rutas y escribe atómicamente con permisos restringidos. No arranca el servicio antes de activar la licencia; imprime el comando `launchctl bootstrap` posterior.
- Commits: `8e202a77`, `0aeb6cda`, `43575f07`, `510c3d6f`, `99d5d42a`.
- Pendiente: validar `launchctl` en macOS y añadir uninstall/health/rollback. Windows Service sigue bloqueado: el CLI actual no implementa el protocolo SCM, por lo que no se debe registrar directamente con `sc.exe`.
- No se ejecutaron pruebas, instalaciones ni servicios. **Progreso: sin cambios.** Carrera 2 continúa ABIERTA.


### CAREER 2 — desinstalación controlada del LaunchAgent macOS (2026-12-03)

- Añadido un uninstaller que valida la identidad del plist y el ejecutable de la instalación antes de solicitar `launchctl bootout`. Si no puede descargar el servicio, no elimina la definición. Solo retira el plist; conserva runtime, licencia, configuración, logs y bases de datos.
- El instalador muestra el comando de desinstalación del agente. Commits `5102c40d` y `2e9fb55d`.
- Pendiente: validación real/adversarial en macOS y robustez frente a carreras de filesystem. Windows Service sigue sin host SCM nativo. Sin pruebas ni servicios ejecutados.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.


### CAREER 2 — hardening estático del uninstaller launchd (2026-12-03)

- El desinstalador macOS usa descriptor de directorio con `O_NOFOLLOW`, abre el plist sin seguir symlinks y compara dispositivo/inodo antes de retirar únicamente la entrada verificada.
- Commit: `82cd3fe940e9a312af085f5f909a5436350ef6e1`.
- La comprobación previa y `unlinkat` todavía tienen una ventana de carrera; falta validación adversarial real en macOS. No se ejecutaron pruebas ni servicios.
- **Progreso: sin cambios.** Carrera 2 sigue ABIERTA.
}

### CAREER 2 — launchctl uninstall fail-closed (2026-12-03)

- El desinstalador macOS ya no interpreta cualquier error de `launchctl print` como ausencia del servicio. Solo permite continuar ante un mensaje explícito de servicio no encontrado; errores ambiguos conservan el plist y los datos.
- Commit: `d159031c519aa286ec3fab0174e6726137424a14`.
- Falta validar el texto de diagnóstico en versiones reales de macOS. No se ejecutó `launchctl` ni pruebas.
- **Progreso: sin cambios.** Carrera 2 sigue ABIERTA.
}

### CAREER 2 — ajuste estático del diagnóstico launchctl (2026-12-03)

- Corregido el separador entre stdout y stderr en el clasificador del uninstaller macOS: ahora combina ambas salidas con un salto de línea real.
- Commit: `f778c10d219f85267e0edf684c5ec85a27c585ad`.
- No se ejecutaron pruebas ni launchctl. La compatibilidad de diagnósticos aún requiere validación en macOS.
- **Progreso: sin cambios.** Carrera 2 continúa ABIERTA.


## Carrera 2 — cableado de Integrity Guardian para releases Windows (2026-12-04)

- Añadido scripts/release/build_windows_integrity.ps1 para firmar el inventario SHA-256 de core/, security/ e integrations/ del Lib/site-packages exacto en el entorno de release. La privada Ed25519 se consume solo desde AXYRON_RELEASE_MANIFEST_PRIVATE_KEY; la pública se emite aparte para entrega autenticada.
- Añadidos provisionadores de manifiesto y trust anchor con validación de estructura/tipo/tamaño, rechazo de reparse points visibles y escritura atómica.
- scripts/install/windows.ps1 configura el Integrity Guardian existente en service.json cuando se suministran juntos el manifiesto del release y la clave pública por canal autenticado independiente. Si solo uno está presente, falla cerrado; si ambos faltan, el bootstrap no activa Guardian.
- Corregido el orden canónico de entradas en build_integrity_manifest.py para que la firma coincida con la serialización del verificador multiplataforma.
- Pendiente: Authenticode/MSI/EXE, firma/autenticación integral del paquete, cobertura Python/dependencias/servicio, mitigación Windows nativa de reparse-point/TOCTOU y aceptación real en Windows 11.
- Commits: 8ab75cdb, edcd68ae, 5ad6f42f, 1edba8c6, f95e921d, 7be2cc15, 194b41f4, 1542213f.
- No ejecutado: tests, PowerShell, builders, instaladores, builds, servicios, Windows SCM ni Actions.
- Progreso: sin cambios. Carrera 2 permanece ABIERTA.


## Carrera 2 — endurecimiento de reparse points Windows en Integrity Guardian (2026-12-04)

- Guardian ahora inspecciona symlinks, junctions y FILE_ATTRIBUTE_REPARSE_POINT; usa CreateFileW con FILE_FLAG_OPEN_REPARSE_POINT para abrir el componente final de manifiesto, trust anchor y archivos cubiertos, y valida el descriptor.
- El generador de manifiestos también rechaza junctions/reparse points visibles en staging Windows.
- Límite documentado: los directorios intermedios aún se recorren por rutas y conservan riesgo TOCTOU; no se afirma paridad con dir_fd/O_NOFOLLOW POSIX.
- Commit principal: 0581a8e2; builder: fea68aeb.
- No se ejecutó Windows ni pruebas. Progreso sin cambios; Carrera 2 permanece ABIERTA.


## Carrera 2 — base MSI Windows con Authenticode (2026-12-04)

- Creado producto WiX v4 para MSI x64 per-machine, despliegue en ProgramData/Axyron-Core y registro de AxyronCore SCM como LocalService, demand-start.
- Creado builder fail-closed que exige payload protegido completo, WiX v4 y certificado Authenticode en LocalMachine; firma SHA-256 con timestamp y verifica la identidad del firmante.
- Creado verificador nativo independiente para Authenticode, thumbprint y versión MSI.
- Pendiente el builder del payload reproducible y toda aceptación Windows real (ACL, instalación, servicio, upgrade/rollback, uninstall, licencia y Guardian).
- Commits: c070dbb2, bf5aa70e, a5ff3a0b, 1ffc7e38.
- No se ejecutó WiX, PowerShell, SignTool, MSI, tests ni Actions. Progreso sin cambios; Carrera 2 sigue abierta.


### Ajuste de permisos del MSI Windows (2026-12-04)

- La definición WiX añade permisos explícitos para LocalService: lectura/ejecución en el árbol de instalación y escritura limitada al directorio state.
- El builder invoca WixToolset.Util.wixext.
- No se ha compilado el WXS; la semántica/herencia efectiva de ACL debe verificarse en Windows 11 antes de aceptar la carrera.
- Commits: 1d1fbbf2 (WiX ACL); c905187e (extensión Util).
- Progreso sin cambios.


### Revisión estática final del builder MSI (2026-12-04)

- Una inspección posterior detectó que el primer ajuste textual del validador de versión dejó truncado el comienzo del script y duplicó parte de su cuerpo. Se reemplazó el archivo completo por una versión íntegra y se volvió a inspeccionar su contenido.
- La ACL de lectura del árbol de instalación usa ahora Read + GenericExecute con herencia explícita, evitando depender de GenericRead.
- Commit de restauración del builder: 097776b4; ajuste ACL: último cambio WiX registrado en main.
- No se ejecutó PowerShell/WiX; sigue pendiente la validación de sintaxis y del MSI real.


### Constructor de payload Windows + gate de integridad (2026-12-04)

- Añadido scripts/release/build_windows_payload.ps1 para montar el payload MSI desde un venv Windows staged, config template, manifiesto Ed25519, trust anchor y keyring público.
- El builder verifica el manifiesto y todos los hashes de core/, security/ e integrations/ usando el Guardian real y el Python staged; rechaza reparse points y claves de config fuera del esquema.
- Genera un registro de payload con hashes SHA-256; el constructor MSI exige y vuelve a comprobar esos hashes y la integridad del árbol antes de compilar.
- Pendiente: provisioning reproducible del venv, validación de PowerShell, WiX/Authenticode, instalación y aceptación Windows 11.
- Commits: 8bb80a68, 6b4d99b7, 3bf184fc, 0bf6713c.
- Sin ejecución de scripts, Python staged, builds, tests ni Actions. Progreso sin cambios.


### Aislamiento del estado y rutas del payload MSI Windows (2026-12-04)

- El payload builder elimina overrides de rutas de bases de datos/outbox: el SCM host dirige los almacenes predeterminados a ProgramData/Axyron-Core/state mediante AXYRON_CORE_STATE_DIR.
- El MSI builder restringe service.json a campos admitidos, exige loopback, puerto válido y licencia obligatoria, y valida rutas contra el mismo CommonAppDataFolder usado por WiX.
- Los builders inspeccionan cada componente de las rutas de entrada y rechazan symlinks/junctions/reparse points visibles.
- Pendiente validar ACL efectivas, herencia y persistencia de estado con instalación/desinstalación reales.
- Commits: c9cfe08e, 79d3e3d9, a1ece702, fe6f5e26, c785d103, d6a5729f, último ajuste de ruta CommonAppData en main.
- Sin ejecución de PowerShell, Python staged, WiX, tests ni Actions. Progreso sin cambios.


### Carrera 2 — ACL explícita para configuración MSI Windows (2026-12-04)

- `windows-product.wxs` añade un componente dedicado para `ProgramData/Axyron-Core/config`: LocalService recibe lectura/ejecución; SYSTEM y BUILTIN\\Administrators reciben control total heredable. El servicio no necesita escribir `service.json` y no se le concede ese permiso.
- La ACL explícita reduce la posibilidad de que el proceso del servicio modifique su propia configuración. No protege frente a administradores locales ni demuestra por sí sola la ACL efectiva heredada.
- Commit: `eaac7d466006eee1282cb1fe06805d172cbbeb4e`.
- No se ejecutó WiX, MSI, PowerShell ni Windows. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### Corrección de ACL WiX — Carrera 2 (2026-12-04)

- La revisión estática detectó barras invertidas duplicadas en los nombres de cuenta y ruta de registro del nuevo componente de permisos de configuración MSI. Se corrigieron a los nombres/ruta literales de Windows.
- Commit correctivo: `562815c13366ec130ff1401808ef27447202b920`; registro de gap: `89bf2fcfd2e13ffb45caedf17b32fbdba343d84b`.
- No se compiló WiX ni se ejecutó Windows. La corrección es estática y requiere validación real; progreso sin cambios.


### Carrera 2 — lectura por handle de configuración del servicio Windows (2026-12-04)

- Se eliminó el patrón TOCTOU directo `stat()` + `read_text()` de `core/service/windows_service.py`. El servicio abre el archivo una sola vez con `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)`, valida el descriptor con `fstat()`, rechaza archivos no regulares/reparse y limita la lectura a 64 KiB.
- Rechaza padres visibles que sean symlinks, reparse points o no-directorios. Persiste un riesgo residual de sustitución concurrente de directorios intermedios porque la inspección de padres es path-based.
- Commit: `c52b9e990a18d536d00e9efda506d0b16cd96e9e`.
- No se ejecutaron Windows, SCM, PowerShell, tests, builds ni Actions. Solo revisión estática; progreso sin cambios y Carrera 2 continúa ABIERTA.


### Carrera 2 — Guardian obligatorio en el bootstrap macOS (2026-12-04)

- El instalador scripts/install/macos.sh exige manifiesto de integridad firmado y trust anchor Ed25519 independiente; provisiona ambos y activa los tres campos de Guardian en service.json.
- El root de integridad es el site-packages del Python 3.12 administrado. Falta que el release pipeline macOS produzca ese árbol de forma reproducible y firme un manifiesto para exactamente esos bytes; el actual uv lock/sync en el cliente no garantiza reproducibilidad.
- No se ejecutaron herramientas ni pruebas. Sin incremento de progreso; Carrera 2 sigue ABIERTA.
- Commit: fc4058f4b695c099dcb1538260c7fc6964550a23.


### Carrera 2 — preflight de artefactos Guardian en macOS (2026-12-04)

- El instalador valida manifiesto firmado y trust anchor independiente antes de crear carpetas o descargar/provisionar uv y CPython.
- Entradas ausentes o symlinks provocan salida inmediata, sin dejar un runtime parcial por fallo de precondiciones.
- Persisten pendientes payload reproducible, lockfile, .pkg firmado/notarizado y aceptación real en macOS.
- Commit: `eb2688dcc4de4accc24077974c62b1ff68350730`.
- Sin ejecución de herramientas ni tests; progreso sin cambios.


### Carrera 2 — instaladores bloquean resolución dinámica (2026-12-04)

- Linux, macOS y Windows requieren un `uv.lock` comprometido y usan `uv sync --locked`; se eliminó la llamada a `uv lock` en el cliente.
- El lockfile aún no existe en `main`, por lo que los instaladores ahora fallan de forma explícita y temprana hasta que se incorpore uno revisado. Es una barrera de seguridad/reproducibilidad, no aceptación de instalación.
- Sin ejecución de uv, builds, instaladores, tests o CI. Progreso sin cambios.


### Carrera 2 — validación de rutas del instalador launchd macOS (2026-12-04)

- `scripts/service/install_launchd_user.py` rechaza componentes symlink/no-directorio en el prefijo y en `Library/LaunchAgents`; comprueba ejecutable, configuración y logs como rutas/archivos de tipo esperado antes de generar el plist.
- Conserva escritura temporal con modo `0600`, `os.replace` y `fsync` del directorio. La comprobación de componentes es path-based y conserva riesgo residual TOCTOU; requiere endurecimiento/validación nativa adicional.
- Commit: `8972ac2246696163027d5f54bc41b6f900e08046`.
- Se releyó el archivo desde `main` y se verificó estáticamente que contiene las comprobaciones. No se ejecutaron Python, launchctl, tests, instaladores ni herramientas macOS. Progreso sin cambios; Carrera 2 sigue ABIERTA.


### Carrera 2 — endurecimiento del desinstalador launchd macOS (2026-12-04)

- `scripts/service/uninstall_launchd_user.py` rechaza componentes symlink/no-directorio en el prefijo de instalación y en `Library/LaunchAgents` antes de retirar la definición del servicio.
- Conserva comprobación del plist por descriptor sin seguir symlinks, atribución a la instalación, unload antes de borrar y verificación de dispositivo/inode para evitar eliminar un reemplazo.
- Riesgo residual: comprobaciones de ancestros path-based conservan una ventana TOCTOU; la detección de servicio ausente depende del diagnóstico textual de launchctl. No se ejecutó macOS ni launchctl.
- Commit: `e57325516197e7749f3821c75a2005d8ecdcbea4`.
- Revisión estática posterior confirmada desde `main`. Progreso sin cambios; Carrera 2 continúa ABIERTA.


### Carrera 2 — preflight de rutas del desinstalador systemd (2026-12-04)

- `scripts/service/uninstall_systemd_user.sh` valida que el directorio de la unidad sea absoluto y que cada componente existente sea un directorio real, rechazando componentes `.`, `..`, symlinks y rutas que no sean directorios.
- Antes de consultar o detener el servicio, exige que la unidad gestionada exista como archivo regular y no sea un symlink ni otro tipo de entrada.
- Esto corrige el hueco de validar únicamente el symlink final: un directorio padre enlazado podía redirigir las operaciones a otra ubicación. Las comprobaciones siguen siendo path-based y no eliminan por completo TOCTOU frente a un cambio concurrente del filesystem.
- Commit: `db0ff684a167da88dad8cda961a928d5845a77ee`.
- **No ejecutado:** shellcheck, bash, systemd, desinstalación ni pruebas. Revisión estática únicamente; progreso sin cambios y Carrera 2 continúa ABIERTA.


### Carrera 2 — limitar las rutas escribibles del servicio systemd (2026-12-04)

- `scripts/service/install_systemd_user.sh` ya no incorpora sin restricciones los directorios padre declarados en `service.json` dentro de `ReadWritePaths`.
- Cada ruta configurada para bases de datos/outbox se resuelve antes de crear su directorio padre y debe quedar dentro del prefijo de instalación o del directorio de estado del usuario. Si un componente existente redirige la ruta fuera de esos límites, la instalación se detiene.
- Las rutas existentes deben ser archivos regulares y no symlinks; los valores de configuración no textuales o con NUL se rechazan.
- Esto evita que una configuración alterada amplíe silenciosamente el sandbox de escritura del servicio a ubicaciones arbitrarias del host. No elimina las carreras TOCTOU de filesystem y no sustituye la validación de configuración por descriptor seguro.
- Commits de implementación: `88a92a22` y corrección de validación `edc5d861`.
- **No ejecutado:** Bash, Python, systemd, shellcheck, tests, instalación ni servicio. Revisión estática únicamente; progreso sin cambios y Carrera 2 permanece ABIERTA.


### Carrera 2 — escritura segura de la unidad systemd (2026-12-04)

- `core/service/systemd.py` abre cada componente del directorio destino con `O_DIRECTORY | O_NOFOLLOW`, crea directorios ausentes mediante `dir_fd` y escribe/reemplaza la unidad con operaciones relativas al descriptor validado. El temporal se crea en modo `0600` con `O_EXCL | O_NOFOLLOW`; se sincronizan el archivo y el directorio.
- El cambio reduce el riesgo TOCTOU en la creación de la unidad systemd. No demuestra por sí solo ownership/permisos adecuados de todos los directorios existentes. El tratamiento seguro de `service.json` y la clave pública de licencias permanece pendiente.
- Commits: `33e328540ae71efe6ca02e98bc91b495f48abc33`, `f79e502a62063ee5e0a3988dcf9518f3dba6ae17`.
- No se ejecutaron Python, tests, systemd, instaladores ni servicios. Revisión estática/relectura GitHub únicamente. Progreso sin cambios; Carrera 2 continúa ABIERTA.


### V1 Linux — lectura endurecida de configuración local (2026-12-04)

- `core/service/config.py` lee la configuración mediante descriptor, rechaza symlinks finales en POSIX, valida archivo regular y limita el contenido a 64 KiB antes del parseo UTF-8/JSON.
- Riesgos pendientes: componentes ancestros de ruta y equivalente Windows nativo. No se ejecutaron tests, Python ni servicios; revisión estática únicamente.
- Commit: `8a0f48cd7299f3d504dc8f0e002e9aa6614ee9e4`. Progreso sin cambios.


### V1 Linux — configuración y keyring: hardening y verificación aislada (2026-12-04)

- Endurecida lectura de `service.json` y del keyring Ed25519: descriptor, no-follow POSIX, archivo regular y límites de 64 KiB/16 KiB.
- Añadidas regresiones para symlinks POSIX, tamaño y archivos no regulares.
- Harness aislado: configuración 4/4 y keyring 5/5; `py_compile` de harnesses aprobado. No se ejecutó la suite real del repositorio: `git clone` bloqueado por DNS (`github.com` no resolvió). Sin Actions, servicios ni builds.
- Riesgos pendientes: ancestros de ruta, equivalente Windows nativo y aceptación funcional en máquina Linux limpia. Progreso sin cambios.


### Carrera 2 — correcciones estáticas de validación de licencias y bearer tokens (2026-12-04)

- `core/licensing/state.py`: `verify_and_store_lease()` ya no pasa `allow_expired` sin que exista ese parámetro; la verificación de un lease recién emitido exige vigencia. `verify_cached_lease()` ahora transmite explícitamente `allow_expired` al verificador, reservado a flujos que consultan/renuevan un lease expirado y verifican el estado remoto.
- `core/licensing/activation.py`: la validación del bearer token en `check_remote_status()` ahora rechaza CR/LF reales, no las secuencias literales de barra invertida + letra.
- Commits: `4dcfcc38a802c5c5a315499775a12f2c52aab60d` y `36b4ab79ca07069c75717d166a2c97e8b774d685`.
- Relectura estática de ambos archivos desde `main` confirmó las líneas corregidas. No se ejecutaron tests, Python, typecheck, build, servicios ni Actions; la corrección aún requiere validación dinámica.
- Bloqueador de integración persistente: `core/platform/session.py` mantiene el access token solo en memoria y el contrato OAuth actual no proporciona refresh token rotatorio al servicio. `core/service/credential_store.py` sigue siendo únicamente una interfaz más un adaptador de entorno de solo lectura; no existe aún un proveedor nativo keychain/Secret Service/Windows Credential Manager conectado al ciclo de autenticación del daemon. No se inventó ni implementó persistencia de bearer tokens. La autorización expresa para el cambio mínimo en Platform se concedió el 2026-12-04; el contrato de refresh rotatorio y el cliente de Core se implementaron en los commits documentados más abajo, pendientes aún de validación dinámica.
- Progreso sin cambios; Carrera 2 sigue ABIERTA.


### Carrera 2 — adaptador de credenciales para almacenes nativos del sistema operativo (2026-12-04)

- `core/service/credential_store.py` incorpora `OSKeyringCredentialStore` para macOS Keychain, Windows Credential Manager y Linux Secret Service mediante la biblioteca `keyring`.
- La selección del backend es fail-closed: solo acepta los tres módulos de almacén nativo conocidos; rechaza backend fail/chained/file-backed y no degrada a almacenamiento en texto plano. Las operaciones validan referencias, longitud y caracteres de control; los errores del backend se exponen sin incluir su mensaje potencialmente sensible.
- `pyproject.toml` declara `keyring>=25.6.0`. El adaptador aún no está conectado al flujo OAuth/daemon: no se almacena ningún token hasta que Platform ofrezca refresh tokens rotatorios y revocables. El contrato actual de `core/licensing/oauth.py` solo procesa `token`, `tokenType` y `expiresIn`; `CoreOAuthResult` no contiene refresh token. `core/platform/session.py` mantiene el access token únicamente en memoria.
- Ajuste posterior: inicialización del backend y validación de referencias/valores endurecidas en commit `ddcaefa653f3c14769fc71d28fb22f963e38d621`. Implementación base: commit `0f77d9696e123cb7441de5bce7c70ed813746bc2`.
- No se ejecutaron tests, instalación de dependencias, builds ni llamadas al almacén del sistema. La selección real de backend y el funcionamiento con Secret Service/Keychain/Credential Manager siguen pendientes de validación en cada SO.
- Progreso sin cambios; Carrera 2 sigue ABIERTA.


### Carrera 2 — autenticación de servicio con refresh rotatorio (2026-12-04)

- Se añadió core/platform/service_auth.py: el refresh token se guarda en el almacén nativo del sistema operativo, se rota bajo un bloqueo asíncrono y nunca se escribe en configuración, variables de entorno, argumentos o logs.
- core/licensing/oauth.py valida ahora la respuesta de Platform y exige access token de 15 minutos, refresh token y scope core_service.
- core/platform/connection.py enlaza el refresh token a la instalación después de activarla, sustituye el access token inicial por uno vinculado y puede restaurar la sesión persistida sin volver a abrir el navegador. El proveedor de inferencia recibe un callback asíncrono que renueva el access token cuando se aproxima su expiración.
- El servicio falla cerrado si el almacén del SO no está disponible o si no puede persistir la rotación. La reautenticación se exige cuando el servidor rechaza o detecta reutilización del refresh token.
- Platform implementó el contrato en AxyronAtomic/axyronatomic-platform: migración 0055_core_service_refresh_tokens, access sessions core_service con alcance limitado, refresh tokens almacenados como hash, expiración deslizante de 30 días, rotación transaccional, detección de reutilización y vinculación a instalación. Los tokens de servicio no son sesiones web generales.
- Commits Platform: 2345ca54, 126bbbb0, 656403b3, 23f5c28f, 8987bf33, d9ded231.
- Commit Core de esta integración inicial: ec04657854df2dd9a6e13d7ef5cae3fd9fd05418.
- No se ejecutaron tests, migraciones reales, typecheck, build, servicios ni Actions. La compatibilidad de migración SQLite/PostgreSQL, las rutas y el flujo completo requieren validación dinámica antes de producción.
- Progreso sin cambios; Carrera 2 sigue ABIERTA.


### Carrera 2 — cierre de credenciales rechazadas y hardening del callback OAuth (2026-12-04)

- Core ahora elimina del almacén seguro el refresh token rechazado tanto por 401 como por 403; los fallos transitorios 5xx conservan la credencial para permitir reintento seguro.
- El callback loopback OAuth valida IP cliente, cabecera Host, estado PKCE antes de aceptar la respuesta, parámetros permitidos y ausencia de parámetros duplicados. Una petición local con estado incorrecto ya no puede consumir y cerrar el callback legítimo.
- Se añadió tests/platform/test_service_auth.py con cobertura para rotación, ocultación del access token en repr, rechazo 401/403, fallos transitorios y ausencia de credencial.
- Commits Core adicionales: c94b07b9c48a90632689e0aaa469c6ab47cc610a y cded25d28cd39a86cd110277027f44938b63807f.
- No se ejecutaron las pruebas; el repositorio no está montado en este entorno. No se ejecutaron build, typecheck, migraciones ni Actions.
- Progreso sin cambios; Carrera 2 sigue ABIERTA hasta ejecutar pruebas y validar el flujo integrado.


### Carrera 2 — serialización compartida y cobertura del almacén seguro (2026-12-04)

- CorePlatformConnection reutiliza una única instancia de CoreServiceAuth protegida por el lock de ciclo de vida. Las llamadas concurrentes de conexión ya comparten el mismo bloqueo de rotación y no crean rotadores independientes que puedan consumir simultáneamente el mismo refresh token.
- Se ampliaron tests/service/test_credential_store.py para validar selección de backend Secret Service, rechazo de backend de archivo, borrado idempotente y rechazo de caracteres de control.
- Commit Core adicional: 7d5dc1215a252e84efd560e0b3833df473b2d7b4.
- Commit de pruebas de almacén: dae24ea13f1f7a3002902a19239cbb85f8dccccd.
- Las pruebas siguen sin ejecutarse: el entorno actual no puede resolver GitHub ni tiene el repositorio montado localmente. No se usaron Actions ni CI.
- Progreso sin cambios; la carrera permanece ABIERTA hasta ejecutar la batería y validar el flujo con los servicios reales.


### Carrera 2 — corrección de regresión en el gestor compartido y flujo de reautenticación (2026-12-04)

- La revisión estática posterior detectó dos defectos introducidos al centralizar el gestor: inicialización recursiva del propio gestor y sangría dañada en el método connect. Ambos se corrigieron antes de dar el bloque por cerrado.
- connect vuelve a tener dos rutas explícitas: restaurar la sesión si el refresh funciona, o volver al navegador cuando la credencial exige reautenticación. Los errores transitorios no se convierten en un nuevo login automático.
- Se añadió una prueba de regresión para verificar que CorePlatformConnection devuelve la misma instancia de CoreServiceAuth en llamadas repetidas.
- Commits adicionales: 65e9c55d00e44728f09259adbc4484c9afedde2f, 654ec302a44cf538f9ba6eaab6a338db208f0281 y 98d512d665fa7ce4a6ba42330b31b82d4bb7f8e7.
- Verificación realizada: lectura de los archivos en main, comprobación del helper no recursivo, revisión completa del método connect y confirmación de cinco casos de prueba en test_service_auth.py. No se ejecutó Python ni la suite de pruebas.
- Riesgo pendiente: el lock asyncio protege un gestor compartido dentro de una instancia de conexión; todavía no protege dos procesos o dos instancias independientes que usen la misma instalación. Antes de producción debe garantizarse un único proceso/daemon por instalación o incorporarse un bloqueo interproceso seguro.
- Progreso sin cambios; Carrera 2 permanece ABIERTA.


### Carrera 2 — bloqueo interproceso de rotación OAuth en Linux (2026-12-04)

- Se añadió `core/platform/refresh_lock.py`: bloqueo advisory `flock` por installation UUID, compartido entre instancias/procesos. El archivo se crea bajo `XDG_RUNTIME_DIR/axyron-core` con comprobación de ownership, tipo y permisos; apertura relativa a descriptores y rechazo de symlinks en los componentes finales.
- `CoreServiceAuth.bootstrap()` y `refresh_access_token()` adquieren el bloqueo interproceso antes de leer, rotar y persistir el refresh token. El lock asíncrono previo sigue protegiendo las llamadas concurrentes dentro del mismo objeto.
- Si `XDG_RUNTIME_DIR` no existe, no es privado o no se puede adquirir el lock en 30 segundos, la operación falla cerrada. La implementación actual de bloqueo está habilitada solo en Linux; macOS y Windows conservan el soporte de almacén nativo, pero la renovación queda bloqueada hasta incorporar y validar un mecanismo interproceso específico para esos sistemas.
- Se añadió `tests/platform/test_refresh_lock.py` para permisos del lock, contención entre clientes independientes y ausencia de runtime directory. **No se ejecutó**.
- Commits: `b7c14eb1` (módulo inicial), `0767adc1` (integración en autenticación), `873564c9` (validación y compatibilidad de importación), `6a599a7f` (regresiones) y `d2203029` (nombre preciso del caso de contención).
- No se ejecutaron tests, Python, builds, typecheck, Actions, servicios ni pruebas multiproceso reales. Solo se releyeron los archivos desde `main` y se revisó estáticamente el flujo.
- Riesgo aún abierto: respuesta perdida después de que Platform rote el refresh token y antes de que Core persista el nuevo valor; se necesita recuperación idempotente/replay-safe del lado de Platform. También falta validar que el entorno real del daemon systemd expone un `XDG_RUNTIME_DIR` privado y accesible.
- Progreso sin cambios; Carrera 2 permanece ABIERTA.


### Carrera 2 — recuperación idempotente de respuesta perdida durante refresh OAuth (2026-12-04)

- Core genera un `requestId` UUID por rotación y lo persiste en el almacén seguro del SO **antes** de enviar la petición. Si la respuesta se pierde, el siguiente intento reutiliza el mismo identificador. Después de guardar el refresh token nuevo, genera el identificador de la siguiente rotación.
- Platform acepta el identificador opcionalmente para mantener compatibilidad con clientes Core anteriores. En las solicitudes nuevas, almacena el identificador y el refresh token siguiente cifrado con AES-256-GCM; el token en claro no se guarda en la base de datos.
- Si llega de nuevo el refresh token anterior con el mismo identificador, la misma instalación y dentro de cinco minutos, Platform comprueba de nuevo cuenta, suscripción/entitlement, instalación y estado del refresh hijo. Solo si el token hijo sigue sin consumir ni revocar, recupera el mismo refresh token y emite una sesión de acceso nueva. Un identificador distinto, ventana vencida, token hijo consumido o cualquier revocación mantiene la detección de reutilización y revoca la familia.
- El cifrado deriva su clave de `SESSION_SECRET`; ese secreto debe ser fuerte (mínimo 32 caracteres) y permanecer estable entre réplicas y reinicios. Si falta o no permite descifrar el registro, la recuperación falla cerrada. La guía de entorno quedó actualizada.
- Migración añadida: SQLite `0056_core_refresh_replay_recovery` y PostgreSQL `0056_core_refresh_replay_recovery.sql`.
- Core añadió cobertura unitaria para persistir/reutilizar el mismo request ID tras un fallo transitorio y para limpiar ambos registros ante 401/403. Las pruebas **no se ejecutaron**.
- Commits Platform: `3cfe4653`, `19a9074f`, `dcd92c54`, `246b82e6`, `805c3826`, `fa0bc284`, `c494c313`, `3229437b`, `223d6597`, `6a381cb1`.
- Commits Core: `a908a2d1`, `e9eb3117`, `b6c0fe35`.
- No se ejecutaron pruebas, builds, typecheck, migraciones reales, servicios, despliegues ni Actions. La revisión hasta ahora es estática.
- Riesgos pendientes: verificar la implementación con PostgreSQL y SQLite reales, probar pérdida de respuesta en distintos puntos de persistencia, revisar concurrencia entre réplicas y confirmar configuración/rotación operativa de `SESSION_SECRET`. Carrera 2 permanece ABIERTA; progreso sin cambios.


### ARPS-4 — keyring raíz firmado y control local de rollback (2026-12-05)

- Se añadió `core/protection/recovery_keyring.py`: verifica un keyring JSON canónico firmado con Ed25519 por una raíz pública provisionada fuera de banda. La raíz privada no se almacena en Core ni en el repositorio.
- Cada clave de recuperación incluye `key_id`, clave Ed25519 pública en base64 canónico, fecha de activación, expiración opcional y revocación opcional. Se rechazan firmas inválidas, campos/pares JSON duplicados, claves duplicadas, material de clave repetido, fechas inválidas y ventanas de keyring superiores a 90 días.
- `RecoveryKeyringVersionStore` persiste versión y digest en SQLite, rechaza versiones antiguas y reutilización de versión con contenido diferente. POSIX protege DB/WAL/SHM con modo `0600`.
- Se añadieron pruebas en `tests/core/test_arps_recovery_keyring.py` para firma raíz, alteración, JSON duplicado, IDs/material duplicados, codificación de clave, ventanas temporales y persistencia/rollback.
- **Límite explícito:** el control anti-rollback local no es un contador monotónico hardware ni resiste a un atacante con privilegios suficientes para reemplazar/recalcular la DB. La raíz pública debe ser provisionada por un canal independiente; aún no existe instalador/gestor de provisión, anclaje TPM/Secure Enclave/servicio remoto ni rotación operacional end-to-end.
- Commits: `18fe58e736736d5b08f2b7d6f134b0268cec517b` (módulo), `66a89f655b141114366f243f349a9855a138e97b` (tests), `0a1ed80269cff84c63eb7c99dd690b9356aaee10` (exports), `dc3d5d2351a0860d7d19649f3c4b34f09dccc6a0` (validación digest).
- Los dos CI de documentación anteriores finalizaron SUCCESS: `47477532716` y `47477537198`. El CI de esta nueva implementación todavía debe ejecutarse y aprobarse.
- Progreso global sin cambios; ARPS-4 sigue parcial hasta integrar provisión autenticada, consumo de keyring en el flujo de Recovery Authority, Recovery Manager y aceptación de seguridad/nativa.


### ARPS-4 — integración del keyring y Recovery Manager (2026-12-05)

- `RecoveryChallengeStore.consume_with_keyring()` añade el camino preferido para producción: valida el keyring raíz firmado, persiste/valida su versión anti-rollback y solo entonces verifica y consume el nonce administrativo en una transacción.
- Se añadió `RecoveryManager` como **puerta de autorización**, no como ejecutor: exige estado persistente `RECOVERY_PENDING`, consume autorización usando el keyring raíz autenticado, vincula `recovery_sequence` al número de secuencia del journal ARPS y comprueba que el snapshot estado/secuencia/digest no cambió durante la operación.
- Si el estado no es `RECOVERY_PENDING`, el keyring no es confiable, la autorización falla o el snapshot cambia, la operación se deniega. Si el estado cambia después de consumir el nonce, este queda consumido y se requiere reconciliación/nuevo desafío; no se reutiliza una autorización ambigua.
- La autorización aprobada **no ejecuta acciones**, no modifica archivos, no sale de `RECOVERY_PENDING` y no restaura licencia. El executor y la transición `RECOVERY_ACTIONS_COMPLETED` solo podrán ocurrir después de acciones reales verificadas.
- Tests nuevos: integración de keyring raíz + anti-rollback + consumo único; rechazo de clave revocada sin consumir el desafío; Recovery Manager exige estado, verifica secuencia y mantiene `RECOVERY_PENDING` después de autorizar.
- Commits: `8eb5a9ea93fac22e777567b031ecc62ad5292a53`, `0a07af3c6af0ebace1a26a7e90a3326550abcc05`, `e798e1e35b2ccd883275e264d8e6bcd269b6bcfa`, `713dbd9a0052a7601a9225b0804303c87fe604ba`, `dbe13d867cc6817136a4be65ca1da5be0899fd9b`, `23c0434fc8bdeed3fae02f7582d9851e1177bdff`.
- CI del keyring `47517712098`: SUCCESS, 4/4 jobs. CI de la integración Recovery Manager `47518068428`: SUCCESS, 4/4 jobs; suite Python **925 tests aprobados**, smoke installers Linux/Windows/macOS aprobados, SBOM generado, `pip-audit` sin vulnerabilidades conocidas y build de paquete completado.
- Progreso global sin cambios; ARPS-4 continúa parcial porque la provisión independiente del root trust anchor y el anclaje anti-rollback externo no están implementados, y ARPS-5 no tiene executor.


- Aceptación de CI de la integración: run `47518068428`, commit de código `dbe13d867cc6817136a4be65ca1da5be0899fd9b`; 925 tests aprobados y 4/4 jobs exitosos. Las actualizaciones posteriores de documentación tienen ejecuciones separadas.


### ARPS-4 — autorización ligada al digest exacto del plan (2026-12-05)

- Se amplió el esquema de autorización con `target_plan_digest` opcional, validado como SHA-256 hexadecimal canónico.
- `RecoveryManager.authorize()` ahora exige `expected_plan_digest` y rechaza cualquier autorización cuyo digest firmado no coincida exactamente. Esto evita reutilizar una autorización válida para un plan distinto.
- La puerta sigue exigiendo `RECOVERY_PENDING`, secuencia exacta del journal, keyring firmado por raíz y snapshot idéntico antes/después. No ejecuta acciones.
- Test nuevo de sustitución del digest del plan. CI `47518341431`, commit `25bbe72e0400d9f68a769766b035ec03ef608cbe`: SUCCESS, 4/4 jobs, **926 tests aprobados**, smoke installers Linux/Windows/macOS aprobados, SBOM generado y `pip-audit` sin vulnerabilidades conocidas.
- Progreso global sin cambios. Sigue pendiente implementar y validar un executor transaccional con journal, atomicidad/rollback por archivo, restauración desde artefactos firmados y recuperación de interrupciones.


### ARPS-5 — vinculación del plan con el flujo de autorización (2026-12-05)

- Se corrigió un bloqueo del flujo: antes, el planificador solo aceptaba `CLEANUP_PENDING`, mientras Recovery Manager solo aceptaba `RECOVERY_PENDING`, y no existía transición entre ambos estados. Ahora `RECOVERY_CHALLENGE_ISSUED` puede llevar `CLEANUP_PENDING` a `RECOVERY_PENDING`; el planificador admite ambos estados y el plan debe generarse de nuevo después de esa transición para fijar el snapshot vigente.
- Se añadió `RecoveryManager.authorize_plan()`: exige digest íntegro del plan, estado `RECOVERY_PENDING`, coincidencia exacta de secuencia/digest del snapshot y autorización firmada para todas las acciones del plan, sin acciones ajenas al plan (salvo `revalidate_installation`).
- Tests de regresión para transición/planificación en `RECOVERY_PENDING`, autorización de plan exacto, alcance de acciones y rechazo de snapshot obsoleto.
- CI final `47518799420`, commit `d0fd9fce46c4247947813f18d6bc332bc2aadb30`: SUCCESS, 4/4 jobs, **929 tests aprobados**, smoke installers Linux/Windows/macOS aprobados, SBOM generado y `pip-audit` sin vulnerabilidades conocidas.
- Los CI documentales anteriores `47518494231` y `47518497830` finalizaron SUCCESS.
- **Límite:** `authorize_plan()` es todavía una puerta de autorización; no mueve ni restaura archivos. No hay executor ni journal de ejecución. Tampoco hay anclaje anti-rollback externo o provisionamiento operacional del root trust anchor. El porcentaje global no cambia.


### ARPS-5 — journal persistente de ejecución (solo registro; sin executor) (2026-12-05)

- Nuevo `core/protection/recovery_journal.py`: registra plan, digest de autorización, secuencia/digest ARPS y cada acción con estados `planned → started → completed/failed → verified` o ruta de rollback registrada. Las transiciones son transaccionales y validadas.
- El journal mantiene una cadena SHA-256 de eventos, persiste el payload canónico del plan y compara sus items con las filas de acciones. Al abrir, consultar o cambiar el journal, verifica la cadena, el digest del plan y que el estado materializado coincida con la reproducción de eventos.
- Protege DB/WAL/SHM con permisos POSIX `0600`; esto no es un ancla externa y no resiste a un atacante local privilegiado capaz de reemplazar toda la base.
- Rechaza autorizaciones expiradas, plan/digest/alcance distintos y transiciones inválidas. Pruebas cubren persistencia, orden, re-apertura, manipulación del evento y de filas de acciones, caducidad y re-binding.
- **Importante:** el journal solo registra. No realiza cuarentena, restauración, descarga de releases, rollback de archivos ni verificación de instalación. Tampoco constituye por sí solo una frontera de seguridad: el futuro executor deberá volver a validar la autorización original, el estado ARPS, el manifiesto firmado y cada ruta justo antes de cada operación.
- CI final `47519329236`, commit `eb563ae7585b65d3c038b61b4eb3d8b4f2481af3`: SUCCESS, 4/4 jobs, **936 tests aprobados**, smoke installers Linux/Windows/macOS aprobados, SBOM generado y `pip-audit` sin vulnerabilidades conocidas.
- El progreso global permanece sin cambios; ARPS-5 sigue parcial hasta implementar y probar executor real, rollback y recuperación tras interrupción.


- Se integró `RecoveryManager.authorize_and_journal_plan()`: primero consume y valida la autorización firmada contra el plan y snapshot exactos; después persiste el plan y sus acciones en `RecoveryExecutionJournal`. Si el guardado del journal falla, el nonce permanece consumido y no se ejecuta ninguna operación. Test de integración aprobado.
- CI de esta integración `47519571911`, commit `84a90f838e00fcfc39a9a180d5d12d016a9b146f`: SUCCESS, 4/4 jobs, **937 tests aprobados**, smoke installers Linux/Windows/macOS aprobados, SBOM generado y `pip-audit` sin vulnerabilidades conocidas.


### ARPS-5 — executor inicial de cuarentena Linux y reanudación limitada — 2026-12-05

- Nuevo `core/protection/recovery_executor.py`: ejecuta únicamente `QUARANTINE_MISMATCHED_FILE` para componentes incluidos en un manifiesto Ed25519 válido y ligado al digest del plan. Rechaza restauración de archivos ausentes y cualquier acción no soportada antes de consumir la autorización.
- En Linux usa apertura relativa a descriptores de directorio, `O_NOFOLLOW`, `renameat2(RENAME_NOREPLACE)`, directorio de cuarentena privado (`0700`), verificación de archivo regular sin hard links, comprobación de hash e identidad del inode después del movimiento y `fsync` de ambos directorios.
- Rechaza rutas raíz no normalizadas, symlinks, hard links, namespace reservado y directorios de instalación modificables por grupo/otros. No elimina los archivos: los mueve a `.axyron-quarantine/<plan_id>/`.
- Se añadió revalidación de una autorización ya consumida para reanudar una interrupción sin consumir otro nonce. La reanudación vuelve a verificar firma, digest persistido, keyring raíz, snapshot ARPS y ventana de validez; permite reconciliar el caso en que el movimiento atómico ocurrió antes de registrar `completed`.
- Tests cubren cuarentena real en directorio temporal Linux, reanudación después del movimiento, rechazo de symlinks/hard links, manifiesto inválido y acción de restauración todavía no soportada.
- Se vuelve a comprobar el snapshot persistente de ARPS después del movimiento; si cambia, el executor intenta devolver el objeto al nombre original sin sobrescribir y deja la acción sin completar si no puede validar el estado.
- CI final `47523842145`, commit `84220aa86a9290bf1785ae1c68a4ddf56806f0d8`: SUCCESS, 4/4 jobs, **943 tests aprobados**, smoke installers Linux/Windows/macOS aprobados, SBOM generado y `pip-audit` sin vulnerabilidades conocidas.
- **Limitaciones de plataforma y seguridad:** la ejecución de archivos solo está implementada para Linux; Windows/macOS tienen smoke de instalador, no executor nativo. La reanudación exige que la autorización original siga vigente (ventana máxima del challenge: 5 minutos); después de expirar, no hay reanudación automática. El journal SQLite local y procesos del mismo usuario/administrador no constituyen una frontera anti-tamper externa; aún se requiere backend nativo por plataforma, anclaje externo anti-rollback, rollback transaccional, reconciliación posterior completa y revalidación de licencia.
- No se incrementa el porcentaje global: ARPS-5 continúa parcial hasta completar esos controles y aceptación de extremo a extremo.


### ARPS-5 — contrato de release firmado y restauración Linux (validado en CI) — 2026-12-05

- Se añadió `core/protection/recovery_release.py` para definir un manifiesto de release separado del manifiesto de integridad: identifica esquema, key ID dedicado, release/version, digest del manifiesto de integridad, ventana de validez y metadatos por archivo (ruta POSIX, SHA-256, tamaño y modo permitido).
- La firma Ed25519 cubre el payload canónico completo. El parser limita tamaño y número de archivos, rechaza claves JSON duplicadas/campos desconocidos, rutas con traversal, namespace de cuarentena, hashes mal formados, tamaños fuera de rango y modos distintos de `0644`/`0755`.
- La vinculación exige correspondencia exacta de rutas y hashes con el manifiesto de integridad firmado. La verificación del artefacto staged usa descriptores relativos, `O_NOFOLLOW`, rechaza hard links y compara tamaño y SHA-256.
- Se añadieron pruebas unitarias para firma, key ID, caducidad, manipulación, vínculo al manifiesto, parser estricto, rutas/modos inseguros, hash/tamaño y symlink.
- **Estado real actualizado:** restaurador Linux implementado en `core/protection/recovery_restore_executor.py`. La clave de firma del release se obtiene exclusivamente de un keyring firmado por la raíz y marcada con propósito `release_signing`; las claves administrativas se mantienen separadas. La autorización firmada vincula simultáneamente el digest del plan y el digest del release. Se valida cada artefacto staged antes de consumir el nonce y se vuelve a verificar el descriptor durante la copia. La restauración escribe en un temporal exclusivo en el directorio destino, aplica solo modo firmado `0644`/`0755`, hace `fsync`, verifica hash/tamaño/modo y usa `renameat2(RENAME_NOREPLACE)` para no sobrescribir. El journal permite reconciliar crash después del rename y antes de completar la acción, mientras la autorización original siga vigente. No crea directorios padre, no extrae archivos comprimidos, no descarga contenido, no elimina cuarentena y no cambia licencia/estado ARPS. CI `47526964202`: SUCCESS, 4/4 jobs; `test (3.12)` ejecutó **956 tests aprobados**, smoke installers Linux/Windows/macOS aprobados, SBOM generado y `pip-audit` informó `No known vulnerabilities found`. Incluye aislamiento de propósito de claves y prueba de que un destino existente no consume el nonce. El preflight abre los directorios padre sin seguir enlaces y comprueba que destino/temporal no existan antes de consumir la autorización.
- El progreso global no cambia. La restauración de archivos ausentes desde releases firmados ya está implementada para Linux; todavía no se autoriza declarar la instalación recuperada ni reactivar licencias hasta completar reconciliación integral, rollback, anclaje externo y validación final.


### ARPS-5 — restauración atómica de archivos ausentes desde release firmado — 2026-12-05

- Nuevo `core/protection/recovery_restore_executor.py`: `ARPSReleaseRestoreExecutor`, limitado a Linux. Solo admite planes compuestos por `RESTORE_MISSING_FILE`, con cada ruta y hash presente en los manifiestos firmados de integridad y release.
- Se amplió el keyring root-signed con propósito explícito de clave: `recovery_admin` (predeterminado y compatible con keyrings anteriores) o `release_signing`. El verificador de autorizaciones administrativas rechaza claves cuyo propósito sea release. El restaurador resuelve la clave de release desde el keyring raíz firmado; no acepta una clave arbitraria proporcionada por el llamador.
- La autorización firmada debe contener `target_plan_digest` y `target_release_digest`, además de `restore_manifest_owned_component` y `restore_signed_release`. La reanudación vuelve a comprobar ambos digests y la firma/keyring.
- Antes de consumir el nonce se comprueba el contenido staged; durante la restauración se vuelve a abrir sin seguir symlinks, se exige archivo regular sin hard links, se verifica tamaño/hash, se copia a un temporal exclusivo, se aplica solo el modo firmado, se hace `fsync` y se instala con `renameat2(RENAME_NOREPLACE)`. El destino existente nunca se sobrescribe.
- Reanudación probada para interrupción después del rename atómico y antes de completar el journal. La reconciliación acepta el archivo final únicamente si hash, tamaño, modo y estado del journal coinciden. Los temporales parciales o ambiguos fallan cerrados y requieren intervención.
- Pruebas nuevas: restauración normal, no sobrescritura, artefacto staged manipulado sin consumir nonce, y reanudación tras rename. CI final `47526035960`: SUCCESS, 4/4 jobs, **956 tests aprobados**, smoke installers Linux/Windows/macOS, SBOM y sin vulnerabilidades conocidas en `pip-audit`.
- Límites pendientes: executor nativo Windows/macOS, rollback transaccional, reconciliación integral de todos los componentes, transición ARPS final a estado de instalación verificada, revalidación de licencia y anclaje anti-rollback externo. La ejecución actual no reactiva licencias ni cambia el estado ARPS. El progreso global permanece sin cambios.


### Actualización de versiones firmadas — descubrimiento y staging (validado en CI) — 2026-12-05

- Se añadió core/service/updater.py con UpdateClient: consulta un feed HTTPS por canal/plataforma, valida firma Ed25519, ventana temporal, host permitido, identidad de canal/plataforma y versión SemVer. Solo ofrece versiones superiores a la instalada.
- El cliente descarga el manifiesto de release y el artefacto declarado, verifica firma del manifiesto, ruta exacta, SHA-256 y tamaño, y conserva el candidato en un directorio temporal hasta que el operador decida aplicarlo. Rechaza redirects fuera del host HTTPS original, traversal, metadatos caducados, versiones iguales/anteriores y artefactos alterados.
- apply_update() comprueba la versión actualmente activa a partir de su manifiesto firmado, vuelve a validar el candidato y usa el ciclo existente de activación, reinicio, health check y rollback. La comprobación y la instalación están separadas: no instala silenciosamente ni el modelo ni un agente pueden aprobar la actualización.
- Se añadió scripts/release/build_update_feed.py para generar feeds firmados por plataforma/canal a partir de un manifiesto y artefacto ya firmados. Exige clave privada Ed25519 externa con permisos owner-only (0600 en POSIX), verifica que la clave corresponde al manifiesto y que el artefacto coincide. El script genera el documento, pero no lo publica.
- Pruebas nuevas cubren staging de una versión nueva, firma inválida, host no permitido, plataforma incorrecta, artefacto manipulado, rechazo de downgrade, orden SemVer, aplicación con health-check/rollback delegado y generación del feed con clave privada protegida.
- CI 47529257903: SUCCESS, 4/4 jobs; 969 tests aprobados (4 skipped), smoke installers Linux/Windows/macOS aprobados, SBOM generado, pip-audit sin vulnerabilidades conocidas y paquete wheel/sdist construido.
- Pendiente para actualización automática de cara al usuario: configurar endpoint real y allowlist, provisionar la clave pública fuera de banda, publicar feeds por plataforma, integrar comprobación periódica en el servicio/GUI, pantalla de aprobación administrativa y callbacks nativos de reinicio/health check. No se habilita instalación desatendida. La activación nativa Windows/macOS aún no está aceptada.
- El porcentaje global del proyecto permanece sin cambios; la capacidad de actualización tiene implementación base y pruebas, pero todavía no está conectada al flujo de usuario ni validada de extremo a extremo en todos los sistemas operativos.


### ARPS-5 — identidad de inode persistida antes de restauración atómica — 2026-12-05

- El journal de recuperación registra en su cadena de eventos la identidad del temporal restaurado (device, inode, tamaño, modo y SHA-256) antes del rename atómico. El evento queda ligado al plan y a la acción concreta, y la verificación del journal valida su formato, estado y hash esperado.
- La reanudación tras un crash solo acepta el destino final o el temporal si coinciden tanto el contenido firmado como la identidad de inode persistida. Si un tercero sustituye el destino por otro archivo con exactamente los mismos bytes y permisos, el executor rechaza la reanudación en lugar de asumir que ese archivo fue creado por la recuperación.
- Pruebas nuevas verifican persistencia de identidad y rechazo de sustitución por inode diferente. CI 47529257903: SUCCESS, 4/4 jobs; 969 tests aprobados (4 skipped), instaladores smoke Linux/Windows/macOS, SBOM, pip-audit sin vulnerabilidades conocidas y wheel/sdist construidos.
- Esto prepara la base para rollback selectivo seguro, pero todavía no implementa la eliminación transaccional de los archivos restaurados. El rollback debe mover/verificar el inode exacto y preservar cualquier archivo que haya sido sustituido. Progreso global sin cambios.


## ARPS-5 — rollback reversible de archivos restaurados — 2026-12-05

- Añadido `core/protection/recovery_rollback_executor.py` (`ARPSReleaseRollbackExecutor`): solo permite rollback de acciones `RESTORE_MISSING_FILE` previamente verificadas y registradas con identidad exacta de inode en `RecoveryExecutionJournal`.
- La operación mueve el inode restaurado a `.axyron-rollback/<plan_id>/` mediante `renameat2(RENAME_NOREPLACE)`; usa operaciones descriptor-relative, `O_NOFOLLOW`, verificación de hash/tamaño/modo/device/inode, directorios privados y `fsync`. No elimina ni sobrescribe archivos y no cambia ARPS ni licencia.
- El journal registra `rollback_intent → rollback_moved → rollback_completed` en una cadena hash. La reanudación de una interrupción vuelve a verificar la autorización consumida, el estado ARPS, el inode exacto y el estado del journal.
- Se corrigió un efecto lateral de preflight: un directorio por plan no se crea antes de aceptar y consumir una autorización válida. Regresión: `test_invalid_authorization_does_not_create_rollback_plan_directory`.
- CI run `47534915423`: **SUCCESS, 4/4 jobs**; Python 3.12: **982 tests aprobados, 4 skipped**; smoke installers Linux/Windows/macOS y macOS Keychain aprobados; catálogo, SBOM, auditoría de dependencias y sdist/wheel completados.
- `pip-audit` no reportó vulnerabilidades conocidas, pero omitió el paquete local `axyron-core` porque no está disponible en PyPI. El build también advirtió que `project.license` usa una tabla TOML deprecada y debe migrarse a SPDX antes del 18-02-2027.
- **Límites:** implementación de restore/rollback Linux-only; falta transacción global multiarchivo, validación post-recuperación completa, transición ARPS y revalidación de licencia, adaptadores nativos Windows/macOS, ancla anti-rollback externa y aceptación adversarial en equipos reales. No se declara producción ni se aumenta el porcentaje global.


### Verificación CI — serialización cooperativa del rollback ARPS-5 — 2026-12-05

- Se registró la serialización de rollback cooperativo con `flock` exclusivo sobre el directorio de instalación y revalidación del snapshot ARPS después de adquirir el bloqueo.
- El import de `fcntl` quedó dentro de la ruta Linux, para mantener importable el módulo en Windows. El executor continúa limitado a Linux.
- CI run `47535407992` para commit `049b9ceeae278442d891cc6e8fed6a28f65463ee`: **SUCCESS, 4/4 jobs**; Python 3.12: **983 tests aprobados, 4 skipped**; instaladores smoke Linux/Windows/macOS aprobados; Keychain macOS aprobado; validación de catálogo, SBOM, auditoría de dependencias y build sdist/wheel completados. `pip-audit` informó que no encontró vulnerabilidades conocidas.
- Riesgo restante: no hay aún prueba dedicada que fuerce dos procesos reales a competir por el bloqueo. `flock` es advisory y no impide que procesos maliciosos del mismo UID ignoren el lock. Se debe probar esa condición en Linux CI antes de considerar cerrada la concurrencia.
- No se incrementa el porcentaje global: la prueba de carrera, la transacción global multiarchivo, la validación integral post-recuperación y la revalidación de licencia siguen pendientes. No release ni despliegue.


### Corrección de autorización ARPS — CI 1601 — 2026-12-05

- `RecoveryManager.authorize_plan()` ahora valida primero firma, snapshot ARPS, digest del plan, release firmado cuando aplica y alcance exacto de acciones con preflight de solo lectura. El nonce se consume únicamente después de superar ese preflight y la ruta de consumo vuelve a verificar la autorización.
- Nueva regresión: `test_authorize_plan_rejects_wrong_scope_without_consuming_challenge`. Verifica que una autorización de alcance insuficiente no consume el nonce ni cambia `RECOVERY_PENDING`.
- CI `47536109172`: **SUCCESS 4/4**; **984 tests aprobados, 4 skipped**; instaladores smoke Linux/Windows/macOS, validación de catálogo, SBOM, auditoría de dependencias y build sdist/wheel completados; `pip-audit` no encontró vulnerabilidades conocidas.
- Riesgo residual documentado: el preflight no reserva el nonce. La exclusión se garantiza por la operación atómica posterior de consumo; un competidor puede ganar el nonce, pero el perdedor falla cerrado antes de tocar archivos.
- No se incrementa el progreso global: sigue pendiente la transacción multiarchivo, reconciliación integral tras interrupciones y validación final de integridad/licencia. No release ni despliegue.


### ARPS — finalización condicionada al journal — 2026-12-05

- Añadido `RecoveryManager.complete_recovery_actions()` en `core/protection/recovery_manager.py`. Antes de cambiar estado, verifica plan/digest, snapshot exacto `RECOVERY_PENDING`, journal íntegro y vinculado, todas las acciones `verified`, hash observado de cuarentena y, para restauraciones, identidad de inode/hash registrado.
- La transición autorizada por esta barrera termina en `RECOVERED_LICENSE_REQUIRED`; no reactiva la licencia ni habilita el producto. Integridad posterior y validación de licencia siguen pendientes.
- Tests añadidos: journal incompleto bloqueado; journal completo y verificado puede pasar a la etapa restringida de licencia requerida.
- CI `47537209136` (1607): **SUCCESS 4/4**; **986 tests aprobados, 4 skipped**; smoke Linux/Windows/macOS; validación de catálogo, SBOM, auditoría de dependencias y build completados; `pip-audit` no detectó vulnerabilidades conocidas.
- Límite: SQLite y su cadena hash no resisten a un atacante local privilegiado; falta verificación independiente real de integridad y licencia antes de llegar a `RECOVERED`. No se incrementa el progreso global ni se publica/despliega.

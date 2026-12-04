# PRODUCTION_100_GAP — Todo lo que falta para estar 100% en producción

**Fecha:** 2026-12-03 · **Rama:** main
**Estado actual:** 75% implementation baseline (141/199 ítems de roadmap con
evidencia de ejecución), suite 873/873 determinista.
**Este documento:** lista exhaustiva, priorizada y estimada de TODO lo que
falta para que Axyron-Core sea un producto 100% en producción. Nada está
oculto; nada se duplica con lo ya hecho.

Convención de prioridades:
- **P0** = bloqueante absoluto para la primera instalación en un cliente.
- **P1** = requerido para soporte declarado de plataforma/OS.
- **P2** = requerido para madurez operativa continua.
- Cada ítem indica: qué falta, dónde vive hoy (archivo/módulo), y el criterio
  de aceptación verificable que lo cierra.

---

## 1. Firmas de release y cadena de confianza (P0)

Estado de la carrera: **ABIERTA**. La implementación de varios mecanismos ya
existe, pero todavía faltan operaciones reales y evidencia de aceptación. No
confundir código preparado con una release firmada y verificada en un cliente.

| # | Estado | Qué falta / situación actual | Criterio de aceptación |
|---|---|---|---|
| 1.1 | PARCIAL | El endpoint de Platform entrega la clave pública Ed25519 del manifiesto y el provisionador del cliente ya puede descargarla y validarla. La clave privada `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY` permanece exclusivamente en Railway. Falta demostrar el ciclo completo con una release real firmada desde Platform. | Manifiesto final firmado por Platform; firma y SHA-256 válidos al verificar desde una instalación limpia. |
| 1.2 | IMPLEMENTADO, NO VERIFICADO EN PRODUCCIÓN | El build y los verificadores incorporan firma Cosign fail-closed para artefactos; el worker `release-signed` está preparado para firmar manifiesto y artefactos. Falta configurar/proteger los secretos de producción y ejecutar una release etiquetada real. | Release real firmada; verificación Cosign pasa en cada instalador/destino y rechaza artefactos alterados o firmas ausentes. |
| 1.3 | IMPLEMENTADO, NO VERIFICADO EN PRODUCCIÓN | El workflow contiene generación y verificación de attestation de provenance mediante GitHub artifact attestations. No se ha ejecutado una release real ni comprobado la attestation publicada. | Attestation SLSA/provenance generada para los artefactos reales y verificada independientemente. |
| 1.4 | PARCIAL | El provisionador de keyring y los hooks de instalación Linux/Windows/macOS existen. Falta entregar el keyring real de licencias por canal autenticado independiente y comprobar el bootstrap en un cliente limpio. | Cliente limpio recibe el keyring auténtico, valida las claves y completa `core-activate` con una licencia real. |
| 1.5 | PENDIENTE — instalación limpia del trust anchor | Verificar en Linux, Windows y macOS que el instalador descarga la clave pública Ed25519 desde el endpoint HTTPS de Platform, valida algoritmo/formato y la escribe atómicamente en la ruta esperada. Comprobar permisos, rutas personalizadas (incluido PREFIX Linux), fallo de red, respuesta inválida, redirect y clave ausente. Confirmar que CLI y actualizador leen exactamente el mismo archivo. | Evidencia reproducible en los tres OS; ruta única compartida por instalador, CLI y actualizador; fallos cerrados ante cualquier respuesta no confiable. |
| 1.6 | PENDIENTE — publicación real firmada desde Platform | Completar y ejecutar el flujo autorizado de publicación: fijar hashes finales, generar manifiesto definitivo y firmarlo con `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY` protegida exclusivamente en Railway. No crear un endpoint público de firma ni copiar la clave privada al cliente, repositorio o artefacto. | Una release real publicada con manifiesto, firma y hashes verificables; evidencia del origen de firma en Platform sin revelar la clave privada. |
| 1.7 | PENDIENTE — verificación end-to-end y gate del actualizador | Verificar una release real en Cyber-Core usando automáticamente la clave pública provisionada. Probar aceptación legítima y rechazo de manifiesto alterado, firma ausente/inválida, hash distinto, clave incorrecta y trust anchor ausente. Confirmar que el actualizador verifica antes de activar, instalar o ejecutar cualquier artefacto y no ofrece bypass alternativo. | Evidencia reproducible de aceptación/rechazo en los tres OS soportados y prueba de que ningún artefacto se ejecuta antes de validar firma y hash. |

**Responsable:** operador con acceso autorizado a Platform/Railway y a la
infraestructura de publicación. Las claves privadas nunca deben existir en el
repositorio ni distribuirse a los clientes.

**Restricciones vigentes:** trabajar en `main`; no ejecutar tests, builds,
instaladores ni GitHub Actions/CI sin autorización expresa. No aumentar el
progreso por código/documentación sin evidencia operacional.

**Referencia técnica:** `docs/RELEASE.md` (procedimientos y diseño del flujo).
**Registro de avances:** `PROJECT_PROGRESS.md` (historial por carrera).

## 2. Instaladores nativos y ciclo de vida por OS (P0/P1)

### Integración obligatoria ARPS en esta carrera

El plan maestro completo está en `docs/ARPS_IMPLEMENTATION_MASTER_PLAN.md`. Se incorpora ARPS al alcance de instalación/desinstalación sin confundir numeraciones: la Carrera 2 de este documento es el ciclo de vida por OS; ARPS tiene su propia secuencia de diez carreras. La integración de ARPS en instaladores, servicios, autoprotección, limpieza y recuperación corresponde a ARPS Carrera 9 y depende de las carreras ARPS 1–8. Por tanto, esta Carrera 2 de producción no se cerrará hasta integrar y aceptar los controles ARPS aplicables en cada OS soportado. No se adelantarán las carreras ARPS 2–8 fuera de orden ni se afirmará integración antes de existir implementación real. La Carrera 10 ARPS contiene la validación adversarial final.

**Avance de integración ARPS (revisión estática, 2026-12-04):** además del `IntegrityGuardian` conectado al runtime y al CLI, se añadió `scripts/release/build_integrity_manifest.py`. El builder Debian ahora genera un inventario firmado Ed25519 sobre los archivos `core/`, `security/`, `integrations/` y `pyproject.toml` del árbol exacto que empaqueta; deriva la clave pública durante el proceso de release, la instala en `/etc/axyron-core/trust/` y escribe `/etc/axyron-core/service.json` para activar la verificación al iniciar y durante autorizaciones/revalidaciones. La unidad systemd inicia con esa configuración. La clave privada solo se consume desde `AXYRON_RELEASE_MANIFEST_PRIVATE_KEY` en el proceso de construcción. **Endurecimiento adicional (2026-12-04):** el trust anchor se lee mediante descriptor sin seguimiento de symlink y con límite de tamaño; los hallazgos de verificación inicial se registran en el AuditTrail. **Ampliación Windows (2026-12-04):** añadido scripts/release/build_windows_integrity.ps1, que genera el manifiesto sobre el Lib/site-packages preparado en el entorno de release y emite la clave pública por separado para distribución autenticada. scripts/install/windows.ps1 consume el manifiesto de release y exige AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE independiente; los provisionadores rechazan archivos/reparse points inseguros, limitan tamaños y escriben atómicamente. El instalador fija los tres campos de Guardian en service.json, apuntando al site-packages instalado, y el CLI/runtime existente carga el guardián. El builder ordena las entradas antes de firmar para coincidir con el payload canónico que verifica IntegrityManifest. Esto es integración estática; no se ejecutó Windows ni se comprobó firma real/arranque. El bootstrap sin artefacto de manifiesto sigue sin Guardian y no es un release protegido. No crea MSI/EXE ni acredita Authenticode. **Estado: implementación parcial, sin aceptación operacional.** Debian tiene builder conectado; Windows tiene builder y cableado condicional; macOS sigue pendiente. Falta probar el ciclo de firma/provisión en un paquete real, cubrir el ejecutable Python/runtime y dependencias, validar actualizaciones legítimas y comprobar auditoría/denegación en cada OS. El guardián usa apertura sin seguimiento de symlinks y recorrido por descriptores de directorio en POSIX. En Windows ahora detecta symlinks/junctions/reparse points visibles en los componentes y abre el archivo final mediante CreateFileW con FILE_FLAG_OPEN_REPARSE_POINT, rechazando atributos reparse en el descriptor. El recorrido de directorios sigue siendo path-based y conserva una ventana TOCTOU entre comprobación y apertura; no equivale a dirfd/O_NOFOLLOW y requiere validación adversarial nativa. No se declara TOCTOU resuelto de forma multiplataforma. No se ejecutaron tests, builds ni instaladores; no se incrementa el progreso.


| # | Estado | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|---|
| 2.1 | **EN CURSO — empaquetador autónomo preparado, sin aceptación** | **Instalador .deb firmado** con runtime y dependencias reproducibles | `scripts/release/build_deb.sh` exige CPython 3.12 relocatable, cryptography >=49.0.1 y arquitectura nativa coincidente. Ahora genera, dentro del paquete, un manifiesto de integridad Ed25519 sobre `core/`, `security/`, `integrations/` y `pyproject.toml` mediante `scripts/release/build_integrity_manifest.py`; instala la clave pública en `/etc/axyron-core/trust/integrity-public.pem` y configura la unidad systemd para activar el guardián al iniciar y durante autorizaciones/revalidaciones. También incluye el provisionador del keyring de licencias y exige su clave pública. **Todo esto es revisión de código; el builder y el paquete no se han ejecutado.** Firma externa del paquete, ABI, instalación limpia, actualización, rollback y uninstall siguen pendientes. | Bundle obtenido de origen confiable, fijado por hash/firma; instalación limpia sin Python preinstalado, upgrade/uninstall y firma verificados en cada OS/arquitectura objetivo. |
| 2.2 | **EN CURSO — builder MSI + Authenticode implementado; sin aceptación** | Añadidos scripts/release/windows-product.wxs, build_windows_msi.ps1 y verify_windows_msi.ps1. El builder exige payload Windows preensamblado con licencia requerida, manifiesto Guardian, trust anchor y keyring; genera MSI x64 con WiX v4, instala servicio SCM demand-start bajo LocalService y exige firma Authenticode verificada por thumbprint. El host SCM ahora valida en runtime que service.json sea un archivo regular/reparse-free de hasta 64 KiB, JSON objeto, bind 127.0.0.1, licencia obligatoria y rutas absolutas de keyring/Guardian. Esta defensa estática complementa el builder; no acredita Windows real. Sigue sin ejecución/aceptación, payload reproducible, ACL comprobadas, ni prueba de upgrade/rollback/uninstall. | Paquete firmado; runtime sin Python previo; SCM, cuenta/ACL, arranque/parada, health, upgrade/rollback, uninstall y Guardian aceptados en Windows 11. |
| 2.3 | PENDIENTE | **Instalador macOS** (.pkg firmado con Developer ID + notarización) + launchd | `scripts/install/macos.sh`, renderers baseline | Instalación/upgrade/uninstall en macOS 14+; launchd user agent operativo |
| 2.4 | **EN CURSO — adquisición Linux x86_64 implementada; pendiente de ejecución y aceptación** | **Runtime Python embebido** para máquinas limpias (CPython 3.12 relocatable + wheels) | `scripts/release/fetch_python_runtime_linux_amd64.sh` fija CPython 3.12.16 (Astral release 20261201, SHA-256 verificado antes de extracción), obtiene wheels versionados y comprueba sus SHA-256 publicados por PyPI; `build_deb.sh` exige el bundle. No se ha ejecutado el script ni validado ABI/instalación; provenance independiente pendiente. | Instalación offline en máquina limpia sin Python 3.12; runtime y extensiones cargan sin depender de rutas del host. |
| 2.5 | **EN CURSO — lógica de rollback endurecida; integración operativa pendiente** | `core/service/lifecycle.py`: verificación de firma/hash, staging y punteros `current/previous`; health gate inyectado por callbacks | Rechaza root symlink, solo restaura si `current` sigue apuntando al release fallido, y exige health check también tras reiniciar la versión restaurada. Aún no existe flujo de descarga/instalación integrado al gestor de servicios ni aceptación ante cortes reales. | Upgrade interrumpido conserva versión previa; health gate y rollback comprobados en OS/servicio real |
| 2.6 | **EN CURSO — borrado lógico acotado y preservación endurecidos; flujo completo pendiente** | `core/service/uninstall.py`, `scripts/service/uninstall_systemd_user.sh`; no hay uninstallers nativos Windows/macOS localizados | El plan exige `managed_root` antes de borrar y rechaza symlinks/targets fuera de esa raíz; ya no sobrescribe solo los primeros 4 KiB fingiendo borrado seguro. `secure_erase=True` falla explícitamente porque SSD/snapshots/COW no permiten garantía portable. El script systemd aborta si no puede parar/deshabilitar el servicio. También detecta unidades propiedad de un paquete Debian mediante `systemctl show` + `dpkg-query -S` y se niega a borrar/gestionar manualmente esos archivos: exige retirar el paquete con apt/dpkg. Si no puede verificar la propiedad de una unidad ubicada en las rutas de sistema, falla sin cambios. Falta integrar CLI/GUI, limpiar archivos de programa por OS y documentar retención/backups. | Preserve deja datos intactos; remove borra solo rutas gestionadas; fallo de parada no elimina unidad/datos; aceptación en cada OS. El borrado físico requiere procedimiento específico del dispositivo y no se promete desde la app |
| 2.7 | PENDIENTE | **Matriz OS/hardware soportada y publicada** con pruebas reales por release | `docs/SUPPORTED_PLATFORMS.md`, `docs/INSTALL_MATRIX.md` | Cada release ejecuta el suite en la matriz declarada; resultados publicados |


### Auditoría adicional del renderer systemd (revisión estática)

`core/service/systemd.py` ahora rechaza caracteres de control en `ExecStart`, `WorkingDirectory` y valores de entorno; neutraliza la expansión de especificadores `%` en `ExecStart`; y valida nombres de variables con una expresión regular que también maneja correctamente claves vacías o de tipo incorrecto. Esto evita que entradas suministradas al renderer se interpreten como especificadores systemd o provoquen errores de validación no controlados.

Este cambio solo endurece el generador de unidades. No demuestra que la unidad generada sea válida en systemd ni integra el renderer con los instaladores. No se ejecutaron pruebas ni comandos systemd.
---

## 3. Credenciales protegidas por el OS (P0)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 3.1 | **Keychain/Secret Service/Credential Manager** para bearer/API secrets | `EncryptedFileSecretStore` (AES-256-GCM, key file 0600) | Bearer token y lease viven en el almacén nativo; el file-store queda como fallback documentado |
| 3.2 | Migración segura del store cifrado al OS store (sin romper instalaciones existentes) | `core/secrets/store.py` | Migración idempotente probada; rollback posible |
| 3.3 | Bloqueo de pantalla de credencial en GUI (nunca valor, solo referencia) | GUI ya no muestra tokens | Auditoría de UI sin secretos en memoria persistida |

---

## 4. Sandbox de ejecución en producción (P0 para ejecución de muestras/scans)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 4.1 | **Integración del launcher nativo al runtime Python** (hoy compila y pasa tests de layout; falta el puente runner→launcher→cgroup lease) | `native/linux/axyron_namespace_launcher.c`, `core/agent_runtime/process_sandbox.py`, `tests/test_cgroup_v2.py` | Un workload real (p.ej. `vulnerability_scanner`) ejecuta dentro del launcher con cgroup/ns/seccomp/Landlock verificados y limpieza garantizada |
| 4.2 | **Rootfs de confianza construido y pinneado** (determinista, con digest) | `tests/test_trusted_rootfs.py` contract tests | Rootfs mínimo reproducible con digest publicado por release |
| 4.3 | **Política seccomp completa** (deny-list actual → allowlist revisada) | `axyron_namespace_launcher.c` | Allowlist firmada revisada por seguridad; denial auditable |
| 4.4 | **Enforcement Windows/macOS** (Job objects / sandbox-exec-equivalente) fail-closed | `core/agent_runtime/isolation.py` (Win/mac fail-closed) | Workload no-Linux ejecuta con controles equivalentes o falla cerrado |
| 4.5 | **Escaneo activo autorizado** end-to-end (port_scanner/vulnerability_scanner/nmap con scope, approval y evidencia) | `tools.py` handlers activos `unavailable` deliberados | Un escaneo autorizado contra target in-scope produce findings con evidencia y receipt, y falla cerrado fuera de scope |
| 4.6 | **shell_executor / sandbox_executor / test_runner** conectados al runtime autorizado | handlers `unavailable` | Un comando allowlist-eado ejecuta con timeout/limits/cleanup y receipt |

---

## 5. Conectividad a Axyron Platform en vivo (P0 para inferencia/licencia)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 5.1 | **Credenciales OAuth reales + tenant** para la activación CORE | `core/licensing/oauth.py` (flujo browser listo), `CoreLicenseActivationClient` | `core-activate` completa activación con licencia firmada y lease renovado contra el API de producción |
| 5.2 | **Contrato de capabilities aprobado por Platform** (grants reales por instalación) | `refresh_capabilities` contra `api/core/capabilities/installations/{id}` | Snapshot con grants reales bindeado al principal autenticado; refresh fail-closed verificado contra el API real |
| 5.3 | **Inferencia NanoGPT en vivo** con cuotas/max_calls del grant | `PlatformChatInferenceProvider`, `AuthorizedPlatformInferenceTool` | Solicitud real de inferencia consume cuota, audita y devuelve output untrusted marcado |
| 5.4 | **Contract tests contra el API real** (staging) además de los mocks | `tests/integrations/`, `tests/platform/` (mocks) | Suite de contrato staging en CI con credenciales de prueba |
| 5.5 | **Manejo de rate limits/cuota del API real** | `PlatformAPIError`, retry bounded | 429/403 del API real degradan con backoff y mensaje claro al usuario |

---

## 6. Pipeline de datos/entrenamiento hacia Platform (P1)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 6.1 | **API de submission de datasets versionada y aprobada por Platform** | `core/data_curation` (manifest schema v1 local) | Contrato firmado entre ambos productos; un dataset curado se sube con consent/provenance verificados |
| 6.2 | **Transferencia cifrada+auditable** del dataset | HTTPS client base | Upload con checksum, receipts, y auditoría de export; nunca automático |
| 6.3 | **Deletion/correction propagation** | campos de hash/version base | Un borrado en origen se propaga al dataset remoto con registro |
| 6.4 | **Quality/dedup/labeling avanzado** | hooks base | Pipeline de QA con métricas y umbral de aprobación humana |
| 6.5 | **Evaluation sets/benchmarks** que midan si el training mejora la seguridad | hook documentado | Benchmark ejecutable con baseline comparativa antes/después |

---

## 7. Agentes especialistas de producción (P1)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 7.1 | **Red-team agent con enforcement de scope en runtime** (hoy baseline fail-closed) | `security/specialist_agents/red_team.py` | Una engagement con scope+approval ejecuta y TODO acceso fuera de scope audita y falla |
| 7.2 | **Malware-analysis backend aislado** (detonación solo en el sandbox del §4) | `malware_analysis.py` baseline | Muestra analizada en sandbox con hash/evidencia; sin sandbox → `blocked-not-isolated` (ya correcto) |
| 7.3 | **Threat-hunting con queries reales** contra stores/logs locales | `threat_hunting.py` baseline | Hunt con indicators reales produce findings trazables a evidencia |
| 7.4 | **IR playbooks operativos** (detect→classify→contain→…) | `incident_response.py` baseline + `security/soc/` | Un incidente de prueba recorre el playbook con timeline y trazabilidad completa |
| 7.5 | **Blue-team/devsecops/MCP-security/reporting** con acciones concretas más allá del baseline | mismos módulos | Cada agente ejecuta al menos una acción real autorizada por dominio |
| 7.6 | **Scanner bridge en producción** (permiso provisionado exacto por asset) | `scanner_agent.py` + tests de kernel pasando | Provisioning del permiso exacto vía CLI y escaneo real autorizado |

---

## 8. Integraciones externas en vivo (P1)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 8.1 | **Conectores con credenciales vivas** (GitHub, Docker, K8s, cloud, SIEM, threat-intel) | `integrations/*/adapter.py` con health+scopes+credential-ref | Cada conector: credencial en OS store, health OK, una operación read-only real, scopes validados |
| 8.2 | **Telemetría Linux/VPS** | `integrations/linux` baseline | Telemetría read-only de un host real con límites acotados |
| 8.3 | **Enrollment MCP autenticado** (handshake, binding remoto, persistencia) | `core/mcp/registry.py` (pinned identity) | Un servidor MCP real se registra, se valida por digest, y sus tools pasan por el kernel |
| 8.4 | **Alert sink externo en producción** con hardening | `build_jsonl_alert_sink` | Sink desplegado con rotación y monitoreo; alertas de outbox llegan |

---

## 9. Seguridad: endurecimientos pendientes (P1)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 9.1 | **Defensas prompt-injection adversariales** (corpus, tests de evasión) | indicadores heurísticos base, `hunt`-style sanitization | Corpus adversarial ejecutado en CI con métricas de detección; sin bypass conocido |
| 9.2 | **Full seccomp allowlist** (ver §4.3) y revisión independiente | launcher | Revisión de seguridad firmada sobre la política |
| 9.3 | **Enrollment/certificación MCP con verificación remota** (ver §8.3) | registry local | Trust establecido por canal verificado, no solo digest declarado |
| 9.4 | **Cifrado en reposo de stores SQLite** (identity/state/evidence) | hash-chains + OS 0600 | Store cifrado con claves del OS store; tamper detection intacta |
| 9.5 | **Anchoring externo del audit trail** (hash chain firmada a un sink append-only) | `SQLiteAuditTrail` | Cadena anclada periódicamente a storage externo inmutable |
| 9.6 | **Revisión de seguridad independiente** (tercero) | — | Reporte externo sin hallazgos críticos abiertos |
| 9.7 | **Retención y purga de evidencia/logs** con políticas ejecutables | stores con verificación | Políticas de retención configurables y purga auditada |

---

## 10. Testing y aceptación (P1)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 10.1 | **Load/concurrency/exhaustion tests en producción** (límites del servicio real) | tests de concurrencia locales | Pruebas de carga documentadas con umbrales y resultados |
| 10.2 | **E2E workflows de ciberseguridad completos** (scan→triage→case→IR→report) | acceptance e2e de control-plane completo | Workflow extremo a extremo con datos reales simulados y evidencia verificada |
| 10.3 | **Instalación/upgrade/uninstall en la matriz OS** (ver §2.7) | scripts por OS | Matriz ejecutada y firmada por release |
| 10.4 | **Chaos/failure injection** (provider down, disk full, kill -9, corrupt db) | failure-mode suite local | Faltas inyectadas en entorno integrado con recovery verificado |
| 10.5 | **Dataset privacy/poisoning/export tests** con corpus adversarial | baselines | Corpus ejecutado con aprobación humana obligatoria verificada |
| 10.6 | **Model eval de calidad de training data** | baseline | Métricas de mejora real del modelo tras training |

---

## 11. Operación continua (P2)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 11.1 | **Metrics/telemetría exportable** (Prometheus/OTLP u otro estándar) | `monitoring_client` local, JSON logging | Endpoint/scraper de métricas estándar operando |
| 11.2 | **Dashboard de salud/servicio** para operadores | CLI diagnostics/status | Vista consolidada con alertas |
| 11.3 | **Backup/restore/key-rotation probados end-to-end en OS reales** | CLI backup/restore + runbooks | Restauración completa verificada en cada OS soportado |
| 11.4 | **Runbooks de recuperación ampliados** (panic scenarios) | `docs/RUNBOOKS.md` baseline | Runbook por cada failure-mode del §10.4 |
| 11.5 | **Accesibilidad audit (GUI)** WCAG 2.2 AA | GUI Tkinter funcional | Auditoría a11y ejecutada y violaciones corregidas |
| 11.6 | **GUI wizard de primera configuración** | `init`/bootstrap CLI | Onboarding guiado para usuarios no técnicos |
| 11.7 | **Multi-principal en una instalación** (tenancy real) | single-principal by design | Diseño+test de aislamiento entre principals si se declara soporte |

---

## 12. Documentación y cumplimiento (P2)

| # | Qué falta | Base actual | Criterio de aceptación |
|---|---|---|---|
| 12.1 | **Manual de usuario final** (no de desarrollador) | docs técnicas | Manual con flujos completos por perfil de usuario |
| 12.2 | **Licencia de terceros y policy gate en CI** | pip-audit/SBOM base | Gate de licencias en CI bloqueando incompatibles |
| 12.3 | **Política de soporte y EOL** publicada | SUPPORT_MATRIX | Política vigente por release |
| 12.4 | **Cumplimiento privacidad** (GDPR/CCPA) para datos operativos | data classification base | DPIA y mecanismos de borrado verificados |

---

## Resumen de esfuerzo estimado

| Bloque | Ítems | Estimación | Nota |
|---|---|---|---|
| 1. Firmas y confianza | 4 | 1-2 semanas (con acceso a infra) | La mayoría es operación, no código |
| 2. Instaladores/ciclo de vida | 7 | 4-6 semanas | Windows/macOS son los más costosos |
| 3. Credenciales OS | 3 | 1-2 semanas | Por plataforma |
| 4. Sandbox producción | 6 | 3-5 semanas | El puente launcher↔runner es el núcleo |
| 5. Platform en vivo | 5 | 1-2 semanas (con API/creds) | Código listo; falta acceso |
| 6. Pipeline datos | 5 | 3-4 semanas | Requiere acuerdo de contrato con Platform |
| 7. Agentes producción | 6 | 4-6 semanas | Dependiente de §4 (sandbox) |
| 8. Integraciones | 4 | 2-3 semanas | Por conector |
| 9. Seguridad extra | 7 | 3-4 semanas | Incluye revisión externa (agenda externa) |
| 10. Testing/aceptación | 6 | 2-3 semanas | Paralelizable |
| 11. Operación | 7 | 2-3 semanas | Paralelizable |
| 12. Docs/cumplimiento | 4 | 1-2 semanas | Paralelizable |

**Total aproximado: 12-18 semanas de trabajo con acceso a la infraestructura
externa requerida** (claves de firma, cuentas de store de OS, tenant de
Platform, entornos de staging). Varios bloques son paralelizables.

## Orden de ejecución recomendado (ruta crítica)

1. **§1 Firmas** + **§5 Platform en vivo** (desbloquean licencia+inferencia reales)
2. **§3 Credenciales OS** (necesario para todo lo demás en cliente)
3. **§2.1-2.5 Instalador Linux + update atómico** (primera plataforma soportada)
4. **§4 Sandbox producción** (desbloquea escaneos/ejecución reales)
5. **§2.2-2.4 Windows/macOS** (segunda/tercera plataforma)
6. **§7-§8 Agentes e integraciones** (dependen de §4 y credenciales)
7. **§9-§12 Endurecimiento, testing, operación** (continuo)

## Verificación de cierre

Un ítem se marca cerrado únicamente cuando su criterio de aceptación se
ejecuta y documenta en `PROJECT_PROGRESS.md` con evidencia (comandos,
resultados y commit). El estado "100% producción" se alcanza cuando:

- Los 12 bloques anteriores están cerrados.
- La matriz OS del §2.7 ejecuta el suite completo en verde.
- La revisión de seguridad independiente (§9.6) no tiene críticos abiertos.
- Una instalación limpia en un cliente real: instala, activa licencia,
  ejecuta un workflow autorizado completo con evidencia, y actualiza/desinstala
  sin pérdida de datos.


### Hallazgo adicional — renderizado de rutas systemd (auditoría estática, 2026-12-03)

core/service/systemd.py generaba EnvironmentFile= concatenando la ruta sin el escape usado para otros campos. Además, las rutas no escapaban %, que systemd interpreta como especificadores. Una ruta válida con espacios podía romper el valor y una ruta con % podía expandirse de forma inesperada. Corregido: EnvironmentFile pasa por el validador/escapador común y los paths convierten % en %%. El mismo contrato rechaza rutas no absolutas. Cambio revisado estáticamente; no se generó ni instaló ninguna unidad y no se ejecutaron tests. No implica aceptación de 2.1–2.7.


### Hallazgo adicional — aislamiento del launcher Debian (auditoría estática, 2026-12-03)

El wrapper /usr/bin/axyron-core heredaba PYTHONPATH del entorno del usuario/systemd y lo añadía al path de importación del servicio. Eso permitía que módulos externos al paquete se cargaran antes/después de los módulos de la aplicación. Corregido: el launcher elimina PYTHONHOME y PYTHONUSERBASE, fija PYTHONPATH exclusivamente a /opt/axyron-core y desactiva el user site con PYTHONNOUSERSITE=1. La corrección reduce la inyección por variables heredadas, pero no equivale a aislamiento completo del intérprete ni a aceptación del paquete. No se construyó ni instaló el .deb y no se ejecutaron pruebas.

### Hallazgo adicional — bypass de firma heredado por instalador Debian (auditoría estática, 2026-12-03)
El wrapper `scripts/install/install_verified_deb.sh` invocaba `verify_installer.sh` heredando el entorno del operador. Como el verificador permite un bypass local de artefacto sin firma mediante `AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=1`, un entorno configurado para desarrollo podía convertir inadvertidamente el instalador denominado «verified» en una ruta que aceptara un paquete sin firma Cosign. Corregido en `main`: el wrapper fija explícitamente `AXYRON_CORE_ALLOW_UNSIGNED_DEV_RELEASE=0` en la invocación del verificador. La aceptación sigue dependiendo de una clave pública Cosign independiente, firma válida, manifiesto SHA-256 y validación en un sistema destino. Revisión estática únicamente; no se ejecutó el instalador ni el verificador.

### Hallazgo adicional — desinstalador no debe detener unidades systemd ajenas (auditoría estática, 2026-12-03)

La auditoría de `scripts/service/uninstall_systemd_user.sh` detectó que, tras descartar unidades propiedad de dpkg, el script todavía podía ejecutar `disable --now axyron-core.service` cuando systemd resolvía ese nombre a una unidad ubicada en otra ruta no administrada por este instalador. Eso podía detener una unidad de otro proveedor con el mismo nombre. Corregido: si `FragmentPath` no está vacío y no coincide exactamente con la ruta de unidad local administrada, el script falla sin modificarla; también rechaza una ruta local que sea symlink. La revisión es estática; no se consultó systemd ni se ejecutó el desinstalador.

### Hallazgo adicional — TOCTOU entre verificación e instalación del .deb (auditoría estática, 2026-12-03)

El instalador verificado comprobaba la firma y el SHA-256 sobre la ruta entregada por el usuario, pero después volvía a abrir esa misma ruta con `sudo dpkg -i`. Un proceso con capacidad de modificar el archivo o su directorio podía sustituir el paquete entre la verificación y la instalación. Corregido: el wrapper copia el .deb, el manifiesto y la firma detached desde descriptores abiertos con `O_NOFOLLOW` a un directorio temporal privado; verifica el paquete staged y pasa exactamente esa ruta staged a dpkg. El paquete debe estar dentro del directorio del manifiesto para conservar la ruta relativa comprobada por SHA-256. Revisión estática; no se ejecutaron scripts, verificadores, dpkg ni instalaciones. La carrera de origen durante la propia copia y la validación de la implementación requieren pruebas específicas antes de aceptar el control como demostrado.


### Hallazgo adicional — provisionamiento del trust anchor en el paquete Debian (auditoría estática, 2026-12-03)

La unidad systemd es un servicio de usuario sin privilegios y lee el keyring desde `/etc/axyron-core/trust/core-license-keys.json`. El paquete creaba el directorio, pero no incluía el provisionador ni documentaba cómo escribir allí el archivo. Además, el provisionador existente dejaba directorio y archivo en modo 0700/0600, impidiendo que el usuario del servicio leyera la clave pública. Corregido: el .deb incluye `/usr/lib/axyron-core/provision_license_keyring.py`; el provisionador incorpora `--public-readable`, que configura directorio 0755 y archivo 0644, y `README.Debian` contiene el procedimiento root con el runtime embebido y una fuente independiente autenticada. El contenido es una clave pública, no un secreto. La ruta de provisionamiento aún requiere validación en una instalación Debian real; el provisionador conserva riesgos de TOCTOU en sus rutas de origen/destino que no se declaran resueltos. No se construyó el paquete ni se ejecutaron comandos/tests.


### Hallazgo adicional — activación manual segura de la unidad Debian (auditoría estática, 2026-12-03)

El paquete instala una unidad systemd de usuario, pero el procedimiento Debian no indicaba cómo recargar el manager y habilitarla después de provisionar el trust anchor. Se añadió a `README.Debian` el orden explícito: provisionar primero el keyring, luego ejecutar como el usuario propietario `systemctl --user daemon-reload`, `enable --now` y `status`. Se advierte no usar sudo ni ejecutar el servicio como root. Esto documenta el arranque manual y evita habilitarlo antes de instalar el trust anchor; no demuestra que el servicio arranque correctamente en una máquina destino. No se ejecutaron comandos systemd ni se construyó el paquete.


### Hallazgo adicional — evitar doble apertura de la fuente al provisionar el keyring (auditoría estática, 2026-12-03)

El provisionador validaba la ruta de origen y después la abría de nuevo para copiarla. Entre ambas aperturas, un proceso podía sustituir el archivo, por lo que los bytes instalados no tenían por qué ser los mismos que se habían validado. Corregido: abre la fuente una sola vez con `O_NOFOLLOW`, comprueba mediante `fstat` que el descriptor apunta a un archivo regular y copia desde ese mismo descriptor a un temporal exclusivo; valida el temporal antes del reemplazo atómico. Limita el tamaño a 16 KiB, rechaza destinos existentes que no sean archivos regulares y elimina el temporal también ante errores de copia/validación. Queda pendiente resolver de forma portable las carreras de sustitución de directorios ancestros del destino; por tanto, el provisionador no se declara libre de TOCTOU. No se ejecutaron tests ni se provisionó ningún keyring.


### Hallazgo adicional — señales durante la instalación Debian verificada (auditoría estática, 2026-12-03)

El wrapper instalador usaba el mismo trap de limpieza para EXIT, HUP, INT y TERM. Un trap de señal que solo borra el staging no garantiza que el shell termine; podía continuar hacia la verificación/instalación después de recibir una señal. Corregido: EXIT realiza la limpieza y cada señal termina con un código convencional, activando después el trap EXIT. Revisión estática; no se simuló ninguna señal ni se ejecutó dpkg.


### Hallazgo adicional — detectar cambios concurrentes en la fuente del keyring (auditoría estática, 2026-12-03)

Aunque el provisionador ya copiaba desde un descriptor abierto una sola vez, otro proceso podía modificar el contenido del mismo archivo durante la lectura. Se añadió comparación de identidad, tamaño, `mtime_ns` y `ctime_ns` mediante `fstat` antes y después de la copia; si cambian, se rechaza el provisionamiento. Esto reduce la posibilidad de aceptar una fuente mutada durante la lectura, pero no sustituye el uso de un directorio de destino protegido mediante operaciones relativas a descriptor ni resuelve las carreras de ancestros. No se ejecutaron pruebas concurrentes ni se provisionó un keyring.


### Hallazgo adicional — ruta de salida del builder Debian (revisión estática, 2026-12-03)

`scripts/release/build_deb.sh` elimina recursivamente el directorio staging por versión bajo `dist/pkg/deb`. Si un componente preexistente de esa ruta era un enlace simbólico, la limpieza podía redirigirse fuera del árbol esperado. Ahora el script rechaza componentes simbólicos en `dist`, `dist/pkg`, `dist/pkg/deb` y el directorio staging antes de ejecutar `rm -rf`. Es una defensa contra enlaces preexistentes; no se afirma que elimine carreras concurrentes de filesystem. No se ejecutó el builder ni se generó un paquete.


### Hallazgo adicional — escritura incompleta durante staging del paquete Debian (revisión estática, 2026-12-03)

En `scripts/install/install_verified_deb.sh`, el bucle que copia el paquete, manifiesto y firma al staging privado no comprobaba si `os.write` devolvía cero o un valor no positivo. En ese caso podía quedar bloqueado repitiendo una escritura sin progreso. Ahora falla explícitamente y aborta el staging. La verificación sigue consumiendo los bytes staged; no se ejecutaron copias, Cosign ni dpkg.


### Hallazgo adicional — desinstalador systemd: ruta de unidad no demostrada (revisión estática, 2026-12-03)

El desinstalador solo rechazaba `FragmentPath` cuando no estaba vacío y difería de la ruta local administrada. Si systemd devolvía un valor vacío, el script continuaba hacia `disable --now` sin demostrar qué unidad estaba controlando. Ahora exige coincidencia exacta entre `FragmentPath` y la ruta de usuario administrada; un valor vacío o distinto aborta sin modificar la unidad. Esto reduce el riesgo de actuar sobre una unidad transitoria, generada o de proveedor desconocido. No se ejecutaron systemd ni el desinstalador; la seguridad frente a sustituciones concurrentes de rutas sigue sin validarse.


### Hallazgo adicional — fijar endpoint exacto del trust anchor de releases (revisión estática, 2026-12-03)

`provision_release_public_key.py` validaba HTTPS y el hostname de la API, pero permitía cambiar puerto, ruta, query o fragment mediante `AXYRON_RELEASE_PUBLIC_KEY_URL`. Eso ampliaba innecesariamente el conjunto de endpoints autorizados para entregar la clave pública raíz de verificación de releases. Ahora exige el endpoint exacto `https://api.axyronatomic.com/api/core/release/public-key`, sin credenciales, query ni fragment y solo puerto HTTPS estándar. No se consultó la API ni se ejecutó el provisionador; la protección de ancestros del destino sigue pendiente.


### Hallazgo adicional — staging Debian ante EINTR y mutación concurrente (revisión estática, 2026-12-03)

`install_verified_deb.sh` ya rechazaba escrituras sin progreso, pero las llamadas `read/write` podían abortar ante EINTR y la copia no comprobaba que el archivo fuente permaneciera estable durante el staging. Ahora reintenta únicamente interrupciones EINTR, comprueba tamaño copiado y compara identidad/tamaño/modo/mtime/ctime del descriptor antes y después. Si detecta cambio o copia incompleta, aborta antes de verificar o instalar. Esto reduce riesgos durante la copia; no elimina todas las carreras posibles del filesystem ni sustituye pruebas adversariales. No se ejecutó el instalador, Cosign ni dpkg.


### Hallazgo adicional — migración de ruta del keyring en instalaciones existentes (revisión estática, 2026-12-03)

Los instaladores Linux, macOS y Windows activaban `license_required=true`, pero solo rellenaban `license_public_keys_path` si faltaba. Una configuración antigua podía conservar una ruta obsoleta aunque el instalador hubiera provisionado el keyring en el directorio trust gestionado por el `PREFIX` actual; el servicio fallaría al cargar las claves o podría leer un keyring distinto al recién provisionado. Ahora los tres instaladores fijan explícitamente la ruta de keyring gestionada por esa instalación durante la migración. Se preservan los demás campos de configuración. No se ejecutaron instaladores ni se validó la migración en los tres OS.


### Hallazgo adicional — serialización segura de service.json en Linux/macOS (revisión estática, 2026-12-03)

Los instaladores Linux y macOS interpolaban PREFIX directamente dentro de un bloque JSON heredoc. Rutas válidas que contuvieran comillas o barras invertidas podían generar JSON inválido. Además, la migración posterior escribía a un nombre temporal predecible y lo reemplazaba sin comprobar que la configuración existente fuera un archivo regular. Corregido: ambos instaladores generan y migran el JSON con json.dumps, rechazan una configuración que sea symlink/no regular, escriben a un temporal exclusivo creado en el mismo directorio, aplican modo 0600, hacen fsync del archivo y del directorio y realizan os.replace. Se conserva el resto de los campos de configuración. Revisión estática únicamente; no se ejecutaron instaladores ni pruebas de rutas especiales o concurrencia. Esto no resuelve carreras de sustitución de directorios ancestros ni cierra 2.3.


### CAREER 2 — Windows service config migration hardening (2026-12-03)

- Revisión estática encontró que el instalador PowerShell aceptaba rutas de configuración que fueran reparse points/directorios, no validaba que el JSON existente fuera un objeto y escribía a un temporal predecible con reemplazo no demostrado como atómico.
- Corregido: rechaza reparse points y no-archivos, valida JSON objeto, escribe UTF-8 sin BOM a un temporal exclusivo aleatorio en el mismo directorio, hace Flush(true) y usa File.Replace para actualizar o File.Move para crear.
- Commit de código: `8999e8f2a9227391bb0d6762a5c96df7145671b5`.
- No se ejecutó PowerShell ni se probaron ACL, reparse points, interrupciones o reemplazo concurrente. Revisión estática únicamente; Carrera 2 permanece ABIERTA y sin incremento de progreso.


### CAREER 2 — bloqueo de reproducibilidad y bootstrap de uv (2026-12-03)

- Auditoría estática de `scripts/install/linux.sh`, `scripts/install/macos.sh` y `scripts/install/windows.ps1` encontró que los tres descargan un instalador remoto de uv y lo ejecutan directamente (Linux/macOS mediante `curl | sh`; Windows mediante `Invoke-Expression`). La versión de la URL está fijada, pero el contenido del instalador no se valida contra un digest/firma independiente antes de ejecutarlo.
- Los tres scripts ejecutan además `uv lock` durante la instalación del cliente. Como el repositorio no contiene `uv.lock`, el instalador resuelve dependencias en ese momento y genera/modifica un lockfile dentro del checkout. Por tanto, el conjunto de dependencias no queda fijado por la release y la instalación no es reproducible a partir de artefactos publicados.
- **Estado:** bloqueo de cadena de suministro/reproducibilidad registrado; no se aplicó un parche superficial. Antes de cambiarlo hay que fijar y verificar criptográficamente el bootstrap de uv desde una fuente upstream independiente, generar/revisar un lockfile de release y hacer que los instaladores consuman ese lock sin resolver dependencias en el equipo cliente.
- Alcance: afecta a los bootstrap Linux/macOS/Windows; no convierte esos scripts en instaladores nativos. No cierra 2.1–2.4 ni reemplaza los requisitos MSI/EXE, PKG/launchd o runtime embebido.
- **No ejecutado:** no se descargó ni ejecutó uv, no se generó lockfile, no se instalaron dependencias, no se ejecutaron tests/builds/instaladores/Actions. Revisión estática únicamente; sin incremento de progreso. Carrera 2 permanece ABIERTA.


### CAREER 2 — bootstrap uv verificado por hash (2026-12-03)

- Se sustituyó la ejecución directa de instaladores remotos de Astral por descarga de los binarios oficiales de uv 0.13.6. Linux x86_64, macOS arm64/x86_64 y Windows x86_64 verifican SHA-256 fijados en el repositorio antes de extraer/copiar los ejecutables. Se extraen únicamente los miembros esperados; Windows escribe temporales junto al destino y reemplaza al final.
- Los hashes se contrastaron con el campo `digest` de los assets del release oficial de GitHub; el release 0.13.6 figura como inmutable y su commit de tag como firmado/verificado. No se ejecutó ni descargó el bootstrap durante esta tarea.
- Commits: helpers Linux/macOS `724785e5`, corrección de señales `9a18b7a6`, hardening de destino `241d7be6`, helper Windows `2b035a55`, staging Windows `8e68c2f2`, integraciones Linux `f9a8f591`, macOS `0ab850ed`, Windows `cdcb609f` y `a553696a`; contrato `docs/UV_BOOTSTRAP.md` `0984d21c`.
- **Bloqueo restante:** no existe `uv.lock` versionado y los instaladores todavía ejecutan `uv lock` en el equipo cliente. No se ha generado un lockfile controlado ni cambiado a modo locked; dependencias aún no reproducibles.
- No se ejecutaron scripts, descargas, PowerShell, pruebas, builds, instalaciones ni Actions. Revisión estática y verificación documental de hashes únicamente. Sin incremento de progreso; Carrera 2 permanece ABIERTA.


### CAREER 2 — runtime Python no integrado en instaladores multiplataforma (2026-12-03)

- Nueva auditoría estática de los tres bootstrap de instalación: Linux y macOS ejecutan `python3 -m venv` antes de instalar uv; Windows ejecuta `python -m venv`. Por tanto, los flujos siguen dependiendo de que el cliente ya tenga un Python compatible y no satisfacen el requisito 2.4 de instalación en equipos sin Python.
- El único productor de runtime añadido es `scripts/release/fetch_python_runtime_linux_amd64.sh`; está limitado a Linux x86_64, requiere `python3.12` en el host de construcción y alimenta al builder Debian. No existe todavía adquisición/ensamblado equivalente para Windows ni macOS, ni integración de ese runtime en sus instaladores.
- El .deb puede empaquetar un runtime preconstruido, pero el builder no demuestra por sí solo que el bundle sea relocatable/ABI-compatible en las distribuciones mínimas. No confundir ese flujo con los scripts bootstrap multiplataforma.
- **Estado:** 2.4 sigue PENDIENTE en Windows/macOS y no validado en Linux; 2.1–2.3 siguen sin cierre de aceptación. No se cambió el requisito a Python del sistema ni se ocultó esta dependencia.
- No se ejecutaron instaladores, runtimes, PowerShell, builds ni pruebas. Revisión estática únicamente; sin incremento de progreso. Carrera 2 sigue ABIERTA.


### CAREER 2 — provisión de CPython administrado sin Python del sistema (2026-12-03)

- Corregidos los tres bootstrap: Linux, macOS y Windows instalan primero el binario independiente de uv ya fijado por SHA-256; después provisionan CPython 3.12.16 con `uv python install --managed-python` en un directorio privado dentro de `PREFIX` y crean el venv con `uv venv --python 3.12.16 --managed-python`.
- Linux/macOS ya no llaman a `python3` para migrar la configuración: usan el intérprete del venv. Windows tampoco invoca Python del sistema. La provisión de claves y configuración posterior usa el runtime administrado.
- Esto resuelve estáticamente la dependencia de un Python preinstalado en esos tres scripts, pero **no** equivale a incluir Python dentro de un MSI/EXE/PKG: el runtime se descarga durante la instalación mediante uv. Tampoco demuestra aún todas las arquitecturas (Linux helper uv: x86_64; macOS: arm64/x86_64; Windows: x86_64), ni aceptación en máquinas limpias.
- Sigue pendiente el lockfile versionado: los instaladores continúan ejecutando `uv lock` en el equipo cliente. También siguen pendientes los instaladores nativos y servicios por OS, pruebas de instalación/upgrade/rollback/uninstall y validación del runtime descargado.
- Commits de código: Linux `528c606b`, `940acba9`; macOS `78d2ed79`, `eb3dfaba`; Windows `b564f2cf`.
- No se ejecutaron scripts, descargas, builds, PowerShell, tests ni instalaciones. Revisión estática únicamente; sin incremento de progreso. Carrera 2 permanece ABIERTA.


### CAREER 2 — corregir ejecución del intérprete en rutas con espacios (2026-12-03)

- Revisión posterior a integrar CPython administrado detectó que el bloque Python embebido de configuración en Linux/macOS invocaba `$VENV/bin/python` sin comillas. El `PREFIX` predeterminado de macOS contiene `Application Support`, por lo que el shell dividía la ruta y abortaba antes de migrar `service.json`.
- Corregido en ambos instaladores: el ejecutable del venv se invoca como `"$VENV/bin/python"`, preservando prefijos con espacios.
- Commits: Linux `5ec82ba02a16f749b9b4af81c05297585d07f482`; macOS `54cc517afb0aa3c07fd4d11ce7d546efb9695298`.
- Revisión estática únicamente; no se ejecutaron shellcheck ni instaladores en rutas con espacios. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — quitar Python del sistema del flujo de instalación .deb verificado (2026-12-03)

- Auditoría de `install_verified_deb.sh` encontró que, antes de instalar el paquete que incluye su propio CPython, invocaba `python3` para calcular rutas y copiar el artefacto a staging. Además, `verify_installer.sh` usaba `python3` para calcular la ruta relativa del artefacto. Esto contradice el objetivo de instalar en un equipo sin Python del sistema.
- Corregido: el flujo `.deb` usa `realpath`, Bash, `cp`, `sha256sum`, `dpkg-deb` y Cosign; preserva la ruta relativa del paquete dentro del directorio del manifiesto, copia paquete/manifiesto/firma a staging privado y verifica/instala exactamente el paquete staged. La firma Cosign se verifica sobre los bytes staged antes de `dpkg`.
- El verificador conserva la rama Python para validar archivos `.whl`; esa rama no se usa en la instalación `.deb`. No se afirma que todos los tipos de artefacto puedan verificarse sin Python.
- Commits: `scripts/install/install_verified_deb.sh` `97654e21a18955070ec2f343f413c6c8fcc9f7ab` y `16741ae90e3d8014ea12fdeb222206071e5b6afc`; `scripts/release/verify_installer.sh` `9245ce5795d0148fc9822cc1125cfc3b97b89363`.
- No se ejecutaron scripts, Cosign, dpkg, instalaciones ni pruebas de carrera de archivos. Revisión estática únicamente; sin incremento de progreso. Carrera 2 sigue ABIERTA.


### CAREER 2 — serialización segura de servicios nativos por OS (2026-12-03)

- Auditoría estática de `core/service/os_service.py` encontró interpolación directa de argumentos y rutas dentro del XML plist de launchd: valores con `&`, `<` o `>` podían generar plist inválido y contenido controlado podía alterar el documento. También detectó que el generador de comandos Windows usaba `shlex.quote` (reglas POSIX) para una línea de comandos de Windows y aceptaba nombres de servicio sin validar.
- Corregido: el plist ahora se serializa con `plistlib`, valida etiqueta, argumentos, rutas absolutas y caracteres permitidos por XML 1.0; los comandos Windows validan el nombre y la ruta absoluta, y usan `subprocess.list2cmdline` para quoting de Windows.
- Commits: plist macOS `03ba8663335527da56234d9c77cff3ed71cec306`; quoting Windows `1cd2362b84da63d4ea12ed5e354b1f37d661e2fa`.
- Esto solo corrige renderizadores. No crea ni registra launchd/Windows Service; siguen pendientes instaladores y ciclo de vida nativo. No se ejecutaron tests ni se generaron/registraron servicios. Sin incremento de progreso; Carrera 2 permanece ABIERTA.


### CAREER 2 — instalación de definición launchd por usuario en macOS (2026-12-03)

- Se añadió `scripts/service/install_launchd_user.py`: genera un plist serializado por `plistlib`, comprueba el ejecutable/configuración administrados, rechaza symlinks y evita sobrescribir un plist existente que no pueda atribuir a esta instalación. Escribe con temporal exclusivo, permisos 0600, fsync y reemplazo atómico.
- `scripts/install/macos.sh` ahora instala la definición en `~/Library/LaunchAgents` después de preparar el runtime/config, pero no la carga antes de activar la licencia. Muestra el comando `launchctl bootstrap` para ejecutarlo tras la activación.
- Commits: helper `8e202a77cdcefbda80bf423a02f86a10b1447f6c`; integración `0aeb6cdad552783e68be87f6e5ccbf7f782f27b2`; symlink hardening `43575f07518555cb063f545deddfff7c077166a0`; instrucción de carga `510c3d6f949dbacc00791e11cb45914bf565f029`; validación de ownership `99d5d42aedf3587c0acaa67240303114285ac8c1`.
- Limitaciones: no se ejecutó en macOS ni se validó `launchctl`; no hay todavía desinstalador launchd dedicado ni verificación health/rollback del servicio macOS. Windows continúa sin un ejecutable que implemente el protocolo SCM: `sc.exe create` sobre el CLI actual no basta para convertirlo en servicio nativo, así que no se conectó ese generador al instalador ni se afirma que exista Windows Service.
- No tests, builds, instalaciones, servicios ni PowerShell ejecutados. Sin incremento de progreso; Carrera 2 permanece ABIERTA.


### CAREER 2 — desinstalación separada de LaunchAgent macOS (2026-12-03)

- Se añadió `scripts/service/uninstall_launchd_user.py`. Antes de descargar/eliminar la definición, valida el Label y que `ProgramArguments[0]` corresponda exactamente al ejecutable de la instalación indicada. Si el job está cargado, solicita `launchctl bootout`; si launchd no confirma la descarga, conserva el plist y todos los datos.
- El script elimina únicamente el plist de usuario. Runtime, configuración, licencia, logs y bases de datos permanecen intactos. El instalador macOS imprime el comando para retirar el agente posteriormente.
- Commits: uninstaller `5102c40dbe7eeee5771570190964bd235874327d`; instrucción de uso `2e9fb55d19e558576255595cc3d155041817f5a4`.
- Limitación: revisión estática solamente; no se ejecutó `launchctl`, ni se validaron escenarios de concurrencia, permisos/ACL, logout/login o reinstalación. La eliminación del plist aún requiere validación adversarial de carreras de filesystem antes de considerarse resistente a manipulación local.
- Windows Service continúa bloqueado por ausencia de un host que implemente SCM; el generador `sc.exe` no es suficiente. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — endurecer desinstalación del LaunchAgent macOS (2026-12-03)

- El uninstaller ahora abre `~/Library/LaunchAgents` como descriptor de directorio sin seguir symlinks, abre el plist con `O_NOFOLLOW`, valida que sea archivo regular y comprueba dispositivo/inodo antes de eliminarlo mediante `dir_fd`. Sin cambios si no puede verificar el propietario.
- Esto reduce el riesgo de sustitución por symlink y evita resolver el plist por una ruta reabierta; no elimina todas las carreras entre la última comprobación y `unlinkat`, ni sustituye pruebas adversariales en macOS.
- Commit de código: `82cd3fe940e9a312af085f5f909a5436350ef6e1`.
- No se ejecutó el script ni `launchctl`; revisión estática únicamente. Sin incremento de progreso. Carrera 2 permanece ABIERTA.


### CAREER 2 — fail-closed ante errores ambiguos de launchctl (2026-12-03)

- Auditoría del uninstaller macOS detectó que cualquier error de `launchctl print` se interpretaba como “servicio no cargado”, pudiendo retirar el plist sin demostrar que el agente estuviera detenido.
- Corregido: solo se acepta la respuesta explícita de servicio inexistente. Errores de permisos, IPC, dominio u otros diagnósticos ambiguos detienen la desinstalación y conservan plist y datos.
- Commit: `d159031c519aa286ec3fab0174e6726137424a14`.
- No se ejecutó `launchctl` ni se probaron mensajes reales de distintas versiones de macOS; el reconocimiento del diagnóstico requiere validación en equipos soportados. Sin incremento de progreso; Carrera 2 permanece ABIERTA.


### CAREER 2 — corrección del análisis de diagnóstico launchctl (2026-12-03)

- Revisión estática detectó que el separador entre stdout y stderr se había escrito como texto literal `\\n`, por lo que el clasificador podía no reconocer un mensaje real de servicio inexistente si aparecía separado por líneas.
- Corregido para usar un salto de línea real antes de clasificar el diagnóstico. Esto no demuestra compatibilidad con todas las versiones de macOS; sigue pendiente la validación real de los mensajes de `launchctl`.
- Commit: `f778c10d219f85267e0edf684c5ec85a27c585ad`.
- Sin pruebas ni ejecución de servicios. Sin incremento de progreso; Carrera 2 sigue ABIERTA.


### CAREER 2 — Windows SCM host baseline (2026-12-03)

- Añadido `core/service/windows_service.py`: host nativo basado en Windows Service Control Manager mediante Win32 API; informa START_PENDING/RUNNING/STOP_PENDING/STOPPED, inicia el servicio existente como proceso hijo, exige health loopback antes de RUNNING y ejecuta parada acotada.
- `scripts/install/windows.ps1` registra `AxyronCore` en modo manual, bajo la cuenta integrada LocalService; concede a esa cuenta lectura/ejecución sobre el prefijo. No se inicia hasta que el operador active una licencia válida.
- Documentado el límite: el bootstrap todavía no es MSI/EXE; faltan firma Authenticode, runtime/paquete autónomo, manifiesto Guardian Windows, acciones de recuperación SCM, upgrade/rollback/uninstall y aceptación en Windows 11.
- **Riesgo abierto:** la implementación Win32/ctypes y la identidad/ACL aún no se han ejecutado en Windows; el servicio no debe considerarse aceptado para producción.
- Archivos: `core/service/windows_service.py`, `scripts/install/windows.ps1`, `docs/RELEASE.md`, `docs/INSTALL_MATRIX.md`.
- **No ejecutado:** tests, PowerShell, builds, instaladores, SCM, servicios ni Actions. Revisión estática únicamente.
- **Progreso: sin cambios.** Carrera 2 permanece ABIERTA.


### CAREER 2 — integración estática de Integrity Guardian en Windows (2026-12-04)

- Añadido scripts/release/build_windows_integrity.ps1: genera el manifiesto Ed25519 sobre Lib/site-packages del staging Windows usando AXYRON_RELEASE_MANIFEST_PRIVATE_KEY solo en el entorno de release; entrega la clave pública en un directorio separado para distribución autenticada.
- Añadidos scripts/install/provision_integrity_manifest.py y scripts/install/provision_integrity_public_key.py: validan estructura/tipo/tamaño, rechazan symlinks/reparse points visibles en la cadena de rutas y realizan provisión mediante temporal + reemplazo atómico.
- scripts/install/windows.ps1 activa Guardian solo cuando están presentes el manifiesto de release y AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE; si falta uno de los dos, falla cerrado. Si ambos faltan, conserva el bootstrap heredado sin Guardian y no debe considerarse protegido. Escribe integrity_manifest_path, integrity_public_key_path e integrity_installation_root en service.json, con root venv/Lib/site-packages.
- Corregido scripts/release/build_integrity_manifest.py: ordena los archivos antes de firmar para coincidir con el orden canónico usado por el verificador. El defecto podía invalidar firmas al incluir directorios en orden no alfabético, también en el builder Debian.
- Límites: solo cubre core/, security/, integrations/; no cubre Python, dependencias de terceros, bootstrap, servicio nativo ni MSI/EXE. La clave pública debe llegar por canal autenticado independiente. El manejo Windows de reparse points mejoró: Guardian inspecciona junctions/reparse points visibles y usa CreateFileW con FILE_FLAG_OPEN_REPARSE_POINT para el componente final. Sigue pendiente eliminar/validar la carrera TOCTOU en componentes de directorio; no equivale al recorrido POSIX por dirfd. Firma Authenticode, aceptación Windows 11 y pruebas reales siguen pendientes.
- Archivos: scripts/release/build_windows_integrity.ps1, scripts/install/provision_integrity_manifest.py, scripts/install/provision_integrity_public_key.py, scripts/install/windows.ps1, scripts/release/build_integrity_manifest.py, docs/RELEASE.md.
- No ejecutado: tests, PowerShell, generador, instalador, builds, servicios, Windows SCM ni Actions. Revisión estática únicamente.
- Progreso: sin cambios. Carrera 2 permanece ABIERTA.


### CAREER 2 — lectura nativa Windows sin seguir reparse points finales (2026-12-04)

- core/integrity/guardian.py detecta symlinks, junctions y atributos FILE_ATTRIBUTE_REPARSE_POINT en las rutas visibles. En Windows abre manifiesto, trust anchor y archivos críticos con CreateFileW + FILE_FLAG_OPEN_REPARSE_POINT y rechaza el descriptor si el objeto final es reparse o no es un archivo regular.
- Se mantiene explícito el límite: la comprobación de directorios intermedios es path-based y puede sufrir una carrera de sustitución entre inspección y apertura. No se declara equivalente a POSIX dir_fd/O_NOFOLLOW ni resistente a toda TOCTOU.
- scripts/release/build_integrity_manifest.py también rechaza junctions/reparse points visibles en el árbol de staging Windows.
- No se ejecutó Windows, PowerShell ni pruebas. Revisión estática únicamente; Carrera 2 sigue ABIERTA.


### CAREER 2 — base de empaquetado MSI Windows y firma Authenticode (2026-12-04)

- Añadido scripts/release/windows-product.wxs (WiX v4): MSI per-machine x64, instalación bajo ProgramData/Axyron-Core, registro SCM de AxyronCore como LocalService y demand-start; no arranca automáticamente antes de activar licencia.
- Añadido scripts/release/build_windows_msi.ps1: exige payload preensamblado con Python administrado, servicio/configuración, manifiesto Guardian, clave pública Guardian y keyring público de licencias. Rechaza configuración que no apunte al layout fijo, requiere certificado Authenticode del almacén LocalMachine, firma SHA-256 con timestamp y verifica firma + thumbprint.
- Añadido scripts/release/verify_windows_msi.ps1 para verificar nativamente Authenticode, identidad del firmante y ProductVersion.
- El flujo de MSI es distinto del bootstrap windows.ps1, que sigue instalando desde checkout/venv y no se ha sustituido.
- Límites: no existe todavía un builder que produzca automáticamente el payload completo reproducible; WiX no se ha ejecutado; no hay aceptación de ACL LocalService, instalación limpia, upgrade, rollback, uninstall, servicio, licencia ni Guardian en Windows 11. Cosign y SHA256SUMS siguen siendo gates posteriores.
- Archivos: scripts/release/windows-product.wxs, scripts/release/build_windows_msi.ps1, scripts/release/verify_windows_msi.ps1, docs/RELEASE.md.
- No ejecutado: WiX, PowerShell, SignTool, MSI, tests, servicio, builds ni Actions. Revisión estática únicamente.
- Progreso sin cambios. Carrera 2 permanece ABIERTA.


ACL MSI (revisión estática adicional, 2026-12-04): el producto WiX incluye permisos explícitos para LocalService: lectura/ejecución en el directorio de instalación y control total limitado al directorio state; no se otorga escritura al árbol de programa. Se añade la extensión WixToolset.Util.wixext al comando de compilación. Las ACL efectivas y su herencia todavía deben comprobarse en Windows 11 con instalación y servicio reales.


### CAREER 2 — constructor del payload Windows protegido (2026-12-04)

- Añadido scripts/release/build_windows_payload.ps1: ensambla desde un venv Windows ya preparado, configuración restringida, manifiesto Guardian firmado, trust anchor y keyring público de licencias.
- Rechaza reparse points visibles en el árbol del venv; valida versión/estructura del manifiesto; comprueba las claves de configuración permitidas y no acepta campos secretos/no soportados.
- Antes de empaquetar, ejecuta el intérprete del venv staged para verificar Ed25519 y todos los hashes Guardian contra el Lib/site-packages exacto.
- Copia a un directorio temporal nuevo y publica mediante rename; genera release-payload.json con hashes SHA-256 del manifiesto, trust anchor y keyring.
- build_windows_msi.ps1 ahora exige ese registro, comprueba versión/arquitectura/hashes y vuelve a verificar la firma Guardian y los archivos del payload antes de WiX.
- Límite: el venv debe llegar ya provisionado por un proceso release reproducible; este builder no resuelve ni descarga dependencias. No se ejecutó PowerShell ni Python staged. Aceptación Windows 11, WiX, firma, instalación y ciclo de vida siguen pendientes.
- Progreso sin cambios. Carrera 2 permanece ABIERTA.


**Ajuste de aislamiento de estado Windows (2026-12-04):** el payload elimina rutas de bases de datos/outbox explícitas del template; el SCM host fija AXYRON_CORE_STATE_DIR a ProgramData/Axyron-Core/state, donde se ubican los almacenes predeterminados. El MSI builder rechaza campos de configuración no permitidos, exige loopback/puerto tipado/licencia obligatoria y compara los paths con CommonAppDataFolder. Se endureció también la inspección de componentes de ruta para no aceptar reparse points en los inputs de payload/MSI. Revisión estática; no validado en Windows.


**ACL de configuración MSI Windows (2026-12-04):** `windows-product.wxs` añade permisos explícitos para `ProgramData/Axyron-Core/config`: LocalService solo lectura/ejecución; SYSTEM y BUILTIN\\Administrators control total heredable. El servicio no debe modificar `service.json` durante la operación. Esto no impide cambios por administradores locales ni sustituye la verificación de ACL efectivas. Pendiente compilar WiX e inspeccionar ACL/instalación en Windows 11. Commit: `eaac7d466006eee1282cb1fe06805d172cbbeb4e`. Sin tests/builds/instalación/Actions; progreso sin cambios.


**Corrección de ACL WiX (2026-12-04):** la revisión del XML detectó que el componente `ConfigDirectoryPermissions` había quedado con barras invertidas duplicadas en los nombres de cuenta y en la ruta del registro. Se corrigieron a la forma literal de Windows (`NT AUTHORITY\LOCAL SERVICE`, `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators` y `Software\Axyron Atomic\Axyron-Core`). El error se detectó por inspección estática; la compilación WiX sigue pendiente. Commit correctivo: `562815c13366ec130ff1401808ef27447202b920`. Sin ejecución ni aumento de progreso.



### CAREER 2 — lectura segura de service.json en Windows SCM (2026-12-04)

- `core/service/windows_service.py` ya no valida el archivo con `stat()` y luego lo vuelve a abrir por ruta con `read_text()`. Ahora abre un único handle mediante `CreateFileW` con `FILE_FLAG_OPEN_REPARSE_POINT`, transfiere el handle a un descriptor CRT y valida tipo regular, atributo reparse y límite de 64 KiB mediante `fstat()` antes de leer un máximo de 64 KiB + 1 byte.
- Inspecciona los directorios padres visibles y rechaza symlinks, reparse points y componentes que no sean directorios. El JSON debe ser un objeto.
- Límite residual: los padres siguen inspeccionándose por ruta; una sustitución concurrente de directorio no queda eliminada por completo. La ACL MSI de config (LocalService lectura/ejecución) reduce la superficie, pero no protege frente a administradores locales ni sustituye la validación Windows real.
- Commit de código: `c52b9e990a18d536d00e9efda506d0b16cd96e9e`.
- No se ejecutó Windows, SCM, PowerShell, tests, builds ni Actions. Revisión estática únicamente; Carrera 2 sigue ABIERTA y el progreso no cambia.


### CAREER 2 — exigir Guardian en el bootstrap macOS (2026-12-04)

- scripts/install/macos.sh ya no deja el runtime macOS configurado únicamente con licencia: exige un manifiesto Guardian firmado para el payload y una clave pública Ed25519 recibida por canal autenticado independiente.
- Provisiona ambos artefactos en el directorio trust y escribe integrity_manifest_path, integrity_public_key_path e integrity_installation_root en service.json, apuntando a venv/lib/python3.12/site-packages. Si falta cualquiera de los dos artefactos, el instalador aborta.
- Límite importante: el script todavía crea el entorno con uv lock/uv sync en el cliente. El proceso de release debe generar el manifiesto para el site-packages exacto que se instalará; sin payload macOS preconstruido y reproducible no se puede garantizar que los hashes coincidan. No se declara el instalador macOS terminado.
- No se ejecutaron scripts, Python, uv, builds, instaladores, servicios ni tests. Revisión estática; progreso sin cambios.
- Commit: fc4058f4b695c099dcb1538260c7fc6964550a23.


### CAREER 2 — preflight de confianza antes de provisionar macOS (2026-12-04)

- `scripts/install/macos.sh` valida ahora la presencia y el tipo de archivo de los dos artefactos Guardian (manifiesto y clave pública independiente) antes de crear directorios, descargar uv/Python o modificar el entorno.
- Si falta un artefacto o es un symlink, el instalador termina inmediatamente y evita dejar un runtime parcialmente provisionado por un error de configuración de confianza.
- Esto no resuelve el bloqueo de fondo: el cliente todavía ejecuta `uv lock`/`uv sync`; falta payload macOS reproducible, lockfile revisado, empaquetado .pkg, Developer ID/notarización y aceptación nativa.
- No se ejecutaron scripts, uv, builds, instaladores, launchctl ni tests. Revisión estática del cambio únicamente.
- Commit de código: `eb2688dcc4de4accc24077974c62b1ff68350730`. Progreso sin cambios; Carrera 2 permanece ABIERTA.


### Carrera 2 — bloqueo de resolución dinámica de dependencias (2026-12-04)

- Los bootstraps Linux, macOS y Windows ya no ejecutan `uv lock` en el equipo cliente. Exigen un `uv.lock` versionado y regular y ejecutan `uv sync --locked`.
- Windows rechaza además un `uv.lock` marcado como reparse point. Linux/macOS rechazan symlink y ausencia.
- **Bloqueo pendiente:** `uv.lock` todavía no existe en `main`; por tanto, los tres bootstraps se detienen deliberadamente antes de crear el entorno. Esto elimina la resolución silenciosa, pero no habilita todavía instalaciones reproducibles. Falta generar/revisar el lockfile en el proceso de release, fijar las dependencias transitivas y hashes para los targets soportados y verificar que el paquete y los tres instaladores consumen exactamente el mismo conjunto.
- No se ejecutaron uv, builds, instaladores, tests ni CI. Cambio estático solamente. Carrera 2 sigue ABIERTA y sin incremento de progreso.


### CAREER 2 — endurecimiento estático del instalador launchd macOS (2026-12-04)

- `scripts/service/install_launchd_user.py` ahora rechaza componentes symlink/no-directorio en el prefijo de instalación, valida que el ejecutable y `service.json` sean archivos regulares no-symlink, y comprueba el árbol `Library/LaunchAgents` y el directorio de logs antes de escribir la definición launchd.
- Se mantiene escritura temporal, permisos `0600`, reemplazo atómico y `fsync` del directorio. La validación de componentes sigue siendo path-based; no elimina todas las carreras TOCTOU frente a un proceso local concurrente. No equivale a una operación completa basada en `openat`/`O_NOFOLLOW` para cada componente.
- Commit de código: `8972ac2246696163027d5f54bc41b6f900e08046`.
- Verificación realizada: lectura posterior del archivo en `main` y comprobación de presencia de las validaciones añadidas. No se ejecutó Python, launchctl, macOS, tests ni instalador. No hay aceptación nativa ni incremento de progreso; Carrera 2 permanece ABIERTA.


### CAREER 2 — endurecimiento del desinstalador launchd macOS (2026-12-04)

- `scripts/service/uninstall_launchd_user.py` ahora valida cada componente del prefijo de instalación y de `Library/LaunchAgents` con `lstat`, rechazando symlinks y componentes que no sean directorios antes de identificar o retirar el plist.
- Mantiene apertura del plist con `O_NOFOLLOW`, comprobación del descriptor regular, atribución por `Label` y ejecutable esperado, descarga previa del job y comprobación de inode/dispositivo antes de `unlinkat`.
- La validación de componentes de ruta sigue siendo path-based y no elimina todas las carreras TOCTOU en ancestros. La interpretación del mensaje de `launchctl` para detectar ausencia también depende del texto devuelto por el OS; cualquier respuesta no reconocida conserva el plist.
- Commit: `e57325516197e7749f3821c75a2005d8ecdcbea4`.
- Verificación: archivo releído desde `main` tras el commit. No se ejecutó launchctl, macOS, Python, tests ni uninstall. Sin aceptación operacional ni aumento de progreso; Carrera 2 sigue ABIERTA.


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

- `core/service/systemd.py` ya no crea el directorio de la unidad ni reemplaza el archivo mediante rutas temporales basadas en nombres absolutos. Recorre el directorio padre desde `/` usando descriptores `O_DIRECTORY | O_NOFOLLOW`; crea componentes ausentes relativos al descriptor y rechaza componentes que sean symlinks o no-directorios.
- El archivo temporal se crea con `O_EXCL | O_NOFOLLOW` y modo `0600`; la escritura, `os.replace` y `fsync` del directorio se realizan relativos al descriptor del directorio verificado. Esto reduce la sustitución concurrente de ancestros durante la escritura en Linux/POSIX.
- No valida ownership ni permisos de seguridad de directorios preexistentes; los directorios existentes pueden ser legítimos del usuario o estar compartidos. La validación de `service.json` y de la clave pública de licencias sigue pendiente de lectura segura por descriptor en el instalador.
- **No ejecutado:** Python, pruebas, systemd, instalador, shellcheck ni servicios. Revisión estática/relectura GitHub únicamente. Sin incremento de progreso; Carrera 2 permanece ABIERTA.


### V1 Linux — lectura endurecida de configuración local (2026-12-04)

- `core/service/config.py` ya no carga `service.json` mediante `Path.read_text()`. Abre el archivo con `os.open`, añade `O_NOFOLLOW` en POSIX, comprueba con `fstat` que sea regular y limita la lectura a 64 KiB antes de decodificar UTF-8 y analizar JSON.
- Esto bloquea el symlink final y archivos especiales/oversized en Linux/POSIX. **Límite:** no elimina el riesgo de sustitución de componentes ancestros de la ruta; la ruta Windows no tiene aún un equivalente nativo de `CreateFileW` en este cargador compartido.
- No se ejecutaron pruebas ni servicio. Revisión estática y relectura desde `main`; no incrementa progreso ni cierra criterios de aceptación.


### V1 Linux — lectura segura de configuración y keyring de licencias (2026-12-04)

- `core/service/config.py`: lectura de `service.json` por descriptor, `O_NOFOLLOW` en POSIX, `fstat` regular y máximo 64 KiB.
- `core/licensing/keyring.py`: lectura del trust keyring por descriptor, `O_NOFOLLOW` en POSIX, `O_NONBLOCK`, `fstat` regular y máximo 16 KiB; el JSON sigue rechazando IDs duplicados y claves Ed25519 no canónicas.
- Regresiones añadidas: `tests/security/test_local_service_config.py` (symlink POSIX y tamaño) y `tests/licensing/test_keyring.py` (symlink POSIX y ruta no regular).
- **Pruebas ejecutadas en este entorno:** dos harnesses aislados que reproducen literalmente los lectores modificados: 4/4 casos de configuración y 5/5 casos de keyring aprobados; `py_compile` de ambos harnesses aprobado. Esto NO equivale a ejecutar los tests del repositorio.
- **Suite del repositorio no ejecutada:** se intentó clonar `main` para correr pytest, pero el entorno no pudo resolver `github.com` (`Could not resolve host`). No se usó Actions ni infraestructura remota de pago.
- Limitaciones pendientes: protección de componentes ancestros de ruta y lectura equivalente con APIs nativas Windows; integración/instalación real y aceptación Linux siguen pendientes. Sin incremento de progreso; Carrera 2 continúa ABIERTA.

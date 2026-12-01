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

# Carrera 1 — Auditoría de arquitectura y catálogo

> **Este documento es un snapshot histórico y queda sustituido por `docs/ARCHITECTURE_AUDIT.md`.** La matriz individual que sigue en el historial describía el estado anterior del catálogo y no debe usarse para decidir capacidades actuales.

## Estado corregido — 2026-12-01

- 80 agentes declarados.
- 400 skills declarados.
- 70 herramientas declaradas.
- 394 skills con mapeo explícito.
- 6 skills sin herramienta ejecutable, retenidas para revisión de capacidad.
- 10 handlers con rutas locales acotadas de éxito, 10 parciales/heurísticos y 50 con comportamiento no disponible por defecto o condicionado por proveedor/configuración.
- La matriz de runtime es ahora estática y no ejecuta handlers.
- Los resultados `unavailable`, `partial`, `planned`, `blocked` y `error` se propagan y no pueden marcar una tarea como exitosa.

## Correcciones de la Carrera 1

1. Eliminadas asignaciones engañosas para las seis skills sin implementación real.
2. Corregida la clasificación de riesgo de las 70 herramientas.
3. Corregida la propagación de estado entre handler, agente y orquestador.
4. Eliminada la ejecución directa de handlers desde la matriz de inventario.
5. Actualizados tests obsoletos que afirmaban 68 herramientas o ejecutaban `CatalogRuntime` sin autorización.
6. Reconciliado el roadmap: 119/199 items marcados como baseline implementado y 80 abiertos; producción sigue sin porcentaje de cierre.

Consulta `docs/ARCHITECTURE_AUDIT.md` para el inventario actual, los hallazgos completos, los límites reales de cada grupo de herramientas y los criterios de aceptación pendientes.

No se ejecutaron pruebas durante esta auditoría. Este documento no certifica ejecución operativa ni producción.

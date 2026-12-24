# Axyron Cyber Core

Axyron Cyber Core es el motor y plano de control de ciberseguridad de Axyron: orquesta agentes especializados, habilidades de seguridad, herramientas controladas, políticas, aprobaciones, auditoría, evidencias y memoria operativa. El panel web permite usar todo desde una interfaz clara en español.

Axyron Cyber Core no es el núcleo genérico de otros proyectos de AXYRON ATOMIC.

## Responsabilidades

- **Axyron Platform**: conecta y gestiona el modelo de IA, expone la inferencia mediante una API segura y es responsable de facturación, suscripciones, almacenamiento de datasets, entrenamiento y ajuste fino.
- **Axyron Cyber Core**: orquesta la ciberseguridad, ejecuta agentes especializados y herramientas con control de permisos, aplica políticas, registra auditoría y evidencias y prepara datasets aprobados.
- **El modelo no autoriza acciones**: Core valida la salida del modelo y comprueba permisos y políticas antes de cada acción.
- **Los datos de entrenamiento no se suben solos**: Core clasifica, sanitiza, verifica procedencia y derechos de uso, etiqueta y obtiene aprobación antes de enviar datasets curados a Platform.

## Qué incluye

- Panel web en español con inicio de sesión, resumen, agentes, herramientas, ejecuciones, aprobaciones, auditoría y dispositivos.
- API HTTP versionada en `/api/v1`, con `/api/v1/health/live` y `/api/v1/health/ready`.
- CLI remoto `axyron` sobre HTTPS con almacenamiento seguro de credenciales, vinculación de dispositivo y renovación de tokens.
- Persistencia en PostgreSQL con migraciones; SQLite solo para desarrollo y pruebas.
- Cola de trabajos durable con control de plan, cuota y reservas atómicas.
- Worker aislado con `bubblewrap` (`bwrap`), workspace privado, límites de recursos y sin acceso de red.
- Almacenamiento privado de artefactos por organización y auditoría append-only.
- Endpoint MCP remoto en `POST /mcp` con autenticación bearer.

> Cyber Core requiere una suscripción de pago activa (Starter o superior). Una cuenta gratuita de AXYRON ATOMIC no concede acceso de ejecución. El worker se niega a arrancar si no puede verificar el aislamiento; `restricted-process` solo se acepta en desarrollo/pruebas explícitos.

## Cómo se usa el panel paso a paso

La guía siguiente aplica a cualquier despliegue de Axyron Cyber Core (Fly.io, Railway o VPS). Si todavía no tienes una instancia, despliega primero con [DESPLIEGUE_FLY_IO.md](DESPLIEGUE_FLY_IO.md).

### 1. Abre el panel e inicia sesión

1. Entra en la URL HTTPS de tu instalación, por ejemplo `https://<tu-app>.fly.dev`.
2. Escribe el **correo electrónico** y la **contraseña** de tu cuenta local.
3. Pulsa **Iniciar sesión**. La sesión queda vinculada a este dispositivo y puedes revocarla cuando quieras.
4. Si tu despliegue usa AXYRON Platform, pega el token temporal en **Continuar con AXYRON**.

La pantalla de inicio solo se muestra si el despliegue tiene un método de inicio de sesión habilitado. Si no aparece ninguno, contacta con el administrador.

### 2. Revisa el resumen

En **Resumen** verás:

- Tu cuenta, rol e identificadores de organización, dispositivo y sesión.
- El plan activo, su periodo y sus límites: ejecuciones al mes, trabajos concurrentes, agentes habilitados, almacenamiento y acceso a herramientas.
- El consumo del periodo con barras de ejecuciones y almacenamiento.
- La tarjeta **Inicia un análisis** con los pasos recomendados y el botón **Nuevo análisis**.

Si no hay suscripción de pago activa, el resumen lo indica y bloquea el inicio de análisis.

### 3. Consulta agentes y herramientas

- **Agentes**: muestra solo los agentes habilitados por tu plan. Pulsa un agente para ver su descripción, dominio, nivel de confianza, herramientas permitidas y tabla de habilidades. Una habilidad **Disponible** puede lanzar análisis de solo lectura. El botón **Crear una ejecución con este agente** abre **Ejecuciones** con ese agente preseleccionado.
- **Herramientas**: lista las herramientas del catálogo con su nivel de riesgo, si se ejecutan en el servidor, si requieren aprobación y si tienen controlador conectado. Solo las de **Solo lectura** se ejecutan en trabajadores; las que **Modifican datos** o son **Externo activo** requieren aprobación.

### 4. Ejecuta un análisis

1. Entra en **Ejecuciones**.
2. En **Nuevo análisis**, elige un **Agente** y una **Habilidad** con análisis disponible.
3. En **Objetivo dentro del proyecto subido**, deja `.` para analizar todo el proyecto o escribe una carpeta concreta dentro del archivo.
4. En **Archivo del proyecto**, sube un `.zip`, `.tar.gz` o `.tgz`.
5. Pulsa **Subir y ejecutar análisis**.

El panel sube el archivo a tu almacenamiento privado, crea la ejecución y la selecciona automáticamente. El **Historial de ejecuciones** muestra el estado: **En cola**, **En ejecución**, **Completado**, **Fallido** o **Cancelado**.

En **Detalle de la ejecución** puedes revisar ID, agente, habilidad, objetivo, intentos, fechas, error si lo hay, eventos y artefactos. Mientras está en curso puedes pulsar **Actualizar** o **Cancelar ejecución**. Al terminar:

- **Descargar** guarda el artefacto.
- **Ver resultado** muestra el JSON del resultado si el artefacto es de tipo resultado.
- **Volver a la ejecución** regresa al detalle.

### 5. Gestiona aprobaciones

1. Abre **Aprobaciones**.
2. Filtra por **Pendientes**, **Aprobadas**, **Rechazadas**, **Expiradas** o **Todas**.
3. En una aprobación pendiente, escribe un motivo de al menos 3 caracteres y pulsa **Aprobar** o **Rechazar**.

Las acciones de alto riesgo necesitan una segunda persona: quien solicita una acción no puede aprobarla.

### 6. Revisa la auditoría

En **Auditoría** (solo propietarios y administradores) se muestra el historial de eventos de la organización con fecha, acción, decisión, recurso, actor y motivo. El registro es append-only y sirve para investigar qué ocurrió y cuándo.

### 7. Gestiona dispositivos y sesiones

En **Dispositivos** y **Sesiones**:

- Revisa desde dónde se ha iniciado tu cuenta y cuál es la sesión actual.
- Pulsa **Revocar** en un dispositivo o sesión que ya no uses.
- Al revocar la sesión actual se cierra tu acceso inmediatamente.

### 8. Cierra sesión

Pulsa **Cerrar sesión** en la barra lateral. El servidor revoca la sesión y vuelve a mostrar el inicio de sesión.

### 9. Uso opcional por CLI o MCP

La CLI remota usa la misma API y permisos que el panel:

```bash
curl -L https://github.com/AxyronAtomic/Axyron-Cyber-Core/releases/latest/download/axyron.pyz -o axyron
python3 axyron login --server https://<tu-dominio>
python3 axyron agents list
python3 axyron run agent.python_engineering_agent \
  --skill skill.python_engineering.type_safety \
  --target ./proyecto --mode analyze --download resultado.json
```

Grupos disponibles: `login`, `logout`, `account`, `usage`, `agents`, `tools`, `run`, `jobs`, `approvals`, `devices`, `sessions`, `config` y `version`.

El endpoint MCP está en `https://<tu-dominio>/mcp`, usa el mismo token bearer y el flujo `initialize` → `notifications/initialized` → `tools/list` → `tools/call`.

## Crear usuarios y planes (modo `self_hosted`)

En despliegues `self_hosted` no hay registro público. El operador crea organizaciones, usuarios y planes con el CLI de administración. En Fly.io se ejecuta dentro de la Machine; consulta los pasos exactos en [DESPLIEGUE_FLY_IO.md](DESPLIEGUE_FLY_IO.md#10-crear-el-primer-propietario-y-plan-de-pago).

Resumen de comandos:

```bash
ADMIN="python -m core.server.admin"

# Crear organización
$ADMIN tenant create --name "Mi organización"

# Crear propietario (pide contraseña de forma interactiva)
$ADMIN user create --tenant <TENANT_ID> --email tu@correo.com \
  --display-name "Tu nombre" --role owner

# Asignar plan de pago y agente concreto
$ADMIN plan set --tenant <TENANT_ID> --plan starter \
  --agent agent.python_engineering_agent \
  --limits-json '{"enabled_agents":60}'

# Ver plan y consumo
$ADMIN plan show --tenant <TENANT_ID>

# Rotar contraseña (revoca sesiones existentes)
$ADMIN user password --tenant <TENANT_ID> --email tu@correo.com
```

Planes disponibles: `starter`, `professional`, `advanced`, `business`, `business_plus` y `enterprise`. No hay plan gratuito de Cyber Core. Los agentes se ordenan alfabéticamente y cada plan limita cuántos se habilitan; si eliges un agente concreto como `agent.python_engineering_agent`, sube `enabled_agents` lo suficiente (por ejemplo 60).

## Despliegue

- **Fly.io (recomendado para empezar)**: guía paso a paso en [DESPLIEGUE_FLY_IO.md](DESPLIEGUE_FLY_IO.md). Usa un único Fly Machine con la imagen todo-en-uno y Fly Managed Postgres.
- **Railway**: instrucciones en [docs/DEPLOYMENT_STEP_BY_STEP.md](docs/DEPLOYMENT_STEP_BY_STEP.md), sección de Railway con la imagen pública de GHCR.
- **VPS con systemd/nginx/PostgreSQL**: guía de referencia en [docs/SERVER_DEPLOYMENT.md](docs/SERVER_DEPLOYMENT.md).

El despliegue todo-en-uno (Fly.io/Railway) ejecuta nginx interno, API y worker en un solo contenedor, guarda artefactos en PostgreSQL (`AXYRON_SERVER_ARTIFACT_BACKEND=database`) y no necesita volumen persistente. Los secretos, TLS y DNS se gestionan en la plataforma o en el host, nunca en Git.

## Desarrollo local

Requiere Python 3.12+.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,server]"
```

Extras: `dev` añade `pytest`; `server` añade el driver de PostgreSQL (`psycopg`). Sin `server`, SQLite sigue funcionando para desarrollo y pruebas.

### Ejecutar el servidor en desarrollo

```bash
# Revisa deploy/server.env.example y define las variables para tu entorno local.
python -m core.server              # API + panel web
python -m core.server.worker       # worker de jobs durable
axyron login --server http://127.0.0.1:8080
```

Para un entorno local mínimo necesitas `AXYRON_SERVER_ENV=development`, `AXYRON_SERVER_AUTH_MODE=self_hosted`, `AXYRON_SERVER_DATABASE_URL=sqlite:///./axyron-dev.db`, `AXYRON_SERVER_SECRET_KEY` (base64url de al menos 32 bytes), `AXYRON_SERVER_PUBLIC_BASE_URL=http://127.0.0.1:8080` y una ruta absoluta en `AXYRON_SERVER_ARTIFACT_ROOT`. En staging/producción se exige PostgreSQL con TLS, `bwrap` y configuración fail-closed.

### Pruebas y verificación

```bash
python -m compileall -q core security integrations tests
python -m unittest -q
python -m core.cli runtime-check
```

- Las pruebas de PostgreSQL (`tests/server/test_postgres.py`) se ejecutan cuando `AXYRON_TEST_POSTGRES_URL` apunta a una base desechable.
- Las pruebas reales de bubblewrap (`tests/server/test_sandbox_bwrap.py`) se ejecutan con `AXYRON_TEST_BWRAP=1` en un host con namespaces de usuario; si el sandbox falla, la ejecución falla.
- `python -m unittest tests.server.test_web -q` verifica el panel, CSP, cookies y assets.

## Seguridad

- Todas las acciones se deniegan hasta validar identidad, capacidad, alcance y política. Las acciones de alto impacto requieren aprobación explícita y la auditoría es append-only por organización.
- Los secretos (clave HMAC, tokens de Platform, claves de firma) se inyectan en tiempo de ejecución y nunca se guardan en Git.
- Los artefactos son privados por organización; en producción se usa PostgreSQL o almacenamiento cifrado con backups protegidos.
- Los trabajadores se ejecutan como usuario sin privilegios dentro de un sandbox `bwrap` atestiguado. Un aislamiento no disponible detiene el worker en lugar de degradarse silenciosamente.
- El panel aplica CSP estricta, cookies `Secure`/`HttpOnly`/`SameSite`, CSRF y cabeceras HSTS/X-Frame-Options.

## Estructura del repositorio

- `core/`: orquestador, runtime de agentes, motor de políticas, identidad, permisos, auditoría, evidencias, protección/ARPS, licencias, cliente de Platform, servicio local/GUI y plataforma servidor (`core/server/`).
- `security/`: SOC, evaluación de vulnerabilidades, descubrimiento de activos, exposición de red y agentes especializados.
- `integrations/`: adaptadores de GitHub, Docker, Kubernetes, Linux, nube, herramientas de seguridad, SIEM y threat intelligence.
- `deploy/`: Dockerfiles, compose de PostgreSQL, configuración nginx, unidades systemd, plantilla de entorno y la variante todo-en-uno.
- `scripts/`: instaladores, servicios y scripts de build/verificación de releases.
- `tests/`: pruebas unitarias, de integración, de servidor y de infraestructura.
- `docs/`: arquitectura, seguridad, operación, licencias, API de Platform y documentación técnica.
- `.github/workflows/`: CI, publicación de la imagen de Railway y verificación de infraestructura.

## Verificación y CI

- `ci.yml` ejecuta la suite completa de Python en Linux, compilación, validación de dependencias, diagnósticos de catálogo, pruebas de migración PostgreSQL y comprobaciones de artefactos de despliegue.
- `infra-verification.yml` se ejecuta bajo demanda (`gh workflow run infra-verification.yml --ref main`) y verifica en runners Linux reales la suite con el extra `server`, PostgreSQL 18, bubblewrap real con atestación, ejecución de jobs bajo `bwrap`, build de contenedor/compose y validación de nginx/unidades systemd.
- Los smoke tests del instalador que descargan una clave pública externa de AXYRON dependen de que ese endpoint esté disponible; un fallo ahí es un bloqueo de infraestructura/configuración, no automáticamente un fallo de código.

## Documentación

- [Despliegue en Fly.io paso a paso](DESPLIEGUE_FLY_IO.md)
- [Arquitectura](docs/ARCHITECTURE.md)
- [Seguridad](docs/SECURITY.md) y [modelo de amenazas](docs/THREAT_MODEL.md)
- [Despliegue en VPS](docs/SERVER_DEPLOYMENT.md) y [guía paso a paso local/VPS/Railway](docs/DEPLOYMENT_STEP_BY_STEP.md)
- [Instalación local](docs/INSTALL.md) y [plataformas soportadas](docs/SUPPORTED_PLATFORMS.md)
- [Protocolo de licencias](docs/LICENSING_PROTOCOL.md), [API de Platform](docs/AXYRON_PLATFORM_API.md) y [capacidades de Platform](docs/PLATFORM_CAPABILITIES.md)
- [Release y firma](docs/RELEASE.md), [runbooks locales](docs/RUNBOOKS.md) y [bootstrap de uv](docs/UV_BOOTSTRAP.md)
- [Aislamiento de procesos](docs/PROCESS_ISOLATION.md) y [bundle de runtime Python](docs/PYTHON_RUNTIME_BUNDLE.md)
- [Casos SOC](docs/SOC_CASE_MANAGEMENT.md), [ingesta/triage](docs/SOC_TRIAGE_INGESTION.md), [priorización](docs/SOC_PRIORITIZATION.md), [correlación](docs/SOC_CROSS_TASK_CORRELATION.md) e [informes de incidentes](docs/SOC_INCIDENT_REPORTING.md)
- [Evidencias](docs/EVIDENCE.md), [almacenamiento de evidencias](docs/EVIDENCE_STORAGE.md), [evidencias de ejecución](docs/EXECUTION_EVIDENCE.md) y [memoria operativa](docs/OPERATIONAL_MEMORY.md)
- [Evaluación de vulnerabilidades](docs/VULNERABILITY_ASSESSMENT.md), [exposición de red](docs/NETWORK_EXPOSURE.md), [confianza MCP](docs/MCP_TRUST.md), [matriz ARPS](docs/ARPS_IMPLEMENTATION_MATRIX.md) y [cloud_manager de Railway](docs/integrations/railway-cloud-manager.md)
- [Contribuir](CONTRIBUTING.md)

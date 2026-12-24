# Despliegue de Cyber Core en Fly.io

Esta guía explica paso a paso cómo desplegar Cyber Core en Fly.io usando un
único **Fly Machine** con la imagen todo-en-uno del proyecto: nginx interno,
API y worker aislado con `bubblewrap`. Los artefactos y el estado se guardan en
**Fly Managed Postgres**; no se monta ningún volumen persistente. La web
pública incluye registro de usuarios y compra de planes con Stripe Checkout.

> No subas a Git contraseñas, cadenas de conexión, tokens ni `fly.toml` con
> secretos. En esta guía los valores sensibles se guardan con `fly secrets`.
> Los marcadores `<...>` debes sustituirlos por tus valores reales.

## 1. Qué se va a crear

| Recurso | Nombre de ejemplo | Función |
| --- | --- | --- |
| App de Fly.io | `axyron-cyber-core` | Panel web, API REST y MCP en `https://<APP>.fly.dev` |
| Fly Machine | 1 instancia `shared-cpu-2x`, 2 GB | Ejecuta nginx, 2 workers de API y 1 worker de jobs |
| Managed Postgres | `axyron-cyber-core-db` | Base de datos, sesiones, cola, auditoría y artefactos |
| Secretos de la app | `AXYRON_SERVER_SECRET_KEY`, `AXYRON_SERVER_DATABASE_URL`, `AXYRON_STRIPE_SECRET_KEY`, `AXYRON_STRIPE_WEBHOOK_SECRET` | Firma de tokens/CSRF, PostgreSQL y Stripe |

El contenedor escucha en el puerto `8080` (`PORT`), que es el `internal_port`
de Fly. Internamente nginx envía el tráfico a la API en `127.0.0.1:8081` y
`127.0.0.1:8082`. El worker no publica puertos y falla cerrado si `bwrap` no
puede atestiguar el aislamiento.

> Fly.io cobra por uso de Machines y Managed Postgres. El plan Developer de
> Managed Postgres tiene coste mensual y límites propios; consulta los precios
> vigentes en Fly.io antes de desplegar. Para un entorno de prueba sirve una
> sola Machine; para producción valora réplicas, backups y presupuesto.

> Si ya tienes Cyber Core funcionando en otro servidor (por ejemplo Railway) y
> vas a migrarlo a Fly.io, sigue además
> [docs/MIGRAR_SERVIDOR.md](docs/MIGRAR_SERVIDOR.md): incluye backup de
> PostgreSQL, restauración, Stripe, DNS, verificación y rollback.

## 2. Requisitos

- Cuenta de Fly.io con método de pago o saldo disponible.
- [flyctl](https://fly.io/docs/flyctl/install/) instalado. En Linux/macOS:

  ```bash
  curl -L https://fly.io/install.sh | sh
  ```

- `curl`, `git` y Python 3.12+ (solo para generar la clave secreta).
- Una copia del repositorio:

  ```bash
  git clone https://github.com/AxyronAtomic/Axyron-Cyber-Core.git
  cd Axyron-Cyber-Core
  ```

## 3. Autenticación y organización

```bash
fly version
fly auth login
fly orgs list
fly platform regions
```

Anota el **slug** de tu organización (`<ORG>`) y una región (`<REGION>`).
Managed Postgres está disponible en regiones concretas; usa la misma región
para la app y para la base de datos (por ejemplo `iad`, `fra`, `lhr`, `nrt`,
`sin` o `sjc`; comprueba la lista con `fly platform regions`).

## 4. Crear la app de Fly.io

Elige un nombre globalmente único. En los ejemplos se usa
`axyron-cyber-core`; si ya existe, cambia `<APP>` por otro nombre.

```bash
fly apps create axyron-cyber-core --org <ORG>
```

No uses `fly launch` con una base de datos automática para este proyecto:
crearemos Managed Postgres de forma explícita y controlaremos el `fly.toml`.

## 5. Crear Fly Managed Postgres

Crea el clúster en la misma región que la app:

```bash
fly mpg plans
fly mpg create \
  --name axyron-cyber-core-db \
  --org <ORG> \
  --region <REGION> \
  --plan Dev-256
```

> Si tu versión de `fly` no reconoce el nombre del plan, ejecuta
> `fly version upgrade` o usa `fly mpg create` de forma interactiva y elige el
> plan Developer. El comando imprime el **ID del clúster** y la cadena de
> conexión; guarda el ID en una variable local:

```bash
export MPG_CLUSTER_ID=<ID_DEL_CLUSTER>
fly mpg list
```

La cadena de conexión de Managed Postgres solo es accesible desde la red
privada de Fly. Cópiala desde la salida de `fly mpg create` o desde el
dashboard del clúster (pestaña **Connection**). Debe tener esta forma:

```text
postgres://usuario:contraseña@host:puerto/fly-db
```

Añade siempre `sslmode=require` porque Cyber Core lo exige en
producción:

```text
postgres://usuario:contraseña@host:puerto/fly-db?sslmode=require
```

Si la URL ya trae parámetros (`?...`), añade `&sslmode=require` en lugar de
`?sslmode=require`. No pegues esta URL en Git, issues o logs compartidos.

## 6. Crear `fly.toml`

Crea `fly.toml` en la raíz del repositorio. Sustituye `<APP>`, `<REGION>` y el
dominio de ejemplo `axyron-cyber-core.fly.dev` por los tuyos:

```toml
app = "axyron-cyber-core"
primary_region = "iad"
kill_signal = "SIGTERM"
kill_timeout = 30

[build]
  # Opción recomendada: usa la imagen pública que publica GitHub Actions.
  image = "ghcr.io/axyronatomic/axyron-core-railway:latest"
  # Opción alternativa para construir desde este repositorio:
  # dockerfile = "deploy/railway/Dockerfile"

[env]
  PORT = "8080"
  AXYRON_SERVER_ENV = "production"
  AXYRON_SERVER_AUTH_MODE = "self_hosted"
  AXYRON_SERVER_PUBLIC_SIGNUP = "1"
  AXYRON_SERVER_BILLING_MODE = "stripe"
  AXYRON_STRIPE_PLANS_JSON = '{"starter":{"price_id":"price_starter_xxx","label":"29 €/mes"},"professional":{"price_id":"price_pro_xxx","label":"99 €/mes"}}'
  AXYRON_SERVER_PUBLIC_BASE_URL = "https://axyron-cyber-core.fly.dev"
  AXYRON_SERVER_BIND_HOST = "127.0.0.1"
  AXYRON_SERVER_PORT = "8081"
  AXYRON_SERVER_TRUSTED_PROXIES = "127.0.0.1"
  AXYRON_SERVER_ALLOWED_ORIGINS = "https://axyron-cyber-core.fly.dev"
  AXYRON_SERVER_COOKIE_SECURE = "1"
  AXYRON_SERVER_ARTIFACT_BACKEND = "database"
  AXYRON_SERVER_ARTIFACT_ROOT = "/var/lib/axyron/artifacts"
  AXYRON_SERVER_ISOLATION_BACKEND = "bwrap"
  AXYRON_SERVER_REQUIRE_NONROOT_WORKER = "1"
  AXYRON_SERVER_DB_POOL_SIZE = "10"
  AXYRON_SERVER_API_WORKERS = "2"
  AXYRON_SERVER_WORKER_MEMORY_MB = "1024"
  AXYRON_SERVER_WORKER_CONCURRENCY = "1"
  AXYRON_SERVER_JOB_LEASE_SECONDS = "120"
  AXYRON_SERVER_JOB_TIMEOUT_SECONDS = "180"
  AXYRON_SERVER_RATE_LIMIT = "300"
  AXYRON_SERVER_AUTH_RATE_LIMIT = "20"
  AXYRON_SERVER_ACCESS_TOKEN_TTL = "900"
  AXYRON_SERVER_REFRESH_TOKEN_TTL = "2592000"

[http_service]
  internal_port = 8080
  force_https = true
  auto_stop_machines = "off"
  auto_start_machines = true
  min_machines_running = 1

  [http_service.concurrency]
    type = "requests"
    soft_limit = 200
    hard_limit = 250

[[http_service.checks]]
  grace_period = "120s"
  interval = "30s"
  method = "GET"
  path = "/api/v1/health/ready"
  timeout = "10s"

[deploy]
  wait_timeout = "10m"

[[vm]]
  size = "shared-cpu-2x"
  memory = "2gb"
```

Notas importantes de esta configuración:

- `auto_stop_machines = "off"` y `min_machines_running = 1` mantienen la
  Machine encendida para que el worker pueda procesar la cola aunque no haya
  tráfico web.
- `AXYRON_SERVER_PUBLIC_SIGNUP=1` activa la web pública con **Crear cuenta**.
- `AXYRON_SERVER_BILLING_MODE=stripe` activa **Elegir plan** y Stripe Checkout.
  `AXYRON_STRIPE_PLANS_JSON` relaciona cada plan con su `price_id` de Stripe y
  la etiqueta visible; solo esos planes se pueden comprar. Sustituye los
  `price_id` de ejemplo por los reales de tu cuenta Stripe (modo test o live).
  Si todavía no vas a cobrar, pon `AXYRON_SERVER_BILLING_MODE = "disabled"` y
  quita la línea `AXYRON_STRIPE_PLANS_JSON`; el registro seguirá disponible y
  el administrador podrá asignar planes con el CLI.
- `AXYRON_SERVER_PORT=8081` debe ser distinto de `PORT=8080`; el puerto `8080`
  es el edge nginx que Fly expone como `internal_port`.
- `AXYRON_SERVER_ARTIFACT_BACKEND=database` evita necesitar volumen persistente:
  los proyectos subidos y los artefactos quedan en PostgreSQL.
- No añadas `[mounts]`; no es necesario para este despliegue.
- Si prefieres construir la imagen desde el código en lugar de usar GHCR,
  comenta la línea `image` y descomenta `dockerfile`. La imagen todo-en-uno ya
  incluye `nginx`, `bubblewrap`, API y worker.
- Si Fly.io no puede descargar la imagen de GHCR por permisos, haz público el
  paquete `ghcr.io/axyronatomic/axyron-core-railway` o usa la opción
  `dockerfile` para construirla desde el repositorio.

## 7. Configurar los secretos

Genera una clave HMAC aleatoria y guárdala como secreto. No la reutilices en
otros entornos y no la escribas en `fly.toml`:

```bash
python3 -c "import base64,secrets;print(base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b'=').decode(), end='')" \
  | fly secrets set AXYRON_SERVER_SECRET_KEY=- -a axyron-cyber-core --stage
```

Guarda también la URL de Managed Postgres con `sslmode=require`. El comando
lee la URL de forma interactiva para que la contraseña no quede en el historial
de shell:

```bash
read -rsp "URL de PostgreSQL (con ?sslmode=require): " DB_URL; echo
printf '%s' "$DB_URL" | fly secrets set AXYRON_SERVER_DATABASE_URL=- -a axyron-cyber-core --stage
unset DB_URL
```

Guarda los secretos de Stripe (si usas `AXYRON_SERVER_BILLING_MODE=stripe`).
Crea primero una cuenta de Stripe, un producto con precio recurrente por plan y
un webhook apuntando a `https://axyron-cyber-core.fly.dev/api/v1/billing/webhook`
con estos eventos:

```text
checkout.session.completed
checkout.session.async_payment_succeeded
checkout.session.async_payment_failed
customer.subscription.created
customer.subscription.updated
customer.subscription.deleted
invoice.paid
invoice.payment_succeeded
invoice.payment_failed
```

Después guarda las claves sin dejarlas en el historial:

```bash
read -rsp "Stripe secret key (sk_test_... o sk_live_...): " STRIPE_KEY; echo
printf '%s' "$STRIPE_KEY" | fly secrets set AXYRON_STRIPE_SECRET_KEY=- -a axyron-cyber-core --stage
unset STRIPE_KEY

read -rsp "Stripe webhook signing secret (whsec_...): " STRIPE_WEBHOOK; echo
printf '%s' "$STRIPE_WEBHOOK" | fly secrets set AXYRON_STRIPE_WEBHOOK_SECRET=- -a axyron-cyber-core --stage
unset STRIPE_WEBHOOK
```

Comprueba que los secretos existen (sin mostrar sus valores):

```bash
fly secrets list -a axyron-cyber-core
```

Deben aparecer `AXYRON_SERVER_SECRET_KEY`, `AXYRON_SERVER_DATABASE_URL`,
`AXYRON_STRIPE_SECRET_KEY` y `AXYRON_STRIPE_WEBHOOK_SECRET` (estos dos últimos
si activaste Stripe).

## 8. Desplegar

```bash
fly deploy -a axyron-cyber-core --ha=false --wait-timeout 10m
```

`--ha=false` crea una sola Machine para este primer despliegue. El contenedor
aplica las migraciones de PostgreSQL al arrancar, espera a que la API esté
lista, arranca nginx y después inicia el worker aislado. El healthcheck de
Fly usa `GET /api/v1/health/ready`.

## 9. Verificar el despliegue

```bash
export APP="https://axyron-cyber-core.fly.dev"

fly status -a axyron-cyber-core
fly logs -a axyron-cyber-core

curl -fsS "$APP/api/v1/health/live"
curl -fsS "$APP/api/v1/health/ready"
curl -fsS "$APP/api/v1/public/info"
curl -fsS "$APP/" -o /dev/null -w 'web=%{http_code}\n'
curl -sSI "$APP/" | grep -Ei 'strict-transport|content-security|x-frame'
```

Resultado esperado:

```text
{"status":"live","version":"..."}
{"status":"ready","reasons":[],"version":"..."}
panel=200
Strict-Transport-Security: max-age=63072000; includeSubDomains
Content-Security-Policy: default-src 'self'; ...
X-Frame-Options: DENY
```

En `fly logs` deben aparecer el arranque del entrypoint, las migraciones, la
API escuchando (`server-listening`) y el worker con aislamiento `bwrap`
(`worker.started` / `isolation=bwrap`). Si el worker no puede atestiguar
`bwrap`, el contenedor se detiene por diseño; **no cambies a
`restricted-process` en producción**. En ese caso revisa la salida de
`fly logs` y despliega en un host/VPS que permita namespaces de usuario.

## 10. Registro de usuarios y planes

Con `AXYRON_SERVER_PUBLIC_SIGNUP=1` cualquier usuario puede entrar en
`https://axyron-cyber-core.fly.dev`, pulsar **Crear cuenta**, registrarse y
elegir un plan. Con Stripe configurado, **Elegir plan** abre Stripe Checkout y
el webhook firmado activa el plan automáticamente.

Flujo de comprobación:

1. Abre `https://axyron-cyber-core.fly.dev` en una ventana privada.
2. Comprueba que aparece la web pública de Cyber Core con los planes.
3. Pulsa **Elegir plan** en un plan comprable o **Crear cuenta**.
4. Rellena organización, nombre, correo y contraseña y crea la cuenta.
5. Si elegiste plan, completa el pago en Stripe Checkout.
6. Al volver, el resumen debe mostrar el plan como **Activo**.

Para probar sin cobrar, usa las claves de prueba de Stripe (`sk_test_...`),
crea precios de prueba y usa la CLI de Stripe para reenviar webhooks:

```bash
stripe listen --forward-to https://axyron-cyber-core.fly.dev/api/v1/billing/webhook
```

### Alta manual con el CLI de administración (alternativa)

Si prefieres crear una cuenta o activar un plan sin registro público ni Stripe,
entra por SSH y usa el CLI de administración:

```bash
fly ssh console -a axyron-cyber-core
```

Dentro de la consola, crea la organización y anota el `tenant_id` que
devuelve:

```bash
/opt/axyron/bin/python -m core.server.admin tenant create --name "Mi organización"
export TENANT_ID=<TENANT_ID_DEVUELTO>
```

Crea el propietario. El comando pide la contraseña de forma interactiva; no la
pases como argumento ni la guardes en el historial:

```bash
/opt/axyron/bin/python -m core.server.admin user create \
  --tenant "$TENANT_ID" \
  --email tu@correo.com \
  --display-name "Tu nombre" \
  --role owner
```

Asigna un plan de pago. No existe plan gratuito. Este ejemplo habilita el
agente de Python y amplía el límite de agentes para que esté incluido:

```bash
/opt/axyron/bin/python -m core.server.admin plan set \
  --tenant "$TENANT_ID" \
  --plan starter \
  --agent agent.python_engineering_agent \
  --limits-json '{"enabled_agents":60}'

/opt/axyron/bin/python -m core.server.admin plan show --tenant "$TENANT_ID"
```

Planes disponibles: `starter`, `professional`, `advanced`, `business`,
`business_plus` y `enterprise`. Para cambiar la contraseña de un usuario:

```bash
/opt/axyron/bin/python -m core.server.admin user password \
  --tenant "$TENANT_ID" --email tu@correo.com
```

Escribe `exit` para cerrar la consola SSH.

## 11. Usar Cyber Core

Abre `https://axyron-cyber-core.fly.dev`, inicia sesión y sigue la guía de uso
del [README](README.md#cómo-se-usa-cyber-core-paso-a-paso). El resumen debe
mostrar el plan activo, el consumo y el acceso a Agentes, Herramientas y
Ejecuciones.

Prueba rápida recomendada:

1. Entra en **Ejecuciones** y pulsa **Nuevo análisis**.
2. Elige un agente y una habilidad disponibles, deja el objetivo `.` y sube un
   `.zip`, `.tar.gz` o `.tgz` pequeño.
3. Pulsa **Subir y ejecutar análisis** y espera a que el estado pase a
   **Completado**.
4. Descarga el artefacto o pulsa **Ver resultado**.
5. Revisa **Auditoría** y **Dispositivos** para confirmar que los eventos y la
   sesión aparecen registrados.

## 12. Actualizaciones y rollback

Cada push a `main` que cambia el código publica una imagen nueva en GHCR
(`ghcr.io/axyronatomic/axyron-core-railway:latest` y `sha-<commit>`). Para
desplegar la última imagen:

```bash
fly deploy -a axyron-cyber-core --ha=false
```

Para volver a una versión concreta publicada por el workflow:

```bash
fly releases -a axyron-cyber-core
fly deploy -a axyron-cyber-core \
  --image ghcr.io/axyronatomic/axyron-core-railway:sha-<COMMIT> \
  --ha=false
```

Si usas la opción `dockerfile` en `fly.toml`, `fly deploy` construye la imagen
en el builder remoto de Fly en lugar de descargarla de GHCR.

## 13. Dominio personalizado (opcional)

```bash
fly certs add panel.tudominio.com -a axyron-cyber-core
```

Crea en tu proveedor DNS los registros que indique Fly y espera a que el
certificado esté emitido. Después actualiza en `fly.toml`:

```toml
AXYRON_SERVER_PUBLIC_BASE_URL = "https://panel.tudominio.com"
AXYRON_SERVER_ALLOWED_ORIGINS = "https://panel.tudominio.com"
```

Y vuelve a desplegar:

```bash
fly deploy -a axyron-cyber-core --ha=false
```

## 14. Backups y mantenimiento

- Managed Postgres incluye backups automáticos según el plan. Revisa la
  retención en el dashboard de Fly.
- Los artefactos privados están dentro de PostgreSQL (`artifact_objects`), así
  que un backup de la base de datos incluye proyectos y resultados.
- Para una copia lógica adicional puedes usar `fly mpg proxy` y `pg_dump`
  desde tu máquina, guardando el volcado cifrado fuera de Fly.
- Rotar `AXYRON_SERVER_SECRET_KEY` invalida las sesiones actuales: los usuarios
  tendrán que iniciar sesión de nuevo.
- `/var/lib/axyron` y `/tmp` son almacenamiento efímero de la Machine; solo
  contienen workspaces temporales del worker.
- Para ver logs en vivo: `fly logs -a axyron-cyber-core`. Para reiniciar:
  `fly apps restart axyron-cyber-core`. Para escalar recursos:
  `fly scale vm shared-cpu-2x --memory 2048 -a axyron-cyber-core`.

## 15. Problemas frecuentes

| Síntoma | Causa probable | Solución |
| --- | --- | --- |
| `AXYRON_SERVER_DATABASE_URL is required` | Falta el secreto de base de datos | `fly secrets list -a <APP>` y vuelve a definir `AXYRON_SERVER_DATABASE_URL` |
| `production PostgreSQL URL must set sslmode=require or stronger` | La URL no incluye `sslmode=require` | Añade `?sslmode=require` o `&sslmode=require` a la URL y actualiza el secreto |
| `health/ready` devuelve 503 `migrations-not-applied` | La API no puede conectar o migrar | Revisa `fly logs`, la URL de MPG, que la app y el clúster estén en la misma organización/región |
| La Machine se reinicia o el healthcheck falla | Falta un secreto, el worker falló o el puerto no coincide | `fly logs -a <APP>`; confirma `PORT=8080`, `AXYRON_SERVER_PORT=8081` y los secretos |
| `worker refused to start: sandbox attestation failed: bwrap: ...` | El runtime no permite namespaces de usuario | No uses `restricted-process`; revisa el runtime/región o despliega en un VPS con `bwrap` verificado |
| `active-paid-subscription-required` (402) | La organización no tiene plan de pago | Completa el pago en Stripe o ejecuta `plan set --tenant <ID> --plan starter` con el admin CLI |
| `agent-not-entitled` (403) | El agente no está incluido o supera `enabled_agents` | Añade `--agent <agent_id>` y sube `--limits-json '{"enabled_agents":...}'` |
| No aparece **Crear cuenta** | Registro público desactivado | Define `AXYRON_SERVER_PUBLIC_SIGNUP=1` y vuelve a desplegar |
| No aparece **Elegir plan** o falla el pago | Falta configuración de Stripe | Revisa `AXYRON_SERVER_BILLING_MODE=stripe`, `AXYRON_STRIPE_SECRET_KEY`, `AXYRON_STRIPE_WEBHOOK_SECRET` y `AXYRON_STRIPE_PLANS_JSON`; revisa `fly logs` |
| El pago se completa pero el plan sigue inactivo | El webhook no llega o la firma falla | Comprueba la URL `/api/v1/billing/webhook`, los eventos suscritos y que `AXYRON_STRIPE_WEBHOOK_SECRET` sea el signing secret de ese endpoint |
| No puedo crear el propietario manualmente | La app no está en `self_hosted` o faltan variables | Confirma `AXYRON_SERVER_AUTH_MODE=self_hosted` y ejecuta el admin CLI dentro de `fly ssh console` |
| `fly deploy` agota el tiempo | La primera migración o el arranque tarda | Usa `--wait-timeout 10m` y revisa `fly logs` |

## 16. Seguridad del despliegue

- No guardes secretos en `fly.toml`, Git, capturas ni logs.
- Mantén `AXYRON_SERVER_AUTH_MODE=self_hosted` (o `platform` si más adelante
  conectas Axyron Platform; consulta
  [docs/CONECTAR_CON_PLATAFORMA.md](docs/CONECTAR_CON_PLATAFORMA.md)); `local`
  no está permitido en producción.
- No guardes `AXYRON_STRIPE_SECRET_KEY` ni `AXYRON_STRIPE_WEBHOOK_SECRET` en
  `fly.toml` ni en Git; usa `fly secrets`.
- No desactives la verificación de firma del webhook ni actives planes desde el
  navegador sin pago confirmado.
- No desactives `AXYRON_SERVER_ISOLATION_BACKEND=bwrap` ni el requisito de
  worker no root.
- No uses volúmenes para almacenar artefactos si sigues el modelo de base de
  datos; si en el futuro montas un volumen, revisa antes el aislamiento del
  worker.
- Usa HTTPS (`https://<APP>.fly.dev` o certificado de Fly) y no publiques
  PostgreSQL directamente a Internet.
- Aplica el principio de mínimo privilegio a los usuarios y planes de la
  organización.

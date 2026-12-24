# Despliegue paso a paso: local/VPS y Railway

Esta guía explica cómo levantar Axyron Cyber Core desde cero, cómo provisionar
la cuenta owner, cómo verificar API/panel/MCP/worker y qué dominio o ruta
corresponde a cada servicio. El despliegue actual de referencia usa tres
nombres DuckDNS; la variante Railway usa un único servicio todo-en-uno.

> No guardes tokens, contraseñas, `deploy/secrets/` ni `/etc/axyron/server.env`
> en Git. Los ejemplos usan marcadores `<...>`.

## 1. Mapa de dominios y rutas

### Dominios actuales (host propio / VPS con nginx)

Los tres nombres apuntan al mismo nginx del host. El nombre decide la función
pública, pero todos entran por el mismo puerto 443 y llegan a la misma API en
`127.0.0.1:8080`:

| Dominio | Función | Rutas principales |
| --- | --- | --- |
| `https://sevyron.duckdns.org` | Panel web y assets estáticos | `/`, `/assets/*` |
| `https://api-sevyron.duckdns.org` | API REST + MCP | `/api/v1/*`, `/mcp` |
| `https://admin-sevyron.duckdns.org` | Reservado para UI de operador | Por ahora proxy al mismo panel/API; la administración real se hace con `python -m core.server.admin` |

Variables relacionadas:

- `AXYRON_SERVER_PUBLIC_BASE_URL=https://api-sevyron.duckdns.org` — se usa para
  construir URLs de descarga y enlaces públicos; debe ser el dominio de API.
- `AXYRON_SERVER_ALLOWED_ORIGINS=https://sevyron.duckdns.org,https://api-sevyron.duckdns.org,https://admin-sevyron.duckdns.org`
  — los tres orígenes HTTPS que pueden llamar a la API desde navegador.
- El panel llama a `/api/v1` en el mismo origen, por eso debe servirse por
  HTTPS y con los headers de seguridad que añade la API/nginx.

### Railway (servicio todo-en-uno)

En Railway hay un solo servicio con un dominio generado
`https://<servicio>.up.railway.app`. La asignación por ruta es:

| URL | Función |
| --- | --- |
| `https://<servicio>.up.railway.app/` | Panel web |
| `https://<servicio>.up.railway.app/api/v1/...` | API REST |
| `https://<servicio>.up.railway.app/mcp` | MCP (streamable HTTP) |

Si más adelante usas un dominio propio (no DuckDNS) en Railway, añade los tres
nombres como Custom Domains del mismo servicio. Railway entrega para cada uno
un registro **CNAME** y un **TXT** de verificación; ambos son obligatorios.
Después actualiza `AXYRON_SERVER_PUBLIC_BASE_URL` al dominio de API y
`AXYRON_SERVER_ALLOWED_ORIGINS` a los tres orígenes.

> **DuckDNS y Railway:** DuckDNS no permite crear los registros CNAME/TXT de
> entrada que Railway exige para verificar un Custom Domain. Para Railway usa
> el dominio `*.up.railway.app` o un dominio propio con DNS que soporte CNAME
> y TXT. No apuntes el actualizador A de DuckDNS a Railway.

---

## 2. Despliegue local / VPS con nginx, DuckDNS y Let's Encrypt

### 2.1 Requisitos

- Linux con Python 3.12+, `python3-venv`, `nginx`, `certbot`, `bubblewrap`,
  `curl`, `openssl` y Docker + Docker Compose (para PostgreSQL).
- IPv4 pública con los puertos TCP **80** y **443** reenviados al host. Un
  hotspot móvil/CGNAT no sirve para recibir tráfico entrante.
- Tres nombres registrados en DuckDNS con el mismo token: `sevyron`,
  `api-sevyron` y `admin-sevyron` (cada uno corresponde a
  `<nombre>.duckdns.org`).

### 2.2 Código e instalación Python

```bash
sudo git clone https://github.com/AxyronAtomic/Axyron-Cyber-Core.git /opt/axyron
sudo chown -R "$USER":"$USER" /opt/axyron
cd /opt/axyron
python3.12 -m venv .venv
.venv/bin/pip install --no-cache-dir ".[server]"
```

Para los tests del repositorio añade también `dev`:

```bash
.venv/bin/pip install --no-cache-dir ".[server,dev]"
```

### 2.3 PostgreSQL local con TLS

```bash
cd /opt/axyron
mkdir -p deploy/secrets
umask 077
openssl rand -hex 32 > deploy/secrets/postgres_password
bash deploy/postgres/generate-certs.sh
docker compose -f deploy/compose.postgres.yaml up -d
docker compose -f deploy/compose.postgres.yaml ps
```

El contenedor publica `127.0.0.1:5433 -> 5432`, con usuario/base `axyron` y
TLS. La contraseña para la URL de conexión es el contenido de
`deploy/secrets/postgres_password`. No la imprimas ni la subas a Git.

### 2.4 Usuario del sistema y directorios

```bash
sudo groupadd --system axyron-core-svc
sudo useradd --system --gid axyron-core-svc --home-dir /var/lib/axyron \
  --shell /usr/sbin/nologin --no-create-home axyron-core-svc
sudo install -d -o axyron-core-svc -g axyron-core-svc -m 0750 /var/lib/axyron
sudo install -d -o axyron-core-svc -g axyron-core-svc -m 0700 /var/lib/axyron/artifacts
sudo install -d -o root -g axyron-core-svc -m 0750 /etc/axyron
sudo install -d -o root -g root -m 0755 /var/www/axyron-acme
sudo install -d -o root -g root -m 0755 /etc/axyron/tls
```

Verifica que `bwrap` funcione en el host **antes** de arrancar el worker:

```bash
bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL \
  --proc /proc --dev /dev --tmpfs /tmp --ro-bind /usr /usr \
  --ro-bind /lib /lib --ro-bind /lib64 /lib64 --ro-bind /bin /bin \
  --ro-bind /etc /etc -- /usr/bin/true && echo sandbox-ok
```

Debe imprimir `sandbox-ok`. En kernels con restricciones de userns, aplica el
ajuste documentado en [SERVER_DEPLOYMENT.md](SERVER_DEPLOYMENT.md) y vuelve a
probar.

### 2.5 `/etc/axyron/server.env`

Genera la clave HMAC una sola vez:

```bash
python3 -c "import base64,secrets;print(base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b'=').decode())"
```

Crea `/etc/axyron/server.env` con este contenido (sustituye los marcadores y
la contraseña de PostgreSQL):

```dotenv
AXYRON_SERVER_ENV=production
AXYRON_SERVER_AUTH_MODE=self_hosted
AXYRON_SERVER_PUBLIC_BASE_URL=https://api-sevyron.duckdns.org
AXYRON_SERVER_BIND_HOST=127.0.0.1
AXYRON_SERVER_PORT=8080
AXYRON_SERVER_TRUSTED_PROXIES=127.0.0.1
AXYRON_SERVER_ALLOWED_ORIGINS=https://sevyron.duckdns.org,https://api-sevyron.duckdns.org,https://admin-sevyron.duckdns.org
AXYRON_SERVER_COOKIE_SECURE=1
AXYRON_SERVER_DATABASE_URL=postgresql://axyron:<DB_PASSWORD>@127.0.0.1:5433/axyron?sslmode=require
AXYRON_SERVER_SECRET_KEY=<SECRETO_BASE64URL_48_BYTES>
AXYRON_SERVER_ARTIFACT_BACKEND=filesystem
AXYRON_SERVER_ARTIFACT_ROOT=/var/lib/axyron/artifacts
AXYRON_SERVER_ISOLATION_BACKEND=bwrap
AXYRON_SERVER_REQUIRE_NONROOT_WORKER=1
AXYRON_SERVER_WORKER_MEMORY_MB=1024
AXYRON_SERVER_WORKER_CONCURRENCY=1
AXYRON_SERVER_JOB_LEASE_SECONDS=120
AXYRON_SERVER_JOB_TIMEOUT_SECONDS=180
AXYRON_SERVER_RATE_LIMIT=300
AXYRON_SERVER_AUTH_RATE_LIMIT=20
AXYRON_SERVER_DB_POOL_SIZE=10
AXYRON_SERVER_API_WORKERS=2
AXYRON_SERVER_ACCESS_TOKEN_TTL=900
AXYRON_SERVER_REFRESH_TOKEN_TTL=2592000
```

Ajusta permisos y recarga systemd:

```bash
sudo chown root:axyron-core-svc /etc/axyron/server.env
sudo chmod 0640 /etc/axyron/server.env
```

En producción el arranque se niega a iniciar si la base no es PostgreSQL con
`sslmode=require` o superior, si el bind no es loopback, si falta HTTPS en la
URL pública o si `AXYRON_SERVER_ISOLATION_BACKEND` no es `bwrap`.

### 2.6 Arrancar API y worker con systemd

```bash
cd /opt/axyron
sudo install -m 0644 deploy/systemd/axyron-api.service /etc/systemd/system/axyron-api.service
sudo install -m 0644 deploy/systemd/axyron-worker.service /etc/systemd/system/axyron-worker.service
sudo systemctl daemon-reload
sudo systemctl enable --now axyron-api axyron-worker
sudo systemctl status axyron-api axyron-worker --no-pager
```

La API aplica las migraciones al arrancar (`0001_init`,
`0002_self_hosted`). Comprueba antes de publicar TLS:

```bash
curl -fsS http://127.0.0.1:8080/api/v1/health/live
curl -fsS http://127.0.0.1:8080/api/v1/health/ready
journalctl -u axyron-api -n 20 --no-pager
journalctl -u axyron-worker -n 20 --no-pager | grep worker.started
```

`health/ready` debe responder `{"status":"ready","reasons":[]...}`. El worker
debe registrar `worker.started` con `isolation=bwrap`. Si el worker sale con
`sandbox attestation failed`, corrige la política de namespaces del host; no
cambies el backend a `restricted-process` en producción.

### 2.7 Primera cuenta owner y plan pago

El modo `self_hosted` no depende de Axyron Platform para crear tenants/usuarios.
Genera una contraseña temporal y pásala por stdin (nunca como argumento):

```bash
cd /opt/axyron
ADMIN="/opt/axyron/.venv/bin/python -m core.server.admin --env-file /etc/axyron/server.env"
TENANT_JSON=$(sudo $ADMIN tenant create --name "Operator")
echo "$TENANT_JSON"
TENANT_ID=$(printf '%s' "$TENANT_JSON" | python3 -c 'import json,sys;print(json.load(sys.stdin)["tenant_id"])')

printf '%s\n' '<PASSWORD_OWNER>' | sudo $ADMIN user create \
  --tenant "$TENANT_ID" --email admin@sevyron.duckdns.org \
  --display-name "Operator" --role owner --password-stdin

sudo $ADMIN plan set --tenant "$TENANT_ID" --plan starter \
  --agent agent.python_engineering_agent \
  --limits-json '{"enabled_agents":60}'

sudo $ADMIN plan show --tenant "$TENANT_ID"
```

Notas:

- `--plan` debe ser un plan pago (`starter`, `professional`, `advanced`,
  `business`, `business_plus` o `enterprise`); no existe plan gratis.
- `agent.python_engineering_agent` ocupa la posición 57 del catálogo
  alfabético; si lo habilitas explícitamente con `--agent`, sube
  `enabled_agents` al menos a 57 (el ejemplo usa 60). Sin `--agent` se
  habilitan los primeros agentes según el límite del plan.
- Para rotar contraseña: `sudo $ADMIN user password --tenant <tenant-id>
  --email <email> --password-stdin` (revoca las sesiones existentes).

### 2.8 DuckDNS: A records y actualizador

1. En `duckdns.org`, con una cuenta/token, registra los nombres `sevyron`,
   `api-sevyron` y `admin-sevyron` (o usa los ya existentes).
2. En el router/NAT, reenvía TCP **80** y **443** a la IPv4 LAN de esta
   máquina.
3. Guarda el token con permisos privados:

```bash
sudo install -d -o root -g root -m 0700 /etc/axyron/duckdns
sudo sh -c 'umask 077; printf "%s\n" "<DUCKDNS_TOKEN>" > /etc/axyron/duckdns/token'
```

4. Instala un actualizador cada 5 minutos (omite la actualización si la ruta
   por defecto sale por una VPN `proton0`, para no publicar la IP del túnel):

```bash
sudo tee /etc/axyron/duckdns/update.sh >/dev/null <<'SH'
#!/bin/sh
set -eu
if ip route show default | grep -q 'dev proton0'; then
  exit 0
fi
TOKEN=$(cat /etc/axyron/duckdns/token)
IP=$(curl -fsS --max-time 10 https://api.ipify.org)
curl -fsS --max-time 15 \
  "https://www.duckdns.org/update?domains=sevyron,api-sevyron,admin-sevyron&token=${TOKEN}&ip=${IP}" >/dev/null
SH
sudo chmod 0700 /etc/axyron/duckdns/update.sh
```

Crea un servicio y timer systemd (por ejemplo
`/etc/systemd/system/axyron-duckdns.service` con
`ExecStart=/etc/axyron/duckdns/update.sh` y un `.timer` con
`OnBootSec=1min`, `OnUnitActiveSec=5min`, `Persistent=true`), luego:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now axyron-duckdns.timer
systemctl list-timers axyron-duckdns.timer --no-pager
```

Desde una red externa (datos móviles de otro operador, no la misma salida)
comprueba que los tres nombres resuelven a tu IPv4 pública:

```bash
dig +short sevyron.duckdns.org
dig +short api-sevyron.duckdns.org
dig +short admin-sevyron.duckdns.org
```

### 2.9 nginx + Let's Encrypt para los tres dominios

Primero valida que nginx sirva el reto HTTP-01 en el puerto 80. Crea una
configuración temporal (sin la sección 443, porque aún no existe certificado):

```bash
sudo tee /etc/nginx/conf.d/axyron.conf >/dev/null <<'EOF'
server {
    listen 80;
    listen [::]:80;
    server_name sevyron.duckdns.org api-sevyron.duckdns.org admin-sevyron.duckdns.org;

    location /.well-known/acme-challenge/ {
        root /var/www/axyron-acme;
        default_type "text/plain";
    }

    location / {
        return 301 https://$host$request_uri;
    }
}
EOF
sudo nginx -t && sudo systemctl reload nginx
```

Emite un único certificado SAN para los tres nombres:

```bash
sudo certbot certonly --webroot -w /var/www/axyron-acme \
  -d sevyron.duckdns.org \
  -d api-sevyron.duckdns.org \
  -d admin-sevyron.duckdns.org \
  --cert-name axyron
```

Ahora instala la configuración TLS completa del repositorio y edita los tres
puntos: `server_name` con los tres nombres, las rutas del certificado a
`/etc/letsencrypt/live/axyron/fullchain.pem` y
`/etc/letsencrypt/live/axyron/privkey.pem`. El archivo
`deploy/nginx/axyron.conf` ya incluye:

- HTTP/2, TLS 1.2/1.3, HSTS y `server_tokens off`;
- reto ACME por `/var/www/axyron-acme` en el puerto 80 y redirección 301 al
  resto;
- límites de tasa para login/refresh y API;
- streaming sin buffering para subida/descarga de artefactos;
- `X-Forwarded-For` sobrescrito (nunca concatenado) porque la API confía solo
  en el proxy loopback.

```bash
sudo cp deploy/nginx/axyron.conf /etc/nginx/conf.d/axyron.conf
sudo sed -i \
  -e 's#/etc/letsencrypt/live/core\.example\.com/#/etc/letsencrypt/live/axyron/#g' \
  -e 's/^\([[:space:]]*server_name\) core\.example\.com;/\1 sevyron.duckdns.org api-sevyron.duckdns.org admin-sevyron.duckdns.org;/' \
  /etc/nginx/conf.d/axyron.conf
sudo nginx -t && sudo systemctl reload nginx
```

Instala un hook de recarga y verifica la renovación:

```bash
sudo install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh >/dev/null <<'SH'
#!/bin/sh
systemctl reload nginx
SH
sudo chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
sudo certbot renew --dry-run
```

Comprobación final local/externa (desde otra red si estás probando NAT):

```bash
curl -fsS https://api-sevyron.duckdns.org/api/v1/health/live
curl -fsS https://api-sevyron.duckdns.org/api/v1/health/ready
curl -fsS https://sevyron.duckdns.org/ -o /dev/null -w 'panel=%{http_code}\n'
curl -sSI https://api-sevyron.duckdns.org/api/v1/health/live \
  | grep -Ei 'strict-transport|content-security|x-frame'
ss -ltnp | grep -E ':80 |:443 '       # solo nginx debe escuchar en público
ss -ltnp | grep -E ':8080|:5433'      # API y PostgreSQL solo loopback
```

Si la máquina está detrás de CGNAT/hotspot, los puertos 80/443 no son
alcanzables desde internet aunque DuckDNS resuelva bien. Para TLS necesitas
una red con IP pública real o un VPS/servicio que exponga los puertos.

### 2.10 CLI independiente y MCP

Cualquier usuario externo puede descargar `axyron.pyz` de GitHub Releases sin
clonar el repositorio:

```bash
curl -fsSL https://github.com/AxyronAtomic/Axyron-Cyber-Core/releases/latest/download/axyron.pyz -o axyron
chmod +x axyron
./axyron login --server https://api-sevyron.duckdns.org
./axyron agents list
./axyron run agent.python_engineering_agent \
  --skill skill.python_engineering.type_safety \
  --target ./proyecto --mode analyze --download resultado.json
```

MCP usa el mismo bearer token de `/api/v1/auth/login` o de la CLI:

- Endpoint: `https://api-sevyron.duckdns.org/mcp`
- Cabeceras: `Content-Type: application/json`, `Accept: application/json`,
  `Authorization: Bearer <access_token>`, y `Mcp-Session-Id: <id>` tras
  `initialize`.
- Secuencia mínima: `initialize` → `notifications/initialized` (202) →
  `tools/list` → `tools/call` (por ejemplo `agents_list` o `jobs_status`).
- El detalle de herramientas y un cliente Python mínimo están en
  [SERVER_DEPLOYMENT.md](SERVER_DEPLOYMENT.md#mcp-connection-guide-axyron-platform).

---

## 3. Despliegue en Railway (servicio todo-en-uno sobre runtime VM)

Esta variante usa un solo servicio Railway con nginx interno, API y worker.
La diferencia clave con la variante inicial es que la imagen se construye y
publica desde GitHub Actions en GHCR
(`ghcr.io/axyronatomic/axyron-core-railway:latest`) y Railway la despliega
como **Docker Image**, sin compilar el Dockerfile dentro de Railway.

El motivo es el sandbox: Railway solo permite `bwrap` (namespaces de usuario)
en el runtime VM de servicios creados directamente desde una imagen y sin
volumen persistente. Los servicios creados desde Git/Dockerfile o con un
volumen montado usan el runtime de contenedor y el worker falla cerrado con
`bwrap: No permissions to create a new namespace`. Por eso:

- **no** se monta volumen persistente en Railway;
- los artefactos privados se guardan en PostgreSQL con
  `AXYRON_SERVER_ARTIFACT_BACKEND=database`;
- `/var/lib/axyron/artifacts` queda solo como directorio efímero de
  workspaces locales del worker.

### 3.1 Archivos que ya están en el repositorio

- `.github/workflows/railway-image.yml`: construye la imagen `linux/amd64` con
  `deploy/railway/Dockerfile` y la publica en GHCR con las etiquetas `latest`
  y `sha-<commit>`.
- `railway.toml`: solo contiene ajustes de ejecución (healthcheck
  `/api/v1/health/ready`, política de reinicio). No se usa para construir la
  imagen en Railway.
- `deploy/railway/Dockerfile`: imagen Python 3.12 con `bubblewrap`, `nginx`,
  API y worker.
- `deploy/railway/entrypoint.py`: prepara el directorio de estado efímero,
  renderiza nginx y supervisa los tres procesos.
- `deploy/railway/nginx.conf.template`: proxy interno con HSTS, límites de
  tasa, streaming de artefactos y `X-Forwarded-Proto: https`.

### 3.2 Publicar la imagen en GHCR

Un push a `main` que modifique `core/**`, `deploy/railway/**`,
`.github/workflows/railway-image.yml`, `pyproject.toml` o los otros paths del
workflow publica una imagen nueva. También se puede lanzar manualmente:

```bash
gh workflow run "Publish Railway image" --repo AxyronAtomic/Axyron-Cyber-Core
gh run list --workflow "Publish Railway image" --repo AxyronAtomic/Axyron-Cyber-Core --limit 3
gh run watch <run-id> --repo AxyronAtomic/Axyron-Cyber-Core --exit-status
```

El paquete GHCR debe ser **público** para que Railway pueda descargarlo en el
plan Trial/Hobby sin credenciales de registro privado. El workflow etiqueta la
imagen con `org.opencontainers.image.source` para vincularla al repositorio.
Si el paquete aparece como `private`, cámbialo una sola vez en GitHub:
`https://github.com/orgs/AxyronAtomic/packages/container/package/axyron-core-railway/settings`
→ **Danger Zone** → **Change visibility** → **Public**.

Comprueba el pull anónimo (sin credenciales):

```bash
TOKEN=$(curl -fsS "https://ghcr.io/token?scope=repository:axyronatomic/axyron-core-railway:pull&service=ghcr.io" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
curl -fsS -o /dev/null -w 'manifest=%{http_code}\n' \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
  https://ghcr.io/v2/axyronatomic/axyron-core-railway/manifests/latest
```

### 3.3 Crear el proyecto y el servicio desde la imagen

```bash
railway login
railway whoami
cd /opt/axyron   # o tu checkout del repo
railway init --name axyron-cyber-core
railway add --database postgres
railway add --service axyron-core \
  --image ghcr.io/axyronatomic/axyron-core-railway:latest
railway status
```

> **Importante:** crea el servicio directamente a partir de la imagen. Si
> conviertes un servicio que venía de Git/Dockerfile con
> `railway service source connect --image ...`, puede conservar el runtime de
> contenedor y seguir fallando al atestar `bwrap`. En ese caso elimina el
> servicio y créalo de nuevo desde la imagen. Tampoco montes
> `railway volume add`: un volumen fuerza el runtime restringido.

Genera el dominio público del servicio (anota el hostname que devuelva):

```bash
railway domain --service axyron-core --port 8080
```

En el servicio Postgres, obtén la URL pública con TLS (no la pegues en Git ni
en logs compartidos). Railway expone `DATABASE_PUBLIC_URL`; añade
`?sslmode=require` si no lo trae:

```text
AXYRON_SERVER_DATABASE_URL=postgresql://...@...rlwy.net:<puerto>/railway?sslmode=require
```

### 3.4 Variables del servicio `axyron-core`

Configura en Railway → servicio `axyron-core` → Variables (o con
`railway variable set --service axyron-core ...`):

```dotenv
AXYRON_SERVER_ENV=production
AXYRON_SERVER_AUTH_MODE=self_hosted
AXYRON_SERVER_PUBLIC_BASE_URL=https://<dominio-railway>
AXYRON_SERVER_BIND_HOST=127.0.0.1
AXYRON_SERVER_PORT=8081
AXYRON_SERVER_TRUSTED_PROXIES=127.0.0.1
AXYRON_SERVER_ALLOWED_ORIGINS=https://<dominio-railway>
AXYRON_SERVER_COOKIE_SECURE=1
AXYRON_SERVER_DATABASE_URL=<DATABASE_PUBLIC_URL_DE_RAILWAY>?sslmode=require
AXYRON_SERVER_SECRET_KEY=<SECRETO_BASE64URL_48_BYTES>
AXYRON_SERVER_ARTIFACT_BACKEND=database
AXYRON_SERVER_ARTIFACT_ROOT=/var/lib/axyron/artifacts
AXYRON_SERVER_ISOLATION_BACKEND=bwrap
AXYRON_SERVER_REQUIRE_NONROOT_WORKER=1
AXYRON_SERVER_WORKER_MEMORY_MB=1024
AXYRON_SERVER_WORKER_CONCURRENCY=1
AXYRON_SERVER_JOB_LEASE_SECONDS=120
AXYRON_SERVER_JOB_TIMEOUT_SECONDS=180
AXYRON_SERVER_RATE_LIMIT=300
AXYRON_SERVER_AUTH_RATE_LIMIT=20
AXYRON_SERVER_DB_POOL_SIZE=10
AXYRON_SERVER_API_WORKERS=2
AXYRON_SERVER_ACCESS_TOKEN_TTL=900
AXYRON_SERVER_REFRESH_TOKEN_TTL=2592000
```

Importante:

- `AXYRON_SERVER_PORT=8081` es el puerto **interno loopback** de la API; no lo
  iguales al `PORT` que Railway inyecta para nginx (por defecto `8080`). Si
  coinciden, el entrypoint falla al arrancar.
- `AXYRON_SERVER_BIND_HOST=127.0.0.1` es obligatorio en producción; nginx es
  el único proceso que escucha en `$PORT`.
- `AXYRON_SERVER_ARTIFACT_BACKEND=database` guarda los objetos en la tabla
  PostgreSQL `artifact_objects` (migración `0003_artifact_objects`). El
  endpoint `/api/v1/health/ready` comprueba que esa tabla responde.
- No pongas `AXYRON_SERVER_DATABASE_URL` con `sslmode=disable`: producción lo
  rechaza.
- No definas `RAILWAY_DOCKERFILE_PATH`: este servicio no compila el Dockerfile
  en Railway.

### 3.5 Despliegue, actualización y verificación

El primer deploy ocurre al crear el servicio desde la imagen. Para desplegar
de nuevo la última imagen publicada:

```bash
railway redeploy --service axyron-core --yes
railway logs --service axyron-core --lines 100
```

Para que cada push a `main` que publique una imagen nueva actualice Railway
automáticamente, activa **Image Auto Updates** en Railway → servicio →
**Settings → Source → Configure Auto Updates** y elige la ventana (por
ejemplo **Anytime**). Railway vigila la etiqueta `:latest` en GHCR y redespliega
cuando cambia el digest. Si prefieres controlar el momento, deja las
auto-actualizaciones desactivadas y ejecuta `railway redeploy` después de cada
workflow.

Espera a que Railway pase el healthcheck y comprueba:

```bash
BASE=https://<dominio-railway>
curl -fsS "$BASE/api/v1/health/live"
curl -fsS "$BASE/api/v1/health/ready"
curl -fsS "$BASE/" -o /dev/null -w 'panel=%{http_code}\n'
curl -sSI "$BASE/api/v1/health/live" \
  | grep -Ei 'strict-transport|content-security|x-frame'
```

En los logs deben aparecer `Booting VM for replica 1`, `server-listening` (con
`auth_mode=self_hosted`) y `worker.started` (con `isolation=bwrap`). Si ves:

```text
worker refused to start: sandbox attestation failed: bwrap: ...
```

significa que el servicio no está corriendo en el runtime VM (por ejemplo,
porque se creó desde Git/Dockerfile o tiene un volumen montado). Revisa que
la fuente sea la imagen pública y que no haya volúmenes adjuntos; si el
servicio viene de un origen Git antiguo, elimínalo y créalo de nuevo desde la
imagen. No cambies a `restricted-process` en producción.

### 3.6 Provisionar owner en Railway

Desde el checkout local con el venv instalado, ejecuta el admin CLI con las
variables del servicio Railway inyectadas por `railway run`:

```bash
cd /opt/axyron
.venv/bin/python -m pip install -e ".[server]"   # si aún no está instalado
railway link --service axyron-core
railway run --service axyron-core -- python -m core.server.admin tenant create --name "Operator"
TENANT_ID=<tenant_id_devuelto>
printf '%s\n' '<PASSWORD_OWNER>' | railway run --service axyron-core -- \
  python -m core.server.admin user create --tenant "$TENANT_ID" \
  --email admin@sevyron.duckdns.org --display-name "Operator" \
  --role owner --password-stdin
railway run --service axyron-core -- python -m core.server.admin plan set \
  --tenant "$TENANT_ID" --plan starter \
  --agent agent.python_engineering_agent \
  --limits-json '{"enabled_agents":60}'
```

`railway run` no debe usarse para imprimir variables con secretos; redirige o
evita `railway variable list --kv` en logs compartidos.

### 3.7 Ejecutar la CLI contra Railway

```bash
python3 axyron.pyz login --server https://<dominio-railway> \
  --email admin@sevyron.duckdns.org --password-stdin
python3 axyron.pyz agents list
python3 axyron.pyz run agent.python_engineering_agent \
  --skill skill.python_engineering.type_safety \
  --target ./proyecto --mode analyze --download resultado.json
```

Para MCP contra Railway usa `https://<dominio-railway>/mcp` con el mismo
bearer token y el flujo `initialize` → `notifications/initialized` →
`tools/list` → `tools/call` descrito en la sección 2.10.

### 3.8 Dominios personalizados en Railway

1. Railway → servicio `axyron-core` → **Settings → Networking → Custom
   Domain** (o `railway domain <dominio> --service axyron-core --port 8080`).
2. Añade cada nombre:
   - `sevyron.<tu-dominio>` (panel)
   - `api-sevyron.<tu-dominio>` (API + MCP)
   - `admin-sevyron.<tu-dominio>` (reservado admin)
3. En tu proveedor DNS crea **los dos registros que muestre Railway** para
   cada nombre: el `CNAME` al hostname de Railway y el `TXT` de verificación.
   Sin ambos, Railway no enruta el dominio o devuelve 404.
4. Espera la verificación y el certificado TLS automático de Railway.
5. Actualiza variables y redeploy:

```dotenv
AXYRON_SERVER_PUBLIC_BASE_URL=https://api-sevyron.<tu-dominio>
AXYRON_SERVER_ALLOWED_ORIGINS=https://sevyron.<tu-dominio>,https://api-sevyron.<tu-dominio>,https://admin-sevyron.<tu-dominio>
```

```bash
railway variable set --service axyron-core \
  AXYRON_SERVER_PUBLIC_BASE_URL=https://api-sevyron.<tu-dominio>
railway variable set --service axyron-core \
  AXYRON_SERVER_ALLOWED_ORIGINS=https://sevyron.<tu-dominio>,https://api-sevyron.<tu-dominio>,https://admin-sevyron.<tu-dominio>
railway redeploy --service axyron-core --yes
```

Recuerda: los dominios `*.duckdns.org` no se pueden verificar como Custom
Domains de Railway porque DuckDNS no ofrece CNAME/TXT de entrada. Para Railway
usa `*.up.railway.app` o un dominio propio.

### 3.9 Persistencia, almacenamiento y respaldo

- Los artefactos privados (proyectos subidos y resultados de jobs) se guardan
  en PostgreSQL, en la tabla `artifact_objects`, porque el servicio Railway no
  monta volumen persistente. Los backups de PostgreSQL incluyen esos objetos.
- `/var/lib/axyron` y `/tmp` son almacenamiento efímero por deployment: solo
  contienen workspaces temporales del worker. Al reiniciar o redesplegar se
  recrean y los jobs en curso pueden recuperarse según el lease del worker.
- PostgreSQL en Railway es un servicio aparte; activa sus backups o programa
  `pg_dump` y guarda copias cifradas fuera del proyecto.
- El `SECRET_KEY` firma access/refresh tokens, CSRF y capacidades de descarga.
  Rotarlo obliga a un re-login planificado.
- En un host/VPS con disco persistente puedes seguir usando
  `AXYRON_SERVER_ARTIFACT_BACKEND=filesystem` (valor por defecto) con
  `AXYRON_SERVER_ARTIFACT_ROOT=/var/lib/axyron/artifacts`.

---

## 4. Verificación rápida (checklist)

```text
[ ] GET /api/v1/health/live  -> 200 {"status":"live"}
[ ] GET /api/v1/health/ready -> 200 {"status":"ready","reasons":[]}
[ ] GET /               -> 200 panel con CSP y HSTS
[ ] GET /api/v1/auth/methods -> self_hosted local=true (en local/VPS)
[ ] worker journal/logs -> worker.started isolation=bwrap
[ ] job real con skill.python_engineering.type_safety -> succeeded
[ ] CLI login + agents list + run + jobs show + usage
[ ] MCP initialize (200 + Mcp-Session-Id) + notifications/initialized (202)
    + tools/list + tools/call
[ ] ss -ltnp: 80/443 solo nginx; 8080/8081/5433 solo loopback
[ ] descarga externa de axyron.pyz desde GitHub Releases
```

## 5. Problemas frecuentes

| Síntoma | Causa probable | Solución |
| --- | --- | --- |
| `active-paid-subscription-required` (402) | Tenant sin plan pago activo | Ejecuta `plan set --tenant <id> --plan starter` con el admin CLI |
| `agent-not-entitled` (403) | El agente no está en `agents` o supera `enabled_agents` | Revisa `plan show`; usa `--agent agent.python_engineering_agent --limits-json '{"enabled_agents":60}'` |
| `health/ready` 503 `migrations-not-applied` | La API no pudo aplicar migraciones | Revisa `journalctl -u axyron-api` y la conexión PostgreSQL con TLS |
| Timeout HTTPS desde internet | CGNAT/hotspot o puertos 80/443 sin port-forward | Cambia a red con IP pública/VPS; verifica con `curl` desde otra red |
| `worker refused to start: sandbox attestation failed` | Kernel/LSM/WebContainer bloquea userns o `/proc` | Ajusta política del host; en Railway no se puede usar `restricted-process` en producción |
| Certbot no valida | DNS A incorrecto o puerto 80 cerrado | Verifica `dig +short` y prueba `curl http://<dominio>/.well-known/acme-challenge/...` desde fuera |
| 502 en Railway | La API aún no arrancó o el entrypoint falló | `railway logs --service axyron-core`; confirma `AXYRON_SERVER_PORT=8081` distinto de `PORT` |

Para la arquitectura de seguridad y el detalle de cada variable, consulta
[SERVER_DEPLOYMENT.md](SERVER_DEPLOYMENT.md) y
[ARCHITECTURE.md](ARCHITECTURE.md). Para Fly.io, consulta
[DESPLIEGUE_FLY_IO.md](../DESPLIEGUE_FLY_IO.md).

# Migrar Cyber Core a otro servidor

Esta guía cubre la migración de una instalación de Cyber Core desde el
servidor actual (por ejemplo Railway) a un destino nuevo (Fly.io, VPS u otro
host). Incluye copia de seguridad, restauración de PostgreSQL, variables,
Stripe, DNS, verificación y rollback.

> Regla de oro: no apagues el servidor antiguo ni cambies el DNS hasta tener
> el nuevo servidor desplegado, restaurado y verificado. Si algo falla, el
> servidor antiguo debe seguir siendo la vía de rollback.

## 1. Qué hay que migrar

En la arquitectura actual de Cyber Core, PostgreSQL contiene **todo el estado
de la aplicación**, incluidos los artefactos cuando se usa
`AXYRON_SERVER_ARTIFACT_BACKEND=database`:

| Dato | Tabla(s) |
| --- | --- |
| Organizaciones y usuarios | `tenants`, `local_users` |
| Sesiones y dispositivos | `sessions`, `devices` |
| Planes manuales | `self_hosted_subscriptions` |
| Suscripciones Stripe y eventos | `billing_subscriptions`, `billing_events` |
| Trabajos, eventos y aprobaciones | `jobs`, `job_events`, `approvals`, `usage_reservations` |
| Artefactos y sus objetos | `artifacts`, `artifact_objects` |
| Auditoría | `audit_events` |
| Esquema aplicado | `schema_migrations` |

Si en algún entorno usas `AXYRON_SERVER_ARTIFACT_BACKEND=filesystem`, debes
copiar además `AXYRON_SERVER_ARTIFACT_ROOT` (por defecto
`/var/lib/axyron/artifacts`) con permisos privados.

### Variables de entorno

No migres valores a ciegas: revisa primero los **nombres** de variables del
servicio antiguo sin imprimir secretos:

```bash
# Railway: muestra nombres y valores; NO compartas esta salida
railway variables --service Axyron-Cyber-Core --environment production --json \
  | python3 -c "import json,sys; print('\n'.join(sorted(json.load(sys.stdin))))"
```

Variables relevantes:

- Aplicación: `AXYRON_SERVER_ENV`, `AXYRON_SERVER_AUTH_MODE`,
  `AXYRON_SERVER_PUBLIC_BASE_URL`, `AXYRON_SERVER_ALLOWED_ORIGINS`,
  `AXYRON_SERVER_BIND_HOST`, `AXYRON_SERVER_PORT`, `PORT`,
  `AXYRON_SERVER_TRUSTED_PROXIES`, `AXYRON_SERVER_COOKIE_SECURE`.
- Web/registro: `AXYRON_SERVER_PUBLIC_SIGNUP`.
- Facturación: `AXYRON_SERVER_BILLING_MODE`, `AXYRON_STRIPE_PLANS_JSON`.
- Secretos: `AXYRON_SERVER_SECRET_KEY`, `AXYRON_SERVER_DATABASE_URL`,
  `AXYRON_STRIPE_SECRET_KEY`, `AXYRON_STRIPE_WEBHOOK_SECRET`.
- Almacenamiento y ejecución: `AXYRON_SERVER_ARTIFACT_BACKEND`,
  `AXYRON_SERVER_ARTIFACT_ROOT`, `AXYRON_SERVER_ISOLATION_BACKEND`,
  `AXYRON_SERVER_REQUIRE_NONROOT_WORKER`, límites y TTLs.

En el servidor nuevo los secretos se configuran con el gestor de la plataforma
(`fly secrets`, variables de Railway o `/etc/.../server.env` con permisos
`0600`), nunca en Git ni en capturas.

## 2. Copia de seguridad del servidor actual

### 2.1 Backup lógico de PostgreSQL

Haz una copia completa antes de tocar nada. En Railway, si no tienes túnel SSH
configurado, puedes abrir un proxy TCP temporal, hacer el backup y borrarlo
inmediatamente:

```bash
# 1. Crear proxy TCP temporal para PostgreSQL
railway tcp-proxy create --port 5432 --service Postgres \
  --environment production --json > /tmp/tcp_proxy.json

# 2. Obtener credenciales de Postgres en variables locales (sin imprimirlas)
python3 - <<'PY'
import json, os, subprocess
variables = json.loads(subprocess.check_output([
    "railway", "variables", "--service", "Postgres",
    "--environment", "production", "--json",
], text=True))
proxy = json.load(open("/tmp/tcp_proxy.json"))["proxy"]
with open("/tmp/cybercore-db.env", "w") as f:
    f.write(f"PGHOST={proxy['domain']}\n")
    f.write(f"PGPORT={proxy['proxyPort']}\n")
    f.write(f"PGUSER={variables['PGUSER']}\n")
    f.write(f"PGDATABASE={variables['PGDATABASE']}\n")
    f.write(f"PGPASSWORD={variables['PGPASSWORD']}\n")
os.chmod("/tmp/cybercore-db.env", 0o600)
PY
set -a; . /tmp/cybercore-db.env; set +a

# 3. Backup comprimido en formato custom de PostgreSQL
pg_dump --format=custom --no-owner --no-acl --compress=9 \
  --file=/tmp/cybercore-$(date +%Y%m%d-%H%M%S).dump

# 4. Verificar que el dump se puede leer
ls -lh /tmp/cybercore-*.dump
pg_restore --list /tmp/cybercore-*.dump | head -20

# 5. Cifrar el backup antes de sacarlo del equipo
age -r <TU_CLAVE_AGE> -o /tmp/cybercore-backup.dump.age /tmp/cybercore-*.dump

# 6. Limpiar credenciales temporales y el proxy
rm -f /tmp/cybercore-db.env /tmp/tcp_proxy.json
railway tcp-proxy delete <TCP_PROXY_ID> --service Postgres \
  --environment production --yes
```

Notas:

- No guardes el dump ni las credenciales en Git ni en un bucket público.
- Si tu plan de Railway incluye backups automáticos, puedes usarlos como
  segunda copia, pero haz igualmente un `pg_dump` verificable antes de migrar.
- Si `AXYRON_SERVER_ARTIFACT_BACKEND=filesystem`, copia también
  `/var/lib/axyron/artifacts` con `tar` cifrado y verifica permisos.
- Comprueba el tamaño y que el dump incluye las tablas de `billing_*`,
  `artifact_objects` y `audit_events`.

### 2.2 Anotar configuración y credenciales externas

Antes de apagar nada, anota:

- Dominio actual y DNS (registros A/CNAME/TXT).
- URL actual del webhook de Stripe y sus eventos.
- `price_id` de cada plan en Stripe y etiqueta visible.
- Si usas `AXYRON_SERVER_BILLING_MODE=stripe`, el webhook signing secret actual
  (o crea uno nuevo para el servidor nuevo).
- Proveedor DNS y TTL de los registros.

## 3. Preparar el servidor nuevo

### Opción Fly.io

Sigue [DESPLIEGUE_FLY_IO.md](../DESPLIEGUE_FLY_IO.md) hasta tener la app y
Managed Postgres creados, pero **sin cambiar todavía el DNS ni apagar el
servidor antiguo**. Usa la URL temporal `https://<APP>.fly.dev` para las
pruebas.

Configura en `fly.toml` / secretos:

```dotenv
AXYRON_SERVER_ENV=production
AXYRON_SERVER_AUTH_MODE=self_hosted
AXYRON_SERVER_PUBLIC_SIGNUP=1
AXYRON_SERVER_BILLING_MODE=stripe   # o disabled si aún no cobras
AXYRON_SERVER_ARTIFACT_BACKEND=database
AXYRON_SERVER_ISOLATION_BACKEND=bwrap
AXYRON_SERVER_REQUIRE_NONROOT_WORKER=1
```

Usa la misma configuración de Stripe (`AXYRON_STRIPE_PLANS_JSON`, mismas
cuentas y `price_id`) o déjala en `disabled` si vas a activar Stripe después.

### Opción VPS

Sigue [SERVER_DEPLOYMENT.md](SERVER_DEPLOYMENT.md) y
[DEPLOYMENT_STEP_BY_STEP.md](DEPLOYMENT_STEP_BY_STEP.md), con PostgreSQL,
nginx, systemd, `bwrap` atestiguado y `/etc/.../server.env` con permisos
restrictivos. No uses SQLite en producción.

## 4. Restaurar la base de datos en el destino

Crea una base PostgreSQL vacía en el destino y restaura el dump antes de
exponer el servidor nuevo a usuarios reales.

### Fly.io Managed Postgres

Abre un túnel local con `fly mpg proxy` y usa la cadena de conexión directa
del dashboard para `pg_restore`:

```bash
# En otra terminal: deja el proxy abierto
fly mpg proxy <CLUSTER_ID>

# En la terminal de trabajo
export TARGET_DB="postgresql://<usuario>:<password>@localhost:<puerto_local>/<base>"
pg_restore --no-owner --no-acl --exit-on-error --dbname="$TARGET_DB" \
  /tmp/cybercore-YYYYMMDD-HHMMSS.dump
psql "$TARGET_DB" -c "SELECT version FROM schema_migrations ORDER BY version;"
psql "$TARGET_DB" -c "SELECT count(*) FROM tenants; SELECT count(*) FROM artifact_objects;"
```

Si el dump estaba cifrado con `age`:

```bash
age --decrypt -i <TU_CLAVE_AGE> /tmp/cybercore-backup.dump.age > /tmp/cybercore.dump
```

### PostgreSQL en VPS

```bash
export TARGET_DB="postgresql://<usuario>:<password>@<host>:<puerto>/<base>?sslmode=require"
pg_restore --no-owner --no-acl --exit-on-error --dbname="$TARGET_DB" /tmp/cybercore.dump
```

Comprueba que `schema_migrations` contiene hasta `0004_billing` (o la última
versión aplicada en origen). Si el dump viene de una versión anterior, el
arranque de la API aplicará las migraciones pendientes; no arranques dos
versiones distintas contra la misma base a la vez.

## 5. Desplegar el servidor nuevo con URL temporal

1. Configura `AXYRON_SERVER_PUBLIC_BASE_URL` y
   `AXYRON_SERVER_ALLOWED_ORIGINS` con la URL temporal del destino
   (`https://<APP>.fly.dev` o el dominio de pruebas).
2. Configura todos los secretos (base de datos, `AXYRON_SERVER_SECRET_KEY` y,
   si aplica, Stripe).
3. Despliega y verifica:

```bash
export NEW_URL="https://<APP>.fly.dev"
curl -fsS "$NEW_URL/api/v1/health/live"
curl -fsS "$NEW_URL/api/v1/health/ready"
curl -fsS "$NEW_URL/api/v1/public/info"
curl -fsS "$NEW_URL/" -o /dev/null -w 'web=%{http_code}\n'
```

4. Comprueba que los logs muestran la API lista y
   `worker.started` con `isolation=bwrap`. Si el worker no atestigua el
   sandbox, detente: no cambies a `restricted-process`.
5. Prueba con una cuenta existente restaurada (login, `/api/v1/me`,
   agentes, una ejecución pequeña y descarga de artefacto) y revisa que los
   datos y artefactos históricos aparecen.

> Importante con `AXYRON_SERVER_SECRET_KEY`: si reutilizas la misma clave, las
> sesiones existentes pueden seguir siendo válidas mientras el dominio sea el
> mismo; si cambias de dominio, las cookies no se envían al nuevo host y los
> usuarios deberán iniciar sesión de nuevo. Si rotas la clave, todas las
> sesiones se invalidan; es lo recomendado tras la migración.

## 6. Cutover: congelar, copiar los últimos datos y cambiar DNS

Para no perder usuarios, pagos, ejecuciones o artefactos creados entre el
backup inicial y el cambio final:

1. **Avisa de una ventana breve de mantenimiento** y detén el servidor antiguo
   (en Railway, pausa/detén el servicio `Axyron-Cyber-Core` desde el panel o
   impide nuevas peticiones). Esto congela las escrituras en la base antigua.
2. **Haz un backup final** de PostgreSQL con el procedimiento de la sección 2.
3. **Restaura el backup final** en la base del destino (si ya habías restaurado
   uno anterior, recrea la base o usa un dump limpio; no mezcles datos a mano).
4. Actualiza en el servidor nuevo:
   - `AXYRON_SERVER_PUBLIC_BASE_URL=https://<dominio-final>`
   - `AXYRON_SERVER_ALLOWED_ORIGINS=https://<dominio-final>`
   - `AXYRON_SERVER_COOKIE_SECURE=1`
   - Si usas dominio propio, certificado TLS/DNS del destino.
5. Despliega o reinicia el servidor nuevo con el dominio final.
6. **Stripe**: actualiza el endpoint del webhook a
   `https://<dominio-final>/api/v1/billing/webhook`, copia su signing secret
   nuevo a `AXYRON_STRIPE_WEBHOOK_SECRET` y redespliega. Si el endpoint
   antiguo sigue activo, desactívalo o elimínalo para que los eventos no se
   procesen en dos servidores.
7. **DNS**: cambia el registro A/CNAME al destino nuevo. Si puedes, baja el TTL
   antes de la ventana. Espera la propagación.
8. Verifica desde una red externa:

```bash
export FINAL_URL="https://<dominio-final>"
curl -fsS "$FINAL_URL/api/v1/health/live"
curl -fsS "$FINAL_URL/api/v1/health/ready"
curl -fsS "$FINAL_URL/api/v1/public/info"
curl -sSI "$FINAL_URL/" | grep -Ei 'strict-transport|content-security|x-frame'
```

9. Prueba en el navegador: home pública, inicio de sesión, resumen con plan,
   ejecuciones, descarga de artefacto, auditoría y dispositivos. Si Stripe está
   activo, prueba un pago de prueba o un webhook de prueba y confirma que el
   plan se activa.

## 7. Rollback

Mantén el servidor antiguo y su base de datos intactos hasta completar la
verificación y unos días de observación.

Si algo falla después del cutover:

1. Detén el servidor nuevo si está recibiendo escrituras.
2. Vuelve a apuntar DNS y el webhook de Stripe al servidor antiguo.
3. Reactiva el servidor antiguo.
4. Si el servidor nuevo recibió datos nuevos, expórtalos antes de descartarlo:
   no apuntes el servidor antiguo a la base nueva sin revisar compatibilidad de
   esquema.

No borres el backup cifrado ni el proxy temporal sin verificar primero que la
restauración y el rollback son posibles.

## 8. Limpieza posterior

Cuando el servidor nuevo lleve funcionando correctamente:

- Elimina el proxy TCP temporal de Railway y cualquier túnel/SSH temporal.
- Desactiva el webhook antiguo de Stripe.
- Retira el servidor antiguo solo después de confirmar backups y retención.
- Rota `AXYRON_SERVER_SECRET_KEY` y las claves de Stripe si compartiste
  secretos con el servidor antiguo.
- Borra los archivos temporales locales que contengan dumps, `.env` o claves
  (`/tmp/cybercore-*`, `/tmp/cybercore-db.env`, etc.).
- Comprueba que no quedan usuarios, organizaciones ni datos de prueba creados
  durante la migración.

## 9. Checklist rápida

- [ ] Backup lógico verificado (`pg_restore --list`) y cifrado fuera del host.
- [ ] Variables y secretos revisados sin exponer valores.
- [ ] Destino desplegado con PostgreSQL, TLS y `bwrap` atestiguado.
- [ ] Base restaurada y `schema_migrations` comprobado.
- [ ] Webhook de Stripe y `price_id` revisados si aplica.
- [ ] Ventana de mantenimiento y servidor antiguo detenido antes del backup final.
- [ ] DNS cambiado y TLS válido en el dominio final.
- [ ] Home, registro, login, `/me`, agentes, ejecuciones, artefactos y auditoría verificados.
- [ ] Logs sin errores 5xx ni `database-unavailable`.
- [ ] Servidor antiguo conservado para rollback y limpieza final realizada.

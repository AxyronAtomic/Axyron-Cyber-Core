# Conectar Cyber Core con Axyron Platform (opcional)

Cyber Core funciona de forma autónoma: la web pública, el registro, los planes,
Stripe y el panel no necesitan Axyron Platform. Esta guía deja preparada la
conexión para cuando el dominio y los endpoints de Axyron Platform estén
asignados.

> Estado actual: el dominio de Axyron Platform todavía no está asignado. Los
> valores `<PLATFORM_DOMAIN>` son marcadores; no hay ninguna URL de Platform
> activa en la configuración de Cyber Core.

## 1. Qué cambia al conectar con Axyron Platform

| Área | Modo autónomo (`self_hosted`) | Modo conectado (`platform`) |
| --- | --- | --- |
| Registro de usuarios | Web pública de Cyber Core | Lo gestiona Axyron Platform |
| Contraseñas | Locales de Cyber Core (scrypt) | Las valida Axyron Platform |
| Compra de planes | Stripe Checkout o CLI de administración | La gestiona Axyron Platform |
| Autorización de plan | Tabla `self_hosted_subscriptions` | Token firmado Ed25519 emitido por Platform |
| Facturación | Stripe o manual | Axyron Platform |
| Endpoint de sesión | Login local `/api/v1/auth/login` | Token de Platform en `/api/v1/auth/platform` |
| CLI | Email + contraseña | `--platform-token-stdin` |
| Web pública | Registro y checkout | Solo escaparate; el alta y el pago se hacen en Platform |

En modo `platform` el registro público y `AXYRON_SERVER_BILLING_MODE=stripe` no
están permitidos.

## 2. Requisitos en Axyron Platform

Cuando el dominio esté asignado, Axyron Platform debe exponer estos contratos
(ya implementados en el cliente de Cyber Core):

### 2.1 Validar la sesión del usuario

```http
GET https://<PLATFORM_DOMAIN>/api/core/session
Authorization: Bearer <token de sesión de Platform>
Accept: application/json
```

Respuesta esperada:

```json
{
  "ok": true,
  "user": {
    "id": "platform-user-id",
    "tenantId": "platform-account-id",
    "email": "usuario@ejemplo.com",
    "name": "Nombre del usuario",
    "role": "owner",
    "tenantName": "Nombre de la organización"
  }
}
```

- `id` es obligatorio.
- `tenantId` (o `accountId`) es obligatorio y determina la organización dueña
  de los datos.
- `email` debe ser un correo válido.
- `role` puede ser `owner`, `admin` o `member`; si falta se usa `member`.

Cyber Core nunca confía en `tenant_id`, rol o plan enviados por el navegador:
los deriva de esta respuesta autenticada.

### 2.2 Entregar la autorización firmada del plan

Cyber Core solicita el entitlement a la URL configurada en
`AXYRON_PLATFORM_ENTITLEMENT_URL` usando el token de servicio:

```http
POST https://<PLATFORM_DOMAIN>/api/core/entitlements
Authorization: Bearer <AXYRON_PLATFORM_SERVICE_TOKEN>
Content-Type: application/json

{"tenantId": "<platform-account-id>", "product": "axyron-core"}
```

Respuesta esperada (cualquiera de estas dos formas):

```json
{
  "ok": true,
  "entitlement": {"token": "<jws-firmado>"}
}
```

o:

```json
{"ok": true, "token": "<jws-firmado>"}
```

El token es un JWS compacto Ed25519 (`alg: EdDSA`) con:

- Cabecera: `alg: "EdDSA"`, `typ: "AXYRON-CORE-ENTITLEMENT+jwt"`, `kid`.
- `iss`: `https://api.axyronatomic.com` (valor que Cyber Core valida hoy; si
  Platform usa otro dominio hay que actualizar `ISSUER` en
  `core/server/entitlements.py`).
- `aud`: `axyron-core-server`.
- `product`: `axyron-core`.
- `tenant_id`, `account_id`, `plan_id`, `status` (`active`, `past_due`,
  `canceled` o `expired`).
- `period_start`, `period_end`, `iat`, `nbf`, `exp`, `jti`.
- `limits`: `concurrent_jobs`, `executions_per_month`, `enabled_agents`,
  `artifact_storage_bytes`, `audit_retention_days`.
- `agents`: lista de IDs de agentes habilitados (opcional).
- `tool_access`: `read_only_proposals`, `controlled` o `contract`.

La firma se valida contra las claves públicas configuradas en
`AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS`. El archivo es un JSON que mapea
`kid` a la clave pública Ed25519 cruda en base64url sin relleno:

```json
{
  "platform-key-1": "BASE64URL_RAW_ED25519_PUBLIC_KEY"
}
```

La vida máxima del token aceptada es de 24 horas y el plan debe estar activo y
dentro del periodo para ejecutar trabajos. Un token ausente, caducado, con
firma inválida o que no corresponda a la organización se rechaza con error
cerrado (`402` o `503` según el caso).

## 3. Configuración de Cyber Core

En el entorno de Cyber Core (Railway, Fly.io, VPS o `.env` de desarrollo):

```dotenv
AXYRON_SERVER_ENV=production
AXYRON_SERVER_AUTH_MODE=platform

AXYRON_PLATFORM_BASE_URL=https://<PLATFORM_DOMAIN>
AXYRON_PLATFORM_ENTITLEMENT_URL=https://<PLATFORM_DOMAIN>/api/core/entitlements
AXYRON_PLATFORM_SERVICE_TOKEN=<token de servicio de Platform>
AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=/etc/cyber-core/entitlement-keys.json

# El registro público y Stripe no aplican en modo platform
AXYRON_SERVER_PUBLIC_SIGNUP=0
AXYRON_SERVER_BILLING_MODE=disabled
```

Notas de configuración:

- `AXYRON_PLATFORM_BASE_URL` debe ser HTTPS sin usuario, contraseña, query ni
  fragmento.
- `AXYRON_PLATFORM_SERVICE_TOKEN` es un secreto de servidor: nunca se expone al
  navegador ni se guarda en Git.
- El archivo de claves públicas debe ser de solo lectura para el proceso y
  contener solo claves de confianza provisionadas por un canal seguro.
- En Fly.io/VPS, guarda el archivo con un secreto montado o cópialo con permisos
  restrictivos; en Railway puedes montar el archivo o usar una imagen que lo
  incluya de forma segura.
- No definas `AXYRON_PLATFORM_*` en modo `self_hosted`; el arranque lo rechaza.
- No mezcles `AXYRON_SERVER_AUTH_MODE=platform` con Stripe ni con registro
  público.

## 4. Iniciar sesión con Platform

### CLI remota

El cliente `axyron` ya soporta el login con token de Platform:

```bash
# El token se lee por stdin para no dejarlo en el historial
printf '%s' '<TOKEN_DE_SESION_DE_PLATFORM>' | \
  python3 axyron.pyz login --server https://<TU_DOMINIO_CYBER_CORE> \
  --platform-token-stdin
python3 axyron.pyz agents list
```

### API REST

```http
POST https://<TU_DOMINIO_CYBER_CORE>/api/v1/auth/platform
Content-Type: application/json

{
  "platform_token": "<TOKEN_DE_SESION_DE_PLATFORM>",
  "device_name": "cli",
  "platform": "linux"
}
```

La API valida el token contra `GET /api/core/session` de Platform, crea o
actualiza la organización y el usuario locales vinculados por UUID estable y
emite las cookies/tokens de sesión de Cyber Core. El token de Platform no se
persiste.

### Panel web

La web pública y el panel actual usan el acceso local de Cyber Core
(`/api/v1/auth/login`) y no muestran un formulario de Platform para que el
proyecto público solo muestre Cyber Core. Cuando Platform esté disponible, hay
dos formas de conectar el acceso web:

1. **Token de Platform** (`POST /api/v1/auth/platform`): añadir un formulario o
   enlace que obtenga el token de sesión de Platform y lo envíe a Cyber Core.
2. **OAuth 2.0 + PKCE** (recomendado): reutilizar el flujo de
   `/core/authorize` que ya usa la activación de escritorio, con una URL de
   callback HTTPS propia de Cyber Core y validación de `state`/PKCE.

Mientras no exista ese flujo web, los usuarios de Platform pueden usar la CLI
remota o llamar a la API directamente.

## 5. Flujo de autorización de trabajos en modo Platform

1. La CLI o la API recibe el token de sesión de Platform.
2. `POST /api/v1/auth/platform` valida `GET /api/core/session` y emite una
   sesión local de Cyber Core vinculada a esa organización y usuario.
3. Al consultar `/api/v1/me`, `/api/v1/agents`, `/api/v1/tools` o crear un
   trabajo, Cyber Core pide el entitlement firmado a Platform.
4. Cyber Core verifica firma, emisor, audiencia, producto, organización,
   periodo, límites, agentes y estado del plan.
5. El trabajo se reserva, se encola y el worker lo ejecuta aislado.
6. La auditoría, los artefactos y el consumo quedan registrados en Cyber Core;
   Platform sigue siendo la autoridad de suscripción y facturación.

Si Platform no está accesible o el entitlement no es válido, las operaciones
protegidas fallan cerrado con `503 entitlement-unavailable` o
`402 active-paid-subscription-required`.

## 6. Prueba de conexión

Con Cyber Core arrancado en modo `platform`:

```bash
CORE=https://<TU_DOMINIO_CYBER_CORE>

# 1. El método de acceso debe indicar platform=true y local=false
curl -fsS "$CORE/api/v1/auth/methods"

# 2. Health listo con los trust anchors cargados
curl -fsS "$CORE/api/v1/health/ready"

# 3. Login con token de Platform (no imprime el token)
printf '%s' "$PLATFORM_SESSION_TOKEN" | \
  python3 axyron.pyz login --server "$CORE" --platform-token-stdin

# 4. La cuenta debe mostrar el plan entregado por Platform
python3 axyron.pyz account --json
python3 axyron.pyz usage --json
```

Checklist:

- [ ] `AXYRON_SERVER_AUTH_MODE=platform` y `AXYRON_SERVER_PUBLIC_SIGNUP=0`.
- [ ] `AXYRON_PLATFORM_BASE_URL` y `AXYRON_PLATFORM_ENTITLEMENT_URL` responden
      por HTTPS.
- [ ] `AXYRON_PLATFORM_SERVICE_TOKEN` solo existe como secreto.
- [ ] `AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS` contiene el `kid` correcto y
      tiene permisos restringidos.
- [ ] `GET /api/v1/health/ready` devuelve `ready`.
- [ ] Un usuario con plan activo puede listar agentes y crear un trabajo.
- [ ] Un usuario sin plan recibe `402 active-paid-subscription-required`.
- [ ] Un token caducado o con firma inválida recibe error cerrado.

## 7. Volver al modo autónomo

Para dejar de depender de Platform:

```dotenv
AXYRON_SERVER_AUTH_MODE=self_hosted
AXYRON_SERVER_PUBLIC_SIGNUP=1
AXYRON_SERVER_BILLING_MODE=stripe   # o disabled
```

Elimina las variables `AXYRON_PLATFORM_*` y vuelve a desplegar. Las
organizaciones y usuarios locales existentes siguen en la base de datos; los
planes asignados por Platform dejan de ser autoritativos y deben asignarse con
Stripe o con el CLI de administración (`plan set`).

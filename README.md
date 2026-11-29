# Honeypot API

API que recibe los eventos de los honeypots, los agrupa en **ataques**, avisa por
Telegram y genera reportes para el front.

## Idea central

Un **ataque** = misma **IP** + mismo **sensor** + mismo **tipo de ataque**, mientras
no pasen **30 minutos sin actividad de ese tipo** (entonces queda *finalizado*).

| Tipo | Eventos que lo forman | Severidad |
|---|---|---|
| `recon` Reconocimiento / escaneo | `connection` (5+ puertos distintos en 60 s = escaneo) | 1-2 |
| `brute_force` Fuerza bruta | `login_failed` | 2 |
| `intrusion` Intrusión | `login_success`, `command` | 4-5 |
| `malware` Malware | `file_download` | 5 |
| `persistence` Persistencia | `tunnel` | 5 |
| `admin` Ataque al admin real | `admin_probe` | 3-5 |

Varios escaneos de la misma IP son **un solo ataque**. Si luego hace fuerza bruta, es
**otro ataque** (otro mensaje). El reporte general los reúne por IP.

## Telegram (un mensaje por ataque)

- Primer evento: mensaje nuevo con notificación.
- Más actividad: **se edita ese mismo mensaje** (sin sonido, agrupado cada 15 s).
- Sube la severidad (por ejemplo, se detecta el escaneo): **respuesta** con notificación.
- 30 min sin actividad: **respuesta final** con duración y `/reporte <id>`.

Comandos: `/estado /ultimos /abiertos /ataque <id> /ip <ip> /top [periodo]
/reporte <id|periodo> /comparar /silenciar <min> /activar /ayuda`
(`/silenciar` y `/activar` solo para `TELEGRAM_ALLOWED_USERS`).

## Endpoints

Sensores (`X-API-Key`): `POST /api/v1/events`, `POST /api/v1/heartbeat`.
Lectura (`X-Admin-Key`), **solo ataques finalizados por defecto**:

```
GET /api/v1/attacks?status=closed&type=&sensor=&ip=&min_severity=&period=&limit=&offset=
GET /api/v1/attacks/{id}            # detalle con eventos
GET /api/v1/attacks/{id}/report     # 409 si el ataque sigue activo
GET /api/v1/reports?period=24h      # reporte general agrupado por IP
GET /api/v1/stats/overview?period=7d
GET /api/v1/stats/compare           # los 3 niveles lado a lado
GET /api/v1/sensors
```

Evento de ejemplo:

```json
{"type": "login_success", "src_ip": "192.0.2.99", "country": "CN",
 "username": "root", "password": "123456", "timestamp": 1790000000}
```

## Arranque

```bash
cp .env.example .env     # llena claves y Telegram
nix-shell                # o: python -m venv .venv && pip install -r requirements.txt
pytest -q
python demo_attacks.py   # simula ataques y muestra los mensajes
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Solo UN proceso puede escuchar los comandos del bot por token (la demo y la API no
a la vez con Telegram configurado).

## Estructura

```
app/
  attacks/   domain (reglas puras), repository (SQLite), repository_pg (PostgreSQL), service, router
  events/    schemas, service (ingesta + cierre), router
  sensors/   auth (API keys), service (latidos, sensor caido), router
  reports/   service (reporte por ataque, general, comparativa), router
  alerts/    notifier (puerto), telegram, console, formatting, commands, handlers
  shared/    config, timefmt
  main.py    arma todo
agent/       (pendiente) script que corre en cada honeypot
```

## Pendiente

Agente de los honeypots (Cowrie, puertos señuelo, iptables LOG, SSH real, latido),
PDF del reporte y botones inline en Telegram.


## Base de datos (SQLite o PostgreSQL / Supabase)

- Sin `DATABASE_URL` se usa SQLite en `DATABASE_PATH` (desarrollo y pruebas). **En Render gratis
  ese archivo se borra en cada reinicio.**
- Con `DATABASE_URL` se usa PostgreSQL y los datos persisten. El esquema se crea solo al arrancar
  (`db/schema_postgres.sql` es el mismo, por si se quiere ejecutar a mano).

### Supabase (gratis)

1. supabase.com, *New project*; guarda la contrasena de la base de datos.
2. *Connect*, pestana *Session pooler*, y copia la cadena (`...pooler.supabase.com:5432...`).
   Usa el pooler: la conexion directa es solo IPv6 y Render gratis no la alcanza.
3. En Render, *Environment*, agrega `DATABASE_URL` con esa cadena (con tu contrasena) y guarda.
4. Al redesplegar, en el log no debe haber errores y en Supabase (*Table Editor*) aparecen
   `sensors`, `attacks` y `events`.

Nota: los proyectos gratuitos de Supabase se pausan tras ~1 semana sin actividad; se reactivan
desde el panel.

### Pruebas contra PostgreSQL

```bash
pip install -r requirements.txt
TEST_DATABASE_URL=postgresql://usuario@localhost/honeytest pytest tests/test_repository.py
```
Sin `TEST_DATABASE_URL` esas pruebas se omiten y solo corre SQLite. Vacian las tablas de esa base.


## Login del dashboard con roles de PostgreSQL

`POST /api/v1/auth/login` con `{"username": "...", "password": "..."}`. PostgreSQL verifica la
contrasena (scram-sha-256); si el rol es miembro de `dashboard_admins`, la API responde
`{"access_token": "...", "token_type": "bearer", "expires_in": 1800}`; el front lo envia en `Authorization: Bearer <token>` (X-Admin-Key sigue aceptandose).

| Codigo | Significado |
|---|---|
| 200 | Credenciales correctas y rol autorizado |
| 401 | Usuario o contrasena incorrectos (o vacios) |
| 403 | Credenciales correctas, pero el rol no es miembro de `dashboard_admins` |
| 429 | Demasiados intentos fallidos (cabecera `Retry-After`) |
| 503 | Sin `ADMIN_API_KEY`, sin `DATABASE_URL` o base de datos inaccesible |

Preparacion: ejecutar `db/roles_dashboard.sql` en el SQL Editor de Supabase (cambia las contrasenas).
Con Supabase, el usuario del pooler es `rol.IDPROYECTO`: la API agrega el sufijo sola, a partir del
usuario de `DATABASE_URL`. Los analistas escriben solo `analista_1`.

Detalles de seguridad: la pertenencia se lee de `pg_auth_members` (no de `pg_has_role`, que da
`true` a cualquier superusuario); el limitador cuenta fallos por usuario y en total (la IP que ve
la API detras de Render es la del proxy, por eso no se limita por IP); la API nunca devuelve ni
registra contrasenas.

## Seguridad del back

- JWT (HS256, expira a los `JWT_EXPIRES_MINUTES`); `JWT_SECRET` de 32+ caracteres es obligatorio para login y Bearer.
- Rate limiting por credencial/IP: `RATE_LIMIT_INGEST`, `RATE_LIMIT_READ`, `RATE_LIMIT_LOGIN` (peticiones por minuto, responde 429 + Retry-After).
- Cabeceras HTTP de seguridad en todas las respuestas (nosniff, X-Frame-Options, HSTS, CSP, Referrer-Policy, Permissions-Policy, no-store).
- Validacion de entradas: rangos de id/offset, formato de IP y sensor, longitudes maximas, `MAX_BODY_BYTES`, eventos con esquema estricto.
- Contrasenas: la app no guarda ninguna; las de los analistas las guarda y verifica PostgreSQL (SCRAM-SHA-256).
- CORS solo si `CORS_ORIGINS` (lista separada por comas) esta definida.

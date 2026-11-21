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
  attacks/   domain (reglas puras), repository (SQLite), service, router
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

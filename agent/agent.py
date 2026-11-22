#!/usr/bin/env python3
"""Agente del honeypot: lee el log JSON de Cowrie y envia los eventos a la API.

- Solo biblioteca estandar (corre con el python3 del sistema, sin pip).
- El archivo de log hace de cola: el offset solo avanza cuando la API acepto el
  evento, asi que si la API se cae no se pierde nada (entrega "al menos una vez").
- Sobrevive a reinicios (guarda inodo + offset) y a la rotacion diaria del log.
- Todo texto del atacante se recorta antes de enviarlo.

Uso:
    python3 agent.py --dry-run --from-start     # solo muestra los eventos, no envia
    python3 agent.py                            # produccion (config por variables de entorno)
"""
from __future__ import annotations

import argparse
import glob
import http.client
import json
import logging
import os
import re
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime

log = logging.getLogger("agent")

DEFAULT_LOG = "/home/cowrie/my-honeypot/var/log/cowrie/cowrie.json"
DEFAULT_STATE = "/var/lib/honeypot-agent/state.json"

# Mismos limites que valida la API (si un campo se pasa, la API rechaza todo el evento)
LIMITS = {"username": 128, "password": 128, "command": 1000, "url": 500, "detail": 500}
SHA256 = re.compile(r"^[A-Fa-f0-9]{64}$")


class Interrupted(Exception):
    """Se pidio detener el agente mientras reintentaba un envio."""


# ----------------------------------------------------------------------------
# Traduccion Cowrie -> eventos de la API
# ----------------------------------------------------------------------------
def parse_ts(value) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def clean_event(event: dict) -> dict:
    """Quita vacios y recorta lo que viene del atacante."""
    out: dict = {}
    for key, value in event.items():
        if value is None:
            continue
        if key in LIMITS:
            value = str(value)[: LIMITS[key]]
        elif key == "sha256":
            value = str(value)
            if not SHA256.match(value):
                continue
        elif key in ("src_port", "dst_port"):
            try:
                value = int(value)
            except (TypeError, ValueError):
                continue
            if not 0 <= value <= 65535:
                continue
        out[key] = value
    return out


class CowrieTranslator:
    """Convierte registros de cowrie.json en eventos. Recuerda las sesiones abiertas.

    - La IP del atacante sale de la sesion (`session.connect`), no del evento: en
      los tuneles Cowrie pone en `src_ip` el origen que declara el cliente.
    - `connection` solo se emite si la sesion se cierra SIN login, comandos ni
      archivos: eso es un escaneo o un sondeo, no un ataque con actividad.
    """

    def __init__(self, max_sessions: int = 20000):
        self.sessions: dict[str, dict] = {}
        self._max = max_sessions

    def _remember(self, sid: str, record: dict, ts: float | None) -> None:
        if len(self.sessions) >= self._max:  # memoria acotada
            for old in list(self.sessions)[: self._max // 10]:
                del self.sessions[old]
        self.sessions[sid] = {
            "ip": record.get("src_ip"), "src_port": record.get("src_port"),
            "dst_port": record.get("dst_port"), "ts": ts, "active": False,
        }

    def translate(self, record: dict) -> list[dict]:
        eid, sid = record.get("eventid"), record.get("session")
        ts = parse_ts(record.get("timestamp"))

        if eid == "cowrie.session.connect":
            if sid:
                self._remember(sid, record, ts)
            return []

        session = self.sessions.get(sid)

        if eid == "cowrie.session.closed":
            if session is None:
                return []
            self.sessions.pop(sid, None)
            if session["active"] or not session["ip"]:
                return []
            return [clean_event({
                "type": "connection", "src_ip": session["ip"],
                "src_port": session["src_port"], "dst_port": session["dst_port"],
                "timestamp": session["ts"] or ts,
            })]

        if eid not in _ACTIVITY_EVENTS:
            return []
        if session is not None:
            session["active"] = True
            src_ip, src_port, dst_port = session["ip"], session["src_port"], session["dst_port"]
        else:  # el agente arranco a mitad de la sesion
            src_ip, src_port = record.get("src_ip"), record.get("src_port")
            dst_port = None if eid == "cowrie.direct-tcpip.request" else record.get("dst_port")
        if not src_ip:
            return []

        base = {"src_ip": src_ip, "src_port": src_port, "dst_port": dst_port, "timestamp": ts}
        if eid in ("cowrie.login.failed", "cowrie.login.success"):
            kind = "login_failed" if eid.endswith("failed") else "login_success"
            event = {**base, "type": kind, "username": record.get("username"),
                     "password": record.get("password")}
        elif eid == "cowrie.command.input":
            event = {**base, "type": "command", "command": record.get("input")}
        elif eid == "cowrie.session.file_download":
            event = {**base, "type": "file_download", "url": record.get("url"),
                     "sha256": record.get("shasum")}
        elif eid == "cowrie.session.file_upload":
            event = {**base, "type": "file_download",
                     "detail": f"subida de archivo: {record.get('filename')}",
                     "sha256": record.get("shasum")}
        else:  # cowrie.direct-tcpip.request
            event = {**base, "type": "tunnel",
                     "detail": f"reenvio de puerto hacia {record.get('dst_ip')}:{record.get('dst_port')}"}
        return [clean_event(event)]


_ACTIVITY_EVENTS = {
    "cowrie.login.failed", "cowrie.login.success", "cowrie.command.input",
    "cowrie.session.file_download", "cowrie.session.file_upload",
    "cowrie.direct-tcpip.request",
}


# ----------------------------------------------------------------------------
# Estado persistente y seguimiento del archivo
# ----------------------------------------------------------------------------
class State:
    """Guarda (inodo, offset) del log para retomar donde se quedo."""

    def __init__(self, path: str):
        self.path = path
        self.data: dict = {}
        self._dirty = False
        self._warned = False

    def load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                self.data = json.load(fh)
        except (OSError, ValueError):
            self.data = {}

    def update(self, inode: int, offset: int) -> None:
        if self.data.get("inode") != inode or self.data.get("offset") != offset:
            self.data = {"inode": inode, "offset": offset}
            self._dirty = True

    def flush(self) -> None:
        if not self._dirty:
            return
        tmp = self.path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh)
            os.replace(tmp, self.path)
            self._dirty = False
        except OSError as exc:
            if not self._warned:
                log.error("No se puede guardar el estado en %s (%s): tras un reinicio "
                          "se retomaria desde el final del log", self.path, exc)
                self._warned = True


class LogFollower:
    """`tail -F` que no pierde lineas: maneja lineas incompletas y rotacion."""

    def __init__(self, path: str, state: State, from_start: bool = False):
        self.path, self.state, self.from_start = path, state, from_start
        self.fh = None
        self.inode: int | None = None
        self.offset = 0

    # ---- apertura ----
    def _open(self, path: str, offset: int) -> None:
        if self.fh:
            self.fh.close()
        self.fh = open(path, "rb")
        self.fh.seek(offset)
        self.inode = os.fstat(self.fh.fileno()).st_ino
        self.offset = offset

    def _find_by_inode(self, inode: int) -> str | None:
        for candidate in glob.glob(self.path + "*"):
            try:
                if candidate != self.path and os.stat(candidate).st_ino == inode:
                    return candidate
            except OSError:
                continue
        return None

    def _open_initial(self) -> None:
        saved_inode = self.state.data.get("inode")
        saved_offset = int(self.state.data.get("offset", 0))
        current = os.stat(self.path)
        if saved_inode is not None:
            if current.st_ino == saved_inode and current.st_size >= saved_offset:
                return self._open(self.path, saved_offset)
            rotated = self._find_by_inode(saved_inode)
            if rotated:
                log.info("Retomando el log rotado %s", rotated)
                return self._open(rotated, saved_offset)
            return self._open(self.path, 0)
        # primera ejecucion: no se reenvia el historial salvo que se pida
        self._open(self.path, 0 if self.from_start else current.st_size)

    # ---- lectura ----
    def _read_available(self, limit: int = 500) -> list[tuple[bytes, int]]:
        out: list[tuple[bytes, int]] = []
        while len(out) < limit:
            chunk = self.fh.readline()
            if not chunk:
                break
            if not chunk.endswith(b"\n"):  # linea a medio escribir: se espera
                self.fh.seek(self.offset)
                break
            self.offset += len(chunk)
            out.append((chunk, self.offset))
        return out

    def _rotated(self) -> bool:
        try:
            current = os.stat(self.path)
        except FileNotFoundError:
            return False
        return current.st_ino != self.inode or current.st_size < self.offset

    def poll(self) -> list[tuple[bytes, int]]:
        """Lineas completas nuevas como (linea, offset_despues). No bloquea."""
        if self.fh is None:
            if not os.path.exists(self.path):
                return []
            self._open_initial()
        lines = self._read_available()
        if lines:
            return lines
        if self._rotated():
            lines = self._read_available()  # ultima pasada sobre el archivo viejo
            if lines:
                return lines
            log.info("Rotacion del log detectada: abriendo el archivo nuevo")
            self._open(self.path, 0)
            return self._read_available()
        return []


# ----------------------------------------------------------------------------
# Cliente de la API
# ----------------------------------------------------------------------------
class ApiClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 30.0):
        self.base = base_url.rstrip("/")
        self._key = api_key
        self.timeout = timeout  # holgado: un servicio dormido tarda ~1 min en despertar

    def post(self, path: str, payload: dict) -> int:
        request = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json", "X-API-Key": self._key,
                     "User-Agent": "honeypot-agent/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code


class DryRunClient:
    def post(self, path: str, payload: dict) -> int:
        print(f"POST {path} {json.dumps(payload, ensure_ascii=False)}", flush=True)
        return 202


# ----------------------------------------------------------------------------
# Agente
# ----------------------------------------------------------------------------
class Agent:
    def __init__(self, follower: LogFollower, translator: CowrieTranslator, client,
                 state: State, stop: threading.Event | None = None,
                 heartbeat_interval: float = 60.0, poll_interval: float = 0.5,
                 backoff_start: float = 1.0, backoff_max: float = 60.0,
                 auth_backoff: float = 30.0):
        self.follower, self.translator, self.client, self.state = follower, translator, client, state
        self.stop = stop or threading.Event()
        self.heartbeat_interval, self.poll_interval = heartbeat_interval, poll_interval
        self.backoff_start, self.backoff_max, self.auth_backoff = backoff_start, backoff_max, auth_backoff
        self._last_heartbeat = float("-inf")

    def deliver(self, event: dict) -> bool:
        """Envia un evento hasta que la API lo acepte o lo rechace de forma definitiva."""
        delay = self.backoff_start
        while True:
            try:
                status = self.client.post("/api/v1/events", event)
            except (OSError, http.client.HTTPException) as exc:
                log.warning("API no disponible (%s); reintento en %.0f s", type(exc).__name__, delay)
            else:
                if 200 <= status < 300:
                    return True
                if status in (401, 403):
                    log.error("La API rechazo la clave (HTTP %s): revisa HONEYPOT_API_KEY", status)
                    delay = max(delay, self.auth_backoff)
                elif status == 429 or status >= 500:
                    log.warning("La API respondio %s; reintento en %.0f s", status, delay)
                else:  # 400, 413, 422...: reintentar no lo arregla, se descarta
                    log.warning("Evento descartado (HTTP %s): %s", status, event.get("type"))
                    return False
            if self.stop.wait(delay):
                raise Interrupted
            delay = min(delay * 2, self.backoff_max)

    def heartbeat_if_due(self) -> None:
        now = time.monotonic()
        if now - self._last_heartbeat < self.heartbeat_interval:
            return
        self._last_heartbeat = now
        try:
            status = self.client.post("/api/v1/heartbeat", {"honeypot": "cowrie"})
        except (OSError, http.client.HTTPException) as exc:
            log.warning("Latido no enviado (%s)", type(exc).__name__)
            return
        if status >= 400:
            log.warning("Latido rechazado (HTTP %s)", status)

    def run_once(self) -> int:
        """Procesa las lineas disponibles. Devuelve cuantas leyo."""
        count = 0
        for line, offset in self.follower.poll():
            count += 1
            try:
                record = json.loads(line)
            except ValueError:
                log.warning("Linea ilegible en el log, se omite")
            else:
                if isinstance(record, dict):
                    for event in self.translator.translate(record):
                        self.deliver(event)
            self.state.update(self.follower.inode, offset)  # solo avanza tras entregar
        self.state.flush()
        return count

    def run(self) -> None:
        log.info("Agente iniciado; leyendo %s", self.follower.path)
        try:
            while not self.stop.is_set():
                self.heartbeat_if_due()
                if self.run_once() == 0:
                    self.stop.wait(self.poll_interval)
        except Interrupted:
            pass
        finally:
            self.state.flush()
            log.info("Agente detenido")


# ----------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--api-url", default=os.getenv("HONEYPOT_API_URL"))
    parser.add_argument("--api-key", default=os.getenv("HONEYPOT_API_KEY"))
    parser.add_argument("--log", default=os.getenv("COWRIE_JSON_LOG", DEFAULT_LOG))
    parser.add_argument("--state", default=os.getenv("AGENT_STATE_FILE", DEFAULT_STATE))
    parser.add_argument("--from-start", action="store_true",
                        help="en la primera ejecucion, enviar tambien el historial del log")
    parser.add_argument("--dry-run", action="store_true",
                        help="mostrar los eventos en pantalla sin enviarlos")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.dry_run:
        client = DryRunClient()
    else:
        if not args.api_url or not args.api_key:
            parser.error("faltan HONEYPOT_API_URL y HONEYPOT_API_KEY (o --api-url / --api-key)")
        if args.api_url.startswith("http://") and "localhost" not in args.api_url \
                and "127.0.0.1" not in args.api_url:
            log.warning("La API usa http:// sin cifrar: la clave viajaria en claro")
        client = ApiClient(args.api_url, args.api_key)

    state = State(args.state)
    state.load()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    agent = Agent(LogFollower(args.log, state, from_start=args.from_start),
                  CowrieTranslator(), client, state, stop)
    agent.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())

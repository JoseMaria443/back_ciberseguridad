"""Reglas puras del dominio. No importa FastAPI, SQLite ni Telegram.

Un ATAQUE es: misma IP + mismo sensor + mismo TIPO de ataque, mientras no pasen
30 minutos sin actividad de ese tipo. Cada tipo mantiene un `summary` (contadores
y listas acotadas) que se actualiza evento por evento.

Todo lo que viene del atacante se recorta aqui, para que un atacante no pueda
inflar la base de datos ni los mensajes.
"""
import copy
import re
from collections.abc import Iterable
from enum import Enum

# ---------- limites (defensa contra datos hostiles) ----------
MAX_LIST = 50
MAX_PORTS = 200
MAX_HITS = 200
MAX_COUNTER_KEYS = 50
SCAN_PORT_THRESHOLD = 5  # puertos distintos...
SCAN_WINDOW = 60.0       # ...dentro de esta ventana (segundos)


class AttackType(str, Enum):
    RECON = "recon"
    BRUTE_FORCE = "brute_force"
    INTRUSION = "intrusion"
    MALWARE = "malware"
    PERSISTENCE = "persistence"
    ADMIN = "admin"


TYPE_LABELS = {
    AttackType.RECON: "Reconocimiento",
    AttackType.BRUTE_FORCE: "Fuerza bruta",
    AttackType.INTRUSION: "Intrusión",
    AttackType.MALWARE: "Malware",
    AttackType.PERSISTENCE: "Persistencia / tunelización",
    AttackType.ADMIN: "Ataque al admin real",
}

# Que tan "lejos" llego un atacante (para "hasta donde llego")
TYPE_RANK = {
    AttackType.RECON: 1,
    AttackType.BRUTE_FORCE: 2,
    AttackType.ADMIN: 3,
    AttackType.INTRUSION: 4,
    AttackType.MALWARE: 5,
    AttackType.PERSISTENCE: 6,
}

# Evento que manda el agente -> tipo de ataque al que pertenece
EVENT_ATTACK_TYPE = {
    "connection": AttackType.RECON,
    "login_failed": AttackType.BRUTE_FORCE,
    "login_success": AttackType.INTRUSION,
    "command": AttackType.INTRUSION,
    "file_download": AttackType.MALWARE,
    "tunnel": AttackType.PERSISTENCE,
    "admin_probe": AttackType.ADMIN,
}

_DOWNLOAD = re.compile(r"\b(wget|curl|tftp|ftpget)\b|chmod\s+\+x", re.IGNORECASE)


def attack_type_for(event_type: str) -> AttackType:
    try:
        return EVENT_ATTACK_TYPE[event_type]
    except KeyError:
        raise ValueError(f"Tipo de evento desconocido: {event_type!r}") from None


def furthest_type(types: Iterable[str]) -> AttackType | None:
    """El tipo mas grave alcanzado de una coleccion de tipos."""
    found = [AttackType(t) for t in types]
    return max(found, key=lambda t: TYPE_RANK[t]) if found else None


# ---------- helpers de recorte ----------
def _clip(value, limit: int) -> str:
    return str(value)[:limit]


def _bump(counter: dict, key, limit: int = 64) -> None:
    key = _clip(key, limit)
    if key in counter or len(counter) < MAX_COUNTER_KEYS:
        counter[key] = counter.get(key, 0) + 1


def _push(items: list, item, cap: int = MAX_LIST) -> None:
    """Agrega y conserva solo los ultimos `cap` elementos."""
    items.append(item)
    del items[:-cap]


# ---------- deteccion de escaneo ----------
def detect_port_scan(
    hits: list[tuple[float, int]],
    threshold: int = SCAN_PORT_THRESHOLD,
    window: float = SCAN_WINDOW,
) -> bool:
    """`hits` = [(timestamp, puerto_destino)] de UNA misma IP.

    Es escaneo si toca `threshold` puertos distintos dentro de `window` segundos.
    """
    hits = sorted(hits)
    start = 0
    for end in range(len(hits)):
        while hits[end][0] - hits[start][0] > window:
            start += 1
        if len({port for _, port in hits[start : end + 1]}) >= threshold:
            return True
    return False


# ---------- resumen por tipo ----------
_NEW_SUMMARY = {
    AttackType.RECON: lambda: {"connections": 0, "ports": [], "hits": [], "is_scan": False},
    AttackType.BRUTE_FORCE: lambda: {"attempts": 0, "usernames": {}, "passwords": {}},
    AttackType.INTRUSION: lambda: {
        "login_count": 0, "command_count": 0, "logins": [], "commands": [],
        "download_command": False,
    },
    AttackType.MALWARE: lambda: {"file_count": 0, "files": []},
    AttackType.PERSISTENCE: lambda: {"count": 0, "items": []},
    AttackType.ADMIN: lambda: {"attempts": 0, "ports": [], "usernames": {}},
}


def new_summary(attack_type: AttackType) -> dict:
    return _NEW_SUMMARY[attack_type]()


def update_summary(attack_type: AttackType, summary: dict, event: dict, ts: float) -> dict:
    """Devuelve un resumen nuevo con el evento incorporado (no muta el original)."""
    s = copy.deepcopy(summary)

    if attack_type is AttackType.RECON:
        s["connections"] += 1
        port = event.get("dst_port")
        if port is not None:
            if port not in s["ports"] and len(s["ports"]) < MAX_PORTS:
                s["ports"].append(port)
                s["ports"].sort()
            _push(s["hits"], [ts, port], MAX_HITS)
            if not s["is_scan"] and detect_port_scan([(h[0], h[1]) for h in s["hits"]]):
                s["is_scan"] = True  # una vez detectado, se queda

    elif attack_type is AttackType.BRUTE_FORCE:
        s["attempts"] += 1
        if event.get("username") is not None:
            _bump(s["usernames"], event["username"])
        if event.get("password") is not None:
            _bump(s["passwords"], event["password"])

    elif attack_type is AttackType.INTRUSION:
        if event["type"] == "login_success":
            s["login_count"] += 1
            _push(s["logins"], {"username": _clip(event.get("username", ""), 64),
                                "password": _clip(event.get("password", ""), 64)}, 10)
        else:
            s["command_count"] += 1
            command = _clip(event.get("command", ""), 300)
            _push(s["commands"], command)
            if _DOWNLOAD.search(command):
                s["download_command"] = True

    elif attack_type is AttackType.MALWARE:
        s["file_count"] += 1
        _push(s["files"], {"url": _clip(event.get("url", "-"), 300),
                           "sha256": _clip(event.get("sha256", "-"), 64)}, 20)

    elif attack_type is AttackType.PERSISTENCE:
        s["count"] += 1
        detail = event.get("detail") or event.get("command") or event.get("url") or event["type"]
        _push(s["items"], _clip(detail, 300), 20)

    elif attack_type is AttackType.ADMIN:
        s["attempts"] += 1
        port = event.get("dst_port")
        if port is not None and port not in s["ports"] and len(s["ports"]) < 20:
            s["ports"].append(port)
        if event.get("username") is not None:
            _bump(s["usernames"], event["username"])

    return s


def severity_for(attack_type: AttackType, summary: dict) -> int:
    """Severidad 1-5 segun el tipo y su resumen actual."""
    if attack_type is AttackType.RECON:
        return 2 if summary["is_scan"] else 1
    if attack_type is AttackType.BRUTE_FORCE:
        return 2
    if attack_type is AttackType.INTRUSION:
        return 5 if summary["download_command"] else 4
    if attack_type in (AttackType.MALWARE, AttackType.PERSISTENCE):
        return 5
    if attack_type is AttackType.ADMIN:
        attempts = summary["attempts"]
        return 5 if attempts >= 20 else 4 if attempts >= 5 else 3
    raise ValueError(attack_type)


# ---------- MITRE ATT&CK (aproximado, por patrones) ----------
_MITRE = [
    (re.compile(r"\b(wget|curl|tftp|ftpget)\b", re.I), "T1105 Ingress Tool Transfer"),
    (re.compile(r"chmod\s+(\+x|[0-7]{3,4})", re.I), "T1222.002 File Permissions Modification"),
    (re.compile(r"/etc/(passwd|shadow)", re.I), "T1003.008 /etc/passwd y /etc/shadow"),
    (re.compile(r"\b(uname|lscpu|hostnamectl)\b|/proc/cpuinfo", re.I), "T1082 System Information Discovery"),
    (re.compile(r"\bwhoami\b|^\s*id\b|\bwho\b", re.I), "T1033 System Owner/User Discovery"),
    (re.compile(r"^\s*(ps|top)\b", re.I), "T1057 Process Discovery"),
    (re.compile(r"\b(ifconfig|netstat)\b|\bip\s+(a|addr|route)\b", re.I), "T1016 Network Configuration Discovery"),
    (re.compile(r"\bcrontab\b|/etc/cron", re.I), "T1053.003 Cron"),
    (re.compile(r"authorized_keys", re.I), "T1098.004 SSH Authorized Keys"),
    (re.compile(r"history\s+-c|bash_history|unset\s+HISTFILE", re.I), "T1070.003 Clear Command History"),
    (re.compile(r"base64\s+-d", re.I), "T1140 Deobfuscate/Decode Files"),
]


def mitre_for_command(command: str) -> list[str]:
    return [label for pattern, label in _MITRE if pattern.search(command or "")]


# ---------- periodos ("24h", "7d", "hoy", "todo") ----------
_PERIOD = re.compile(r"^(\d{1,4})([hd])$")
_PERIOD_ALIASES = {"hoy": 86400.0, "semana": 7 * 86400.0, "mes": 30 * 86400.0}


def parse_period(text: str | None) -> float | None:
    """Segundos del periodo, o None para 'todo'. Lanza ValueError si es invalido."""
    if text is None:
        return 86400.0
    text = text.strip().lower()
    if text in ("todo", "all"):
        return None
    if text in _PERIOD_ALIASES:
        return _PERIOD_ALIASES[text]
    match = _PERIOD.match(text)
    if not match or int(match.group(1)) == 0:
        raise ValueError("Periodo invalido. Usa por ejemplo 24h, 7d, hoy, semana o todo")
    return int(match.group(1)) * (3600.0 if match.group(2) == "h" else 86400.0)

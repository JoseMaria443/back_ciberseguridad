"""Reportes: por ataque (solo cerrados), general por periodo y comparativa de sensores."""
import time
from collections import Counter
from collections.abc import Callable

from app.attacks.domain import (
    TYPE_LABELS, AttackType, furthest_type, mitre_for_command, parse_period,
)
from app.attacks.repository import SqliteRepository
from app.attacks.service import AttackService

MAX_ROWS = 5000


class AttackNotClosed(Exception):
    """El reporte solo existe cuando el ataque ya finalizo."""


def _merge_counts(target: Counter, source: dict | None) -> None:
    for key, value in (source or {}).items():
        target[key] += value


def _top(counter: Counter, n: int = 10) -> list[dict]:
    return [{"value": k, "count": v} for k, v in counter.most_common(n)]


class ReportService:
    def __init__(self, repo: SqliteRepository, attacks: AttackService,
                 clock: Callable[[], float] = time.time):
        self._repo = repo
        self._attacks = attacks
        self._clock = clock

    # ---------- reporte de un ataque ----------
    def attack_report(self, attack_id: int) -> dict:
        attack = self._repo.get_attack(attack_id, with_events=True)
        if attack is None:
            raise LookupError("Ataque no encontrado")
        if attack["status"] != "closed":
            raise AttackNotClosed("El ataque sigue activo: el reporte estara al finalizar")

        techniques: list[str] = []
        for event in attack["events"]:
            for tech in mitre_for_command(event["data"].get("command", "")):
                if tech not in techniques:
                    techniques.append(tech)

        related = [a for a in self._attacks.ip_history(attack["src_ip"]) if a["id"] != attack_id]
        reached = furthest_type([attack["type"], *[a["type"] for a in related]])
        return {
            "attack": self._attacks.present({k: v for k, v in attack.items() if k != "events"}),
            "timeline": attack["events"],
            "techniques": techniques,
            "ip_context": {
                "other_attacks": related,
                "furthest_reached": TYPE_LABELS[reached] if reached else None,
            },
            "generated_at": self._clock(),
        }

    # ---------- reporte general ----------
    def general_report(self, period: str | None = "24h", include_ips: bool = True) -> dict:
        seconds = parse_period(period)
        now = self._clock()
        since = None if seconds is None else now - seconds
        attacks = self._repo.list_attacks(status="closed", since_ts=since, limit=MAX_ROWS)

        by_type, by_sensor, by_severity = Counter(), Counter(), Counter()
        usernames, passwords, countries, ip_attacks = Counter(), Counter(), Counter(), Counter()
        ips: dict[str, dict] = {}

        for a in attacks:
            by_type[a["type"]] += 1
            by_sensor[a["sensor"]] += 1
            by_severity[a["severity"]] += 1
            ip_attacks[a["src_ip"]] += 1
            if a["country"]:
                countries[a["country"]] += 1
            if a["type"] in (AttackType.BRUTE_FORCE.value, AttackType.ADMIN.value):
                _merge_counts(usernames, a["summary"].get("usernames"))
            if a["type"] == AttackType.BRUTE_FORCE.value:
                _merge_counts(passwords, a["summary"].get("passwords"))

            rec = ips.setdefault(a["src_ip"], {
                "ip": a["src_ip"], "country": a["country"], "attacks": 0, "types": set(),
                "sensors": set(), "max_severity": 0,
                "first_seen": a["first_seen"], "last_seen": a["last_seen"]})
            rec["attacks"] += 1
            rec["types"].add(a["type"])
            rec["sensors"].add(a["sensor"])
            rec["max_severity"] = max(rec["max_severity"], a["severity"])
            rec["first_seen"] = min(rec["first_seen"], a["first_seen"])
            rec["last_seen"] = max(rec["last_seen"], a["last_seen"])

        report = {
            "period": period or "24h",
            "since": since,
            "generated_at": now,
            "totals": {"attacks": len(attacks), "unique_ips": len(ips)},
            "by_type": [{"type": t, "label": TYPE_LABELS[AttackType(t)], "count": c}
                        for t, c in by_type.most_common()],
            "by_sensor": [{"sensor": s, "count": c} for s, c in by_sensor.most_common()],
            "by_severity": {str(sev): by_severity.get(sev, 0) for sev in range(1, 6)},
            "top_ips": [{"ip": ip, "attacks": n} for ip, n in ip_attacks.most_common(10)],
            "top_usernames": _top(usernames),
            "top_passwords": _top(passwords),
            "top_countries": _top(countries),
        }
        if include_ips:
            rows = []
            for rec in ips.values():
                top = furthest_type(rec["types"])
                rows.append({**rec, "types": sorted(rec["types"]),
                             "sensors": sorted(rec["sensors"]),
                             "furthest_reached": TYPE_LABELS[top]})
            rows.sort(key=lambda r: (-r["max_severity"], -r["attacks"]))
            report["ips"] = rows[:50]
        return report

    def overview(self, period: str | None = "24h") -> dict:
        return self.general_report(period, include_ips=False)

    # ---------- comparativa de los sensores (niveles 1, 2 y 3) ----------
    def compare(self) -> list[dict]:
        sensors = {s["name"]: s for s in self._repo.list_sensors()}
        closed = self._repo.list_attacks(status="closed", limit=MAX_ROWS)
        open_by_sensor = Counter(
            a["sensor"] for a in self._repo.list_attacks(status="open", limit=MAX_ROWS))

        names = sorted(set(sensors) | {a["sensor"] for a in closed} | set(open_by_sensor))
        rows = []
        for name in names:
            mine = [a for a in closed if a["sensor"] == name]
            by_type = Counter(a["type"] for a in mine)
            first_attack = min((a["first_seen"] for a in mine), default=None)
            sensor = sensors.get(name)
            rows.append({
                "sensor": name,
                "closed_attacks": len(mine),
                "open_attacks": open_by_sensor.get(name, 0),
                "unique_ips": len({a["src_ip"] for a in mine}),
                "by_type": dict(by_type),
                "max_severity": max((a["severity"] for a in mine), default=0),
                "brute_force_attempts": sum(
                    a["summary"].get("attempts", 0) for a in mine
                    if a["type"] == AttackType.BRUTE_FORCE.value),
                "successful_logins": sum(
                    a["summary"].get("login_count", 0) for a in mine
                    if a["type"] == AttackType.INTRUSION.value),
                "malware_files": sum(
                    a["summary"].get("file_count", 0) for a in mine
                    if a["type"] == AttackType.MALWARE.value),
                "admin_attempts": sum(
                    a["summary"].get("attempts", 0) for a in mine
                    if a["type"] == AttackType.ADMIN.value),
                "seconds_to_first_attack": (
                    first_attack - sensor["first_seen"] if sensor and first_attack else None),
            })
        return rows

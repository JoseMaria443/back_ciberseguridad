"""Texto (HTML de Telegram) de alertas, reportes y comandos.

Todo dato que venga del atacante pasa por `esc()`: se escapa y se recorta. Los
limites estan pensados para que ningun mensaje supere el maximo de Telegram.
"""
import html

from app.attacks.domain import TYPE_LABELS, AttackType
from app.shared.timefmt import fmt_duration, fmt_ts

SEVERITY_ICON = {1: "🟢", 2: "🟡", 3: "🟠", 4: "🔴", 5: "🚨"}


def esc(value, limit: int = 200) -> str:
    text = "-" if value is None else str(value)
    if len(text) > limit:
        text = text[:limit] + "…"
    return html.escape(text)


def _top(counter: dict, n: int = 5) -> str:
    if not counter:
        return "-"
    ranked = sorted(counter.items(), key=lambda kv: kv[1], reverse=True)[:n]
    return ", ".join(f"<code>{esc(k, 40)}</code> ({v})" for k, v in ranked)


def _more(items: list, shown: int) -> str:
    return f" (+{len(items) - shown} más)" if len(items) > shown else ""


def _details(t: AttackType, s: dict) -> list[str]:
    if t is AttackType.RECON:
        ports = s["ports"]
        lines = [f"Conexiones: <b>{s['connections']}</b>",
                 f"Puertos: {', '.join(f'<code>{p}</code>' for p in ports[:15]) or '-'}"
                 f"{_more(ports, 15)}"]
        if s["is_scan"]:
            lines.append("🔎 <b>Patrón de escaneo de puertos detectado</b>")
        return lines
    if t is AttackType.BRUTE_FORCE:
        return [f"Intentos: <b>{s['attempts']}</b>",
                f"Usuarios: {_top(s['usernames'])}",
                f"Contraseñas: {_top(s['passwords'])}"]
    if t is AttackType.INTRUSION:
        lines = [f"Logins exitosos: <b>{s['login_count']}</b>"]
        for login in s["logins"][-3:]:
            lines.append(f"  <code>{esc(login['username'], 40)}</code> / "
                         f"<code>{esc(login['password'], 40)}</code>")
        lines.append(f"Comandos: <b>{s['command_count']}</b>")
        for command in s["commands"][-5:]:
            lines.append(f"  <code>{esc(command, 200)}</code>")
        return lines
    if t is AttackType.MALWARE:
        lines = [f"Archivos: <b>{s['file_count']}</b>"]
        for f in s["files"][-3:]:
            lines.append(f"  URL: <code>{esc(f['url'], 200)}</code>")
            lines.append(f"  SHA256: <code>{esc(f['sha256'], 64)}</code>")
        return lines
    if t is AttackType.PERSISTENCE:
        lines = [f"Intentos: <b>{s['count']}</b>"]
        lines += [f"  <code>{esc(i, 200)}</code>" for i in s["items"][-3:]]
        return lines
    if t is AttackType.ADMIN:
        return [f"Intentos contra el SSH real: <b>{s['attempts']}</b>",
                f"Puertos: {', '.join(f'<code>{p}</code>' for p in s['ports']) or '-'}",
                f"Usuarios: {_top(s['usernames'])}"]
    return []


def attack_title(attack: dict) -> str:
    t = AttackType(attack["type"])
    if t is AttackType.RECON and attack["summary"].get("is_scan"):
        return "Escaneo de puertos"
    return TYPE_LABELS[t]


def format_attack(attack: dict, kind: str) -> str:
    """kind: opened | updated | escalated | closed | report"""
    t = AttackType(attack["type"])
    sev = int(attack["severity"])
    icon = SEVERITY_ICON.get(sev, "⚪")
    title = esc(attack_title(attack))

    if kind == "closed":
        head = f"✅ <b>Ataque finalizado</b> · {title}"
    elif kind == "escalated":
        head = f"⬆️ {icon} <b>Escalada</b> · {title}"
    elif kind == "report":
        head = f"📄 <b>Reporte del ataque #{attack['id']}</b> · {title}"
    else:
        head = f"{icon} <b>{title}</b>"

    lines = [
        head,
        f"Ataque <b>#{attack['id']}</b> · Sensor <b>{esc(attack['sensor'])}</b> · "
        f"Severidad <b>{sev}/5</b>",
        f"IP <code>{esc(attack['src_ip'])}</code> ({esc(attack.get('country'))})",
        *_details(t, attack["summary"]),
        f"Eventos: {attack['event_count']}",
    ]
    duration = fmt_duration(attack["last_seen"] - attack["first_seen"])
    if kind in ("closed", "report"):
        lines.append(f"Inicio: {fmt_ts(attack['first_seen'])}")
        lines.append(f"Fin: {fmt_ts(attack['last_seen'])} · Duración: {duration}")
    else:
        lines.append(f"Desde: {fmt_ts(attack['first_seen'])} · Última actividad: "
                     f"{fmt_ts(attack['last_seen'])}")
    if kind == "closed":
        lines.append(f"Reporte completo: /reporte {attack['id']}")
    return "\n".join(lines)


def format_system(kind: str, info: dict) -> str:
    if kind == "sensor_down":
        return (f"⚠️ <b>Sensor sin señal</b>: <b>{esc(info['sensor'])}</b>\n"
                f"Última actividad: {fmt_ts(info.get('last_seen'))}")
    if kind == "sensor_up":
        return f"✅ <b>Sensor recuperado</b>: <b>{esc(info['sensor'])}</b>"
    return f"ℹ️ {esc(kind)}"


# ---------- comandos del bot ----------
def format_attack_list(attacks: list[dict], title: str) -> str:
    if not attacks:
        return f"<b>{esc(title)}</b>\nNo hay ataques."
    lines = [f"<b>{esc(title)}</b>"]
    for a in attacks:
        state = "🔓 activo" if a["status"] == "open" else "✔️ cerrado"
        lines.append(
            f"#{a['id']} {SEVERITY_ICON.get(a['severity'], '⚪')} {esc(attack_title(a), 30)} · "
            f"<code>{esc(a['src_ip'])}</code> · {esc(a['sensor'], 24)} · {state}")
    return "\n".join(lines)


def format_status(sensors: list[dict], open_attacks: int, closed_24h: int) -> str:
    lines = ["<b>Estado del honeypot</b>"]
    if not sensors:
        lines.append("Aún no hay sensores reportando.")
    for s in sensors:
        mark = "🟢" if s["online"] else "🔴"
        lines.append(f"{mark} <b>{esc(s['name'])}</b> · visto hace "
                     f"{fmt_duration(s['seconds_since_seen'])}")
    lines.append(f"Ataques activos: <b>{open_attacks}</b>")
    lines.append(f"Ataques finalizados (24 h): <b>{closed_24h}</b>")
    return "\n".join(lines)


def format_ip_history(ip: str, attacks: list[dict]) -> str:
    if not attacks:
        return f"Sin registros para <code>{esc(ip)}</code>."
    return format_attack_list(attacks, f"Historial de {ip}")


def format_top(report: dict) -> str:
    def block(title: str, rows: list[dict], key: str = "value", count: str = "count") -> str:
        if not rows:
            return f"{title}: -"
        items = ", ".join(f"<code>{esc(r[key], 40)}</code> ({r[count]})" for r in rows[:5])
        return f"{title}: {items}"

    return "\n".join([
        f"<b>Top · {esc(report['period'])}</b>",
        block("IPs", report["top_ips"], key="ip", count="attacks"),
        block("Usuarios", report["top_usernames"]),
        block("Contraseñas", report["top_passwords"]),
        block("Países", report["top_countries"]),
    ])


def format_general_report(report: dict) -> str:
    lines = [
        f"📊 <b>Reporte general · {esc(report['period'])}</b>",
        f"Ataques finalizados: <b>{report['totals']['attacks']}</b> · "
        f"IPs distintas: <b>{report['totals']['unique_ips']}</b>",
    ]
    if report["by_type"]:
        lines.append("Por tipo: " + ", ".join(
            f"{esc(r['label'], 30)} ({r['count']})" for r in report["by_type"]))
    if report["by_sensor"]:
        lines.append("Por sensor: " + ", ".join(
            f"{esc(r['sensor'], 24)} ({r['count']})" for r in report["by_sensor"]))
    sev = report["by_severity"]
    lines.append("Severidad: " + " · ".join(f"{k}: {v}" for k, v in sev.items()))
    for row in report.get("ips", [])[:8]:
        lines.append(
            f"• <code>{esc(row['ip'])}</code> ({esc(row['country'])}) · "
            f"{row['attacks']} ataque(s) · llegó a <b>{esc(row['furthest_reached'], 30)}</b>")
    return "\n".join(lines)


def format_attack_report(report: dict) -> str:
    attack = report["attack"]
    lines = [format_attack(attack, "report")]
    if report["techniques"]:
        lines.append("<b>Técnicas MITRE (aprox.)</b>")
        lines += [f"  {esc(t, 80)}" for t in report["techniques"][:8]]
    ctx = report["ip_context"]
    if ctx["other_attacks"]:
        lines.append(f"<b>Otros ataques de esta IP</b> · llegó a: "
                     f"<b>{esc(ctx['furthest_reached'], 30)}</b>")
        for a in ctx["other_attacks"][:6]:
            lines.append(f"  #{a['id']} {esc(attack_title(a), 30)} · {esc(a['sensor'], 24)}")
    return "\n".join(lines)


def format_compare(rows: list[dict]) -> str:
    if not rows:
        return "Aún no hay datos para comparar."
    lines = ["<b>Comparativa de sensores</b> (ataques finalizados)"]
    for r in rows:
        delay = r["seconds_to_first_attack"]
        lines.append(
            f"\n<b>{esc(r['sensor'])}</b>\n"
            f"  Ataques: {r['closed_attacks']} (activos: {r['open_attacks']}) · "
            f"IPs: {r['unique_ips']}\n"
            f"  Fuerza bruta: {r['brute_force_attempts']} intentos · "
            f"Logins: {r['successful_logins']} · Malware: {r['malware_files']}\n"
            f"  Admin real: {r['admin_attempts']} intentos · Severidad máx.: {r['max_severity']}\n"
            f"  Primer ataque a los: {fmt_duration(delay) if delay is not None else '-'}")
    return "\n".join(lines)

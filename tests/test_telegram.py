import asyncio

import httpx

from app.alerts.formatting import format_attack
from app.alerts.telegram import TelegramNotifier
from tests.helpers import Clock, make_attack


class Recorder:
    """Transporte falso de Telegram: guarda cada llamada y responde ok."""

    def __init__(self, responses=None):
        self.calls: list[tuple[str, dict]] = []
        self._responses = list(responses or [])
        self._next_id = 100

    def __call__(self, request: httpx.Request) -> httpx.Response:
        import json

        method = request.url.path.rsplit("/", 1)[-1]
        self.calls.append((method, json.loads(request.content)))
        if self._responses:
            return self._responses.pop(0)
        self._next_id += 1
        return httpx.Response(200, json={"ok": True, "result": {"message_id": self._next_id}})

    def methods(self):
        return [m for m, _ in self.calls]


def make(recorder, clock=None, **kwargs):
    client = httpx.AsyncClient(transport=httpx.MockTransport(recorder))
    return TelegramNotifier("TOKEN", "-1001", min_interval=0, edit_interval=15,
                            client=client, clock=clock or Clock(), **kwargs)


def brute(users=("root",), n=3, **extra):
    return make_attack([{"type": "login_failed", "username": u, "password": "x"}
                        for u in users for _ in range(n)], **extra)


def test_opened_sends_one_message_and_returns_ref():
    async def run():
        rec = Recorder()
        ref = await make(rec).publish("opened", brute(attack_id=7))
        return rec, ref

    rec, ref = asyncio.run(run())
    assert ref == "101" and rec.methods() == ["sendMessage"]
    payload = rec.calls[0][1]
    assert payload["chat_id"] == "-1001" and payload["parse_mode"] == "HTML"
    assert "#7" in payload["text"] and "Fuerza bruta" in payload["text"]
    assert payload["disable_notification"] is False


def test_attacker_text_is_escaped():
    async def run():
        rec = Recorder()
        attack = brute(users=("<b>x</b><a href='http://evil'>click</a>",))
        await make(rec).publish("opened", attack)
        return rec.calls[0][1]["text"]

    text = asyncio.run(run())
    assert "<a href" not in text and "&lt;b&gt;x&lt;/b&gt;" in text


def test_updates_edit_the_same_message_debounced():
    async def run():
        rec, clock = Recorder(), Clock()
        bot = make(rec, clock)
        attack = brute(attack_id=3, notify_ref="55")
        await bot.publish("updated", attack)          # primera: edita ya
        await bot.publish("updated", attack)          # dentro del intervalo: se agrupa
        await bot.publish("updated", attack)
        assert rec.methods() == ["editMessageText"]
        await bot.flush_dirty()                       # aun no pasan 15 s
        assert rec.methods() == ["editMessageText"]
        clock.advance(16)
        await bot.flush_dirty()                       # ahora si: una sola edicion
        await bot.flush_dirty()
        return rec

    rec = asyncio.run(run())
    assert rec.methods() == ["editMessageText", "editMessageText"]
    assert rec.calls[0][1]["message_id"] == 55


def test_update_without_original_message_sends_a_new_one():
    async def run():
        rec = Recorder()
        ref = await make(rec).publish("updated", brute())
        return rec, ref

    rec, ref = asyncio.run(run())
    assert rec.methods() == ["sendMessage"] and ref == "101"


def test_escalation_replies_to_the_original_message():
    async def run():
        rec = Recorder()
        ref = await make(rec).publish("escalated", brute(notify_ref="55"))
        return rec, ref

    rec, ref = asyncio.run(run())
    sent = rec.calls[0][1]
    assert sent["reply_parameters"]["message_id"] == 55
    assert "Escalada" in sent["text"] and ref == "55"


def test_closing_updates_original_and_replies_with_summary():
    async def run():
        rec = Recorder()
        attack = brute(attack_id=9, notify_ref="55", status="closed")
        await make(rec).publish("closed", attack)
        return rec

    rec = asyncio.run(run())
    assert rec.methods() == ["editMessageText", "sendMessage"]
    final = rec.calls[1][1]
    assert final["reply_parameters"]["message_id"] == 55
    assert "Ataque finalizado" in final["text"] and "/reporte 9" in final["text"]


def test_rate_limit_429_is_retried(monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr("app.alerts.telegram.asyncio.sleep", no_sleep)

    async def run():
        rec = Recorder(responses=[httpx.Response(
            429, json={"ok": False, "parameters": {"retry_after": 1}})])
        ref = await make(rec).publish("opened", brute())
        return rec, ref

    rec, ref = asyncio.run(run())
    assert rec.methods() == ["sendMessage", "sendMessage"] and ref == "101"


def test_edit_not_modified_is_not_an_error():
    async def run():
        rec = Recorder(responses=[httpx.Response(
            400, json={"ok": False, "description": "Bad Request: message is not modified"})])
        return await make(rec)._edit("55", "texto")

    assert asyncio.run(run()) is True


def test_mute_sends_silently_and_unmute_restores_sound():
    async def run():
        rec, clock = Recorder(), Clock()
        bot = make(rec, clock)
        bot.mute(10)
        assert bot.muted_minutes_left() == 10
        await bot.publish("opened", brute())
        bot.mute(0)
        await bot.publish("opened", brute())
        return rec

    rec = asyncio.run(run())
    assert rec.calls[0][1]["disable_notification"] is True
    assert rec.calls[1][1]["disable_notification"] is False


def test_topics_route_each_sensor_to_its_thread():
    async def run():
        rec = Recorder()
        bot = make(rec, topics={"nivel2-medio": "12"})
        await bot.publish("opened", brute(sensor="nivel2-medio"))
        await bot.publish("opened", brute(sensor="nivel1-abierto"))
        return rec

    rec = asyncio.run(run())
    assert rec.calls[0][1]["message_thread_id"] == 12
    assert "message_thread_id" not in rec.calls[1][1]


def test_every_attack_type_formats_within_telegram_limit():
    long_cmd = "A" * 1000
    attacks = [
        make_attack([{"type": "connection", "dst_port": p} for p in range(1, 400)]),
        brute(users=tuple(f"user{i}" for i in range(80)), n=2),
        make_attack([{"type": "login_success", "username": "root", "password": "p" * 500},
                     *[{"type": "command", "command": long_cmd}] * 60]),
        make_attack([{"type": "file_download", "url": "http://x/" + "a" * 900, "sha256": "b" * 64}] * 30),
        make_attack([{"type": "tunnel", "detail": "d" * 900}] * 30),
        make_attack([{"type": "admin_probe", "dst_port": 49222, "username": f"u{i}"} for i in range(40)]),
    ]
    for attack in attacks:
        for kind in ("opened", "updated", "escalated", "closed", "report"):
            assert len(format_attack(attack, kind)) < 4000, (attack["type"], kind)

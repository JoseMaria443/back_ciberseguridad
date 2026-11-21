import asyncio

from app.attacks.repository import SqliteRepository
from app.events.service import MAX_STORED_EVENTS, IngestService
from app.sensors.service import SensorService
from tests.helpers import Clock, FakeNotifier, ev


def setup(idle=1800):
    repo, fake, clock = SqliteRepository(":memory:"), FakeNotifier(), Clock()
    return repo, fake, clock, IngestService(repo, fake, idle_seconds=idle, clock=clock)


def test_same_type_same_ip_is_one_attack_and_other_type_is_another():
    async def run():
        repo, fake, clock, svc = setup()
        scan1 = await svc.ingest("s1", ev("connection", dst_port=22))
        scan2 = await svc.ingest("s1", ev("connection", dst_port=23))
        brute = await svc.ingest("s1", ev("login_failed", username="root", password="x"))
        other_ip = await svc.ingest("s1", ev("connection", ip="198.51.100.9", dst_port=22))
        other_sensor = await svc.ingest("s2", ev("connection", dst_port=22))
        await svc.drain()
        return scan1, scan2, brute, other_ip, other_sensor

    scan1, scan2, brute, other_ip, other_sensor = asyncio.run(run())
    assert scan1["attack_id"] == scan2["attack_id"]
    assert scan1["new_attack"] and not scan2["new_attack"]
    assert brute["attack_id"] != scan1["attack_id"] and brute["attack_label"] == "Fuerza bruta"
    assert other_ip["attack_id"] not in (scan1["attack_id"], brute["attack_id"])
    assert other_sensor["attack_id"] not in (scan1["attack_id"], other_ip["attack_id"])


def test_message_sequence_opened_updated_escalated():
    async def run():
        repo, fake, clock, svc = setup()
        for port in (21, 22, 23, 80, 443):
            await svc.ingest("s1", ev("connection", dst_port=port))
            await svc.drain()
        return fake.published

    kinds = [k for k, _ in asyncio.run(run())]
    # el 5.o puerto distinto dispara la deteccion de escaneo -> sube la severidad
    assert kinds == ["opened", "updated", "updated", "updated", "escalated"]


def test_burst_of_events_is_coalesced_into_one_message():
    async def run():
        repo, fake, clock, svc = setup()
        for i in range(50):
            await svc.ingest("s1", ev("login_failed", username=f"u{i}", password="x"))
        await svc.drain()
        return fake.published, fake.attacks[0]

    published, attack = asyncio.run(run())
    assert published == [("opened", 1)]
    assert attack["summary"]["attempts"] == 50     # el mensaje ya trae el estado final


def test_attack_closes_after_idle_and_new_activity_opens_a_new_one():
    async def run():
        repo, fake, clock, svc = setup(idle=1800)
        first = await svc.ingest("s1", ev("connection", dst_port=22))
        await svc.drain()
        clock.advance(1700)                       # aun no se cumplen los 30 min
        assert await svc.sweep() == []
        clock.advance(200)                        # 1900 s sin actividad
        second = await svc.ingest("s1", ev("connection", dst_port=22))
        closed = await svc.sweep()
        again = await svc.sweep()
        await svc.drain()
        return first, second, closed, again, fake, repo

    first, second, closed, again, fake, repo = asyncio.run(run())
    assert second["new_attack"] and second["attack_id"] != first["attack_id"]
    assert closed == [first["attack_id"]] and again == []        # se cierra una sola vez
    assert ("closed", first["attack_id"]) in fake.published
    assert repo.get_attack(first["attack_id"])["status"] == "closed"
    assert repo.get_attack(second["attack_id"])["status"] == "open"


def test_activity_keeps_attack_open():
    async def run():
        repo, fake, clock, svc = setup(idle=1800)
        ids = set()
        for _ in range(5):                        # un evento cada 20 min durante 100 min
            ids.add((await svc.ingest("s1", ev("login_failed", username="a")))["attack_id"])
            clock.advance(1200)
            await svc.sweep()
        await svc.drain()
        return ids

    assert len(asyncio.run(run())) == 1


def test_notify_ref_is_saved_for_later_edits():
    async def run():
        repo, fake, clock, svc = setup()
        res = await svc.ingest("s1", ev("connection", dst_port=22))
        await svc.drain()
        await svc.ingest("s1", ev("connection", dst_port=23))
        await svc.drain()
        return repo.get_attack(res["attack_id"]), fake.attacks

    attack, seen = asyncio.run(run())
    assert attack["notify_ref"] == f"ref-{attack['id']}"
    assert seen[1]["notify_ref"] == attack["notify_ref"]   # la 2.a publicacion ya trae la ref


def test_stored_events_are_capped_but_still_counted():
    async def run():
        repo, fake, clock, svc = setup()
        for i in range(MAX_STORED_EVENTS + 100):
            res = await svc.ingest("s1", ev("login_failed", username="a", password="b"))
        await svc.drain()
        return repo.get_attack(res["attack_id"], with_events=True, event_limit=5000)

    attack = asyncio.run(run())
    assert attack["event_count"] == MAX_STORED_EVENTS + 100
    assert len(attack["events"]) == MAX_STORED_EVENTS


def test_failing_notifier_does_not_break_ingest():
    class Broken(FakeNotifier):
        async def publish(self, kind, attack):
            raise RuntimeError("telegram caido")

    async def run():
        repo, clock = SqliteRepository(":memory:"), Clock()
        svc = IngestService(repo, Broken(), clock=clock)
        res = await svc.ingest("s1", ev("command", command="id"))
        await svc.drain()
        return res

    assert asyncio.run(run())["new_attack"]


def test_sensor_down_and_up_alerts_fire_once():
    async def run():
        repo, fake, clock = SqliteRepository(":memory:"), FakeNotifier(), Clock()
        sensors = SensorService(repo, fake, offline_after=300, clock=clock)
        sensors.heartbeat("s1", {"honeypot": "cowrie"})
        await sensors.check()
        clock.advance(400)
        await sensors.check()
        await sensors.check()                      # no repite el aviso
        sensors.heartbeat("s1")
        await sensors.check()
        return [k for k, _ in fake.system_events], sensors.list()[0]

    kinds, sensor = asyncio.run(run())
    assert kinds == ["sensor_down", "sensor_up"]
    assert sensor["online"] and sensor["info"] == {"honeypot": "cowrie"}

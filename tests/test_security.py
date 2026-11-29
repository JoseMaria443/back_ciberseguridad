import time

import jwt
import pytest
from fastapi.testclient import TestClient

from app.auth.tokens import issue_token
from app.main import create_app
from app.shared.config import Settings
from tests.helpers import FakeNotifier

SECRET = "k" * 40
SENSOR = {"X-API-Key": "clave-1"}
ADMIN = {"X-Admin-Key": "admin-secreta"}


def client(**overrides):
    base = dict(database_path=":memory:", sensor_keys={"s1": "clave-1", "s2": "clave-2"},
                admin_key="admin-secreta", jwt_secret=SECRET)
    base.update(overrides)
    return TestClient(create_app(Settings(**base), FakeNotifier()))


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_valid_jwt_grants_access_and_admin_key_still_works():
    with client() as c:
        token, _ = issue_token(SECRET, "ana", 5)
        assert c.get("/api/v1/attacks", headers=bearer(token)).status_code == 200
        assert c.get("/api/v1/attacks", headers=ADMIN).status_code == 200


@pytest.mark.parametrize("make", [
    lambda: issue_token(SECRET, "ana", 5, now=time.time() - 3600)[0],
    lambda: issue_token("otra" * 12, "ana", 5)[0],
    lambda: issue_token(SECRET, "ana", 5)[0][:-3] + "abc",
    lambda: jwt.encode({"sub": "x", "iss": "honeypot-api", "iat": 1, "exp": 9999999999}, None, algorithm="none"),
    lambda: jwt.encode({"sub": "x", "iat": int(time.time()), "exp": int(time.time()) + 60}, SECRET, algorithm="HS256"),
    lambda: "no.es.jwt",
])
def test_bad_tokens_are_rejected(make):
    with client() as c:
        r = c.get("/api/v1/attacks", headers=bearer(make()))
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"


def test_bearer_edge_cases():
    with client() as c:
        token, _ = issue_token(SECRET, "ana", 5)
        assert c.get("/api/v1/attacks", headers={"Authorization": f"Basic {token}"}).status_code == 401
        assert c.get("/api/v1/attacks", headers={"Authorization": "Bearer "}).status_code == 401
        assert c.get("/api/v1/attacks", headers={**bearer(token), "X-Admin-Key": "mala"}).status_code == 200
    with client(jwt_secret="") as c:
        assert c.get("/api/v1/attacks", headers=bearer(token)).status_code == 401


def test_without_admin_key_only_tokens_work():
    with client(admin_key="") as c:
        token, _ = issue_token(SECRET, "ana", 5)
        assert c.get("/api/v1/attacks", headers=bearer(token)).status_code == 200
        assert c.get("/api/v1/attacks", headers=ADMIN).status_code == 401
    with client(admin_key="", jwt_secret="") as c:
        assert c.get("/api/v1/attacks", headers=ADMIN).status_code == 503


def test_security_headers_on_every_kind_of_response():
    with client(max_body_bytes=100, rate_limit_read=1) as c:
        responses = [
            c.get("/health"),
            c.get("/api/v1/attacks", headers=ADMIN),
            c.get("/api/v1/attacks", headers=ADMIN),
            c.get("/api/v1/attacks"),
            c.post("/api/v1/events", headers=SENSOR, content=b"x" * 500),
        ]
        assert [r.status_code for r in responses] == [200, 200, 429, 401, 413]
        for r in responses:
            assert r.headers["x-content-type-options"] == "nosniff"
            assert r.headers["x-frame-options"] == "DENY"
            assert r.headers["referrer-policy"] == "no-referrer"
            assert "max-age" in r.headers["strict-transport-security"]
        for r in responses[1:]:
            assert r.headers["cache-control"] == "no-store"
            assert "default-src 'none'" in r.headers["content-security-policy"]


def test_docs_keep_working_without_the_strict_csp():
    with client() as c:
        r = c.get("/docs")
        assert r.status_code == 200 and "content-security-policy" not in r.headers
        assert r.headers["x-content-type-options"] == "nosniff"


def test_body_size_limit_declared_and_streamed():
    with client(max_body_bytes=200) as c:
        small = {"type": "connection", "src_ip": "203.0.113.5"}
        assert c.post("/api/v1/events", headers=SENSOR, json=small).status_code == 202
        big = {"type": "command", "src_ip": "203.0.113.5", "command": "a" * 500}
        assert c.post("/api/v1/events", headers=SENSOR, json=big).status_code == 413

        def chunks():
            for _ in range(10):
                yield b"x" * 100

        r = c.post("/api/v1/events", headers={**SENSOR, "Content-Type": "application/json"},
                   content=chunks())
        assert r.status_code == 413


def test_rate_limit_per_credential_with_retry_after():
    with client(rate_limit_ingest=3) as c:
        body = {"type": "connection", "src_ip": "203.0.113.5"}
        codes = [c.post("/api/v1/events", headers=SENSOR, json=body).status_code for _ in range(5)]
        assert codes == [202, 202, 202, 429, 429]
        blocked = c.post("/api/v1/events", headers=SENSOR, json=body)
        assert int(blocked.headers["retry-after"]) > 0
        assert c.post("/api/v1/events", headers={"X-API-Key": "clave-2"}, json=body).status_code == 202
        assert c.get("/health").status_code == 200


def test_read_and_login_rate_limits():
    with client(rate_limit_read=2, rate_limit_login=2) as c:
        assert [c.get("/api/v1/attacks", headers=ADMIN).status_code for _ in range(3)] == [200, 200, 429]
        other = {"X-Admin-Key": "otra"}
        assert c.get("/api/v1/attacks", headers=other).status_code == 401
        creds = {"username": "a", "password": "b"}
        assert [c.post("/api/v1/auth/login", json=creds).status_code for _ in range(3)] == [503, 503, 429]


def test_fixed_window_resets_and_is_bounded():
    from app.shared.security import FixedWindow
    now = [0.0]
    w = FixedWindow(2, 60, max_keys=3, clock=lambda: now[0])
    assert [w.hit("a") for _ in range(3)] == [0, 0, 61]
    now[0] = 61
    assert w.hit("a") == 0
    for i in range(10):
        w.hit(f"k{i}")
    assert len(w._entries) == 3


@pytest.mark.parametrize("path", [
    "/api/v1/attacks/0", "/api/v1/attacks/-5", "/api/v1/attacks/99999999999999999999",
    "/api/v1/attacks/abc", "/api/v1/attacks/99999999999999999999/report",
    "/api/v1/attacks?ip=999.1.1.1", "/api/v1/attacks?ip=" + "1" * 60,
    "/api/v1/attacks?sensor=a%20b", "/api/v1/attacks?sensor=" + "a" * 65,
    "/api/v1/attacks?offset=99999999999999999999", "/api/v1/attacks?offset=-1",
    "/api/v1/attacks?limit=0", "/api/v1/attacks?limit=201", "/api/v1/attacks?min_severity=9",
    "/api/v1/attacks?type=" + "x" * 40, "/api/v1/attacks?period=" + "9" * 40,
    "/api/v1/reports?period=" + "9" * 40, "/api/v1/attacks?status=todo",
])
def test_query_and_path_validation_returns_422_never_500(path):
    with client() as c:
        assert c.get(path, headers=ADMIN).status_code == 422


def test_valid_queries_still_work():
    with client() as c:
        for path in ("/api/v1/attacks?ip=203.0.113.5&sensor=s1&type=recon&limit=10&offset=0&period=24h",
                     "/api/v1/attacks?ip=2001:db8::1", "/api/v1/reports?period=7d",
                     "/api/v1/stats/overview", "/api/v1/stats/compare"):
            assert c.get(path, headers=ADMIN).status_code == 200, path
        assert c.get("/api/v1/attacks/1", headers=ADMIN).status_code == 404
        assert c.get("/api/v1/attacks/1/report", headers=ADMIN).status_code == 404


def test_event_validation_rejects_hostile_payloads():
    with client() as c:
        bad = [
            {"type": "nope", "src_ip": "203.0.113.5"},
            {"type": "connection", "src_ip": "no-ip"},
            {"type": "connection", "src_ip": "203.0.113.5", "extra": 1},
            {"type": "connection", "src_ip": "203.0.113.5", "dst_port": 70000},
            {"type": "command", "src_ip": "203.0.113.5", "command": "a" * 1001},
            {"type": "file_download", "src_ip": "203.0.113.5", "sha256": "zz"},
            {"type": "login_failed", "src_ip": "203.0.113.5", "password": "p" * 129},
        ]
        for body in bad:
            assert c.post("/api/v1/events", headers=SENSOR, json=body).status_code == 422, body
        assert c.post("/api/v1/events", headers=SENSOR, content=b"{no json").status_code == 422


def test_cors_only_for_configured_origins():
    with client(cors_origins=frozenset({"https://front.example"})) as c:
        ok = c.options("/api/v1/attacks", headers={
            "Origin": "https://front.example", "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization"})
        assert ok.headers["access-control-allow-origin"] == "https://front.example"
        assert "x-content-type-options" in ok.headers
        bad = c.options("/api/v1/attacks", headers={
            "Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
        assert "access-control-allow-origin" not in bad.headers
    with client() as c:
        r = c.get("/health", headers={"Origin": "https://front.example"})
        assert "access-control-allow-origin" not in r.headers

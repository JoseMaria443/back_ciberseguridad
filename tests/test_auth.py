"""Login del dashboard con roles de PostgreSQL.

Las pruebas unitarias usan un conector falso. Las de integracion usan un PostgreSQL real
(con autenticacion por contrasena) si existe TEST_DATABASE_URL con un superusuario:
    TEST_DATABASE_URL=postgresql://postgres:clave@127.0.0.1:5432/honeytest pytest tests/test_auth.py
"""
import os

import pytest

psycopg = pytest.importorskip("psycopg")
from fastapi.testclient import TestClient  # noqa: E402
from psycopg.conninfo import conninfo_to_dict  # noqa: E402

from app.auth.service import DashboardAuth, LoginLimiter  # noqa: E402
from app.auth.tokens import verify_token  # noqa: E402
from app.main import create_app  # noqa: E402
from app.shared.config import Settings  # noqa: E402
from tests.helpers import FakeNotifier  # noqa: E402

URL = "postgresql://svc.proj123:secreto@pooler.example.com:5432/postgres"
SECRET = "s" * 40


class FakeConn:
    def __init__(self, member):
        self.member, self.closed = member, False

    def execute(self, sql, params=()):
        self.params = params
        return self

    def fetchone(self):
        return (self.member,)

    def close(self):
        self.closed = True


class FakeDb:
    def __init__(self, member=True, error=None, svc_error=None):
        self.member, self.error, self.svc_error = member, error, svc_error
        self.calls, self.conns = [], []

    def __call__(self, conninfo):
        self.calls.append(conninfo)
        user = conninfo_to_dict(conninfo).get("user")
        if user == "svc.proj123":
            if self.svc_error:
                raise self.svc_error
            conn = FakeConn(self.member)
        else:
            if self.error:
                raise self.error
            conn = FakeConn(True)
        self.conns.append(conn)
        return conn


def make_client(db, *, admin="admin-secreta", url=URL, max_attempts=5):
    settings = Settings(database_path=":memory:", database_url=None, admin_key=admin,
                        sensor_keys={"s1": "k"}, jwt_secret=SECRET)
    app = create_app(settings, FakeNotifier())
    client = TestClient(app)
    client.__enter__()
    app.state.dashboard_auth = (
        DashboardAuth(url, "dashboard_admins", connect=db,
                      limiter=LoginLimiter(max_attempts, 300)) if url else None)
    return client


def login(client, user="analista_1", password="clave-larga"):
    return client.post("/api/v1/auth/login", json={"username": user, "password": password})


def test_login_ok_checks_membership_then_password_and_closes_connections():
    db = FakeDb(member=True)
    r = login(make_client(db))
    body = r.json()
    assert r.status_code == 200 and body["token_type"] == "bearer" and body["expires_in"] == 1800
    assert "admin_api_key" not in body
    assert verify_token(SECRET, body["access_token"])["sub"] == "analista_1"
    assert len(db.calls) == 2 and all(c.closed for c in db.conns)
    assert db.conns[0].params == ("dashboard_admins", "analista_1")
    assert conninfo_to_dict(db.calls[0])["user"] == "svc.proj123"
    info = conninfo_to_dict(db.calls[1])
    assert info["user"] == "analista_1.proj123" and info["password"] == "clave-larga"
    assert info["host"] == "pooler.example.com" and info["dbname"] == "postgres"


def test_unknown_or_non_member_role_is_401_and_never_reaches_the_pooler_auth():
    db = FakeDb(member=False)
    r = login(make_client(db))
    assert r.status_code == 401
    assert len(db.calls) == 1


def test_wrong_password_is_401():
    bad = psycopg.OperationalError('FATAL:  password authentication failed for user "x"')
    assert login(make_client(FakeDb(error=bad))).status_code == 401


def test_classification_of_server_errors():
    rejected = [
        'FATAL:  password authentication failed for user "x"',
        "FATAL:  Tenant or user not found",
        "FATAL:  (EAUTHQUERY) user not found in the database connection to server at "
        "\"1.2.3.4\", port 5432 failed: FATAL: (ECIRCUITBREAKER) failed to retrieve "
        "database credentials after multiple attempts, new connections are temporarily blocked",
        'FATAL:  role "x" does not exist',
    ]
    unavailable = [
        "FATAL: (ECIRCUITBREAKER) failed to retrieve database credentials after multiple "
        "attempts, new connections are temporarily blocked",
        "FATAL:  remaining connection slots are reserved",
        "FATAL:  Max client connections reached",
        "connection failed: Network is unreachable",
        "connection timeout expired",
        "could not translate host name",
    ]
    for text in rejected:
        assert login(make_client(FakeDb(error=psycopg.OperationalError(text)))).status_code == 401, text
    for text in unavailable:
        assert login(make_client(FakeDb(error=psycopg.OperationalError(text)))).status_code == 503, text


def test_service_account_failure_is_503():
    err = psycopg.OperationalError("connection failed: Connection refused")
    r = login(make_client(FakeDb(svc_error=err)))
    assert r.status_code == 503 and "refused" not in r.text.lower()


def test_empty_or_oversized_credentials_never_touch_the_database():
    db = FakeDb()
    c = make_client(db)
    for user, pw in [("", "x"), ("x", ""), ("u" * 64, "x"), ("u", "p" * 257), ("u\x00", "x")]:
        assert login(c, user, pw).status_code == 401
    assert db.calls == []


def test_username_cannot_inject_connection_parameters():
    db = FakeDb()
    login(make_client(db), user="evil host=attacker.example dbname=other", password="p w'd")
    info = conninfo_to_dict(db.calls[1])
    assert info["host"] == "pooler.example.com" and info["dbname"] == "postgres"
    assert info["user"] == "evil host=attacker.example dbname=other.proj123"
    assert info["password"] == "p w'd"


def test_rate_limit_per_user_and_reset_on_success():
    bad = psycopg.OperationalError("FATAL:  password authentication failed")
    db = FakeDb(error=bad)
    c = make_client(db, max_attempts=3)
    assert [login(c, "ana").status_code for _ in range(3)] == [401, 401, 401]
    blocked = login(c, "ana")
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) > 0
    assert len(db.calls) == 6
    assert login(c, "luis").status_code == 401
    db.error = None
    c2 = make_client(db, max_attempts=3)
    db.error = bad
    login(c2, "ana"); login(c2, "ana")
    db.error = None
    assert login(c2, "ana").status_code == 200
    db.error = bad
    assert [login(c2, "ana").status_code for _ in range(3)] == [401, 401, 401]


def test_limiter_window_expires_and_is_bounded():
    now = [0.0]
    lim = LoginLimiter(2, 60, clock=lambda: now[0])
    lim.fail("a"); lim.fail("a")
    with pytest.raises(Exception):
        lim.check("a")
    now[0] = 61
    lim.check("a")
    for i in range(6000):
        lim.fail(f"user{i}")
    assert len(lim._users) <= 5000


def test_global_limit_blocks_username_spraying():
    now = [0.0]
    lim = LoginLimiter(5, 300, global_max=10, clock=lambda: now[0])
    for i in range(10):
        lim.fail(f"user{i}")
    with pytest.raises(Exception):
        lim.check("otro-usuario-nuevo")


def test_unconfigured_login_fails_closed():
    assert login(make_client(FakeDb(), url=None)).status_code == 503
    c = make_client(FakeDb())
    c.app.state.settings = Settings(database_path=":memory:", admin_key="a", jwt_secret="corto")
    assert login(c).status_code == 503


def test_password_is_never_echoed_nor_logged(caplog):
    err = psycopg.OperationalError("FATAL:  password authentication failed; MI-CLAVE-1234")
    with caplog.at_level("WARNING", logger="honeypot.auth"):
        r = login(make_client(FakeDb(error=err)), password="MI-CLAVE-1234")
    assert "MI-CLAVE-1234" not in r.text and "MI-CLAVE-1234" not in caplog.text
    assert "password authentication failed" in caplog.text


def test_httpx_logs_do_not_print_telegram_token():
    import logging
    import app.main  # noqa: F401
    assert logging.getLogger("httpx").level >= logging.WARNING


# ---------------- integracion con PostgreSQL real ----------------
PG_URL = os.getenv("TEST_DATABASE_URL")


@pytest.fixture
def pg_login():
    if not PG_URL:
        pytest.skip("define TEST_DATABASE_URL (superusuario con contrasena) para integracion")
    from psycopg.conninfo import make_conninfo
    admin = psycopg.connect(PG_URL, autocommit=True)
    roles = ("dashboard_admins", "analista_ok", "analista_fuera", "otro_grupo")
    for r in roles:
        admin.execute(f'DROP ROLE IF EXISTS "{r}"')
    admin.execute("CREATE ROLE dashboard_admins NOLOGIN")
    admin.execute("CREATE ROLE analista_ok LOGIN PASSWORD 'clave-ok-123' NOSUPERUSER")
    admin.execute("CREATE ROLE analista_fuera LOGIN PASSWORD 'clave-fuera-1' NOSUPERUSER")
    admin.execute("GRANT dashboard_admins TO analista_ok")
    try:
        psycopg.connect(make_conninfo(PG_URL, user="analista_ok", password="mala"), connect_timeout=5)
        pytest.skip("el servidor esta en modo trust: no valida contrasenas")
    except psycopg.OperationalError:
        pass
    settings = Settings(database_path=":memory:", database_url=PG_URL, admin_key="admin-secreta",
                        jwt_secret=SECRET)
    app = create_app(settings, FakeNotifier())
    with TestClient(app) as client:
        yield client
    for r in roles:
        admin.execute(f'DROP ROLE IF EXISTS "{r}"')
    admin.close()


def test_pg_real_member_ok(pg_login):
    r = login(pg_login, "analista_ok", "clave-ok-123")
    assert r.status_code == 200 and verify_token(SECRET, r.json()["access_token"])["sub"] == "analista_ok"


def test_pg_real_wrong_password_and_unknown_role(pg_login):
    assert login(pg_login, "analista_ok", "mala").status_code == 401
    assert login(pg_login, "no_existe", "x").status_code == 401


def test_pg_real_valid_role_outside_group_is_401(pg_login):
    assert login(pg_login, "analista_fuera", "clave-fuera-1").status_code == 401


def test_pg_real_superuser_is_not_automatically_a_dashboard_user(pg_login):
    info = conninfo_to_dict(PG_URL)
    r = login(pg_login, info["user"], info.get("password", ""))
    assert r.status_code == 401                    # superusuario != miembro del grupo

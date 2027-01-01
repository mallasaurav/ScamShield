import socket
import sqlite3
from pathlib import Path
import pytest
import joblib
import numpy as np
import detection
from app import create_app, PAGES

HEAD = {"X-ScamShield": "1"}


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "test.db")})


def browser(app):
    client = app.test_client()
    client.get("/")
    return client


@pytest.mark.parametrize("page", PAGES)
def test_page(app, page):
    response = app.test_client().get("/" + page)
    assert response.status_code == 200
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


@pytest.mark.parametrize(
    "points,level",
    [
        (0, "Low"),
        (29, "Low"),
        (30, "Medium"),
        (64, "Medium"),
        (65, "High"),
        (150, "High"),
    ],
)
def test_thresholds(points, level):
    answer = detection.result([(points, "reason")])
    assert answer["level"] == level and answer["score"] == min(100, points)


def test_rules():
    assert detection.message("Dinner at six?")["score"] == 0
    assert detection.message("URGENT! verify your OTP")["level"] == "High"
    assert detection.message("urgent URGENT")["score"] == 25


def test_offline(monkeypatch):
    def deny(*args):
        pytest.fail("Network request")

    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(socket, "socket", deny)
    assert detection.url("http://safe.example@192.0.2.1/login")["level"] == "High"
    assert detection.url("https://example.org")["score"] == 0
    assert detection.url("bit.ly/test")["level"] == "Medium"


@pytest.mark.parametrize(
    "value",
    [
        "javascript:alert(1)",
        "file:///tmp",
        "ftp://example.org",
        "https://[",
        "https://a.b:99999",
        "a b",
        "x" * 2049,
        {},
        None,
        "",
    ],
)
def test_invalid(app, value):
    assert (
        browser(app).post("/api/url", json={"value": value}, headers=HEAD).status_code
        == 400
    )


def test_privacy(app):
    a, b = browser(app), browser(app)
    raw = "<script>private-123</script>"

    def post(save):
        return a.post("/api/message", json={"value": raw, "save": save}, headers=HEAD)

    path = "/api/history"
    assert raw.encode() not in post(False).data
    assert a.get(path, headers=HEAD).json == []
    assert post(True).status_code == 200
    assert raw.encode() not in Path(app.config["DATABASE"]).read_bytes()
    (row,) = a.get(path, headers=HEAD).json
    assert set(row) == {"id", "kind", "created", "score"}
    target = path + "/" + str(row["id"])
    assert b.delete(target, headers=HEAD).json == []
    assert a.get(path, headers=HEAD).json == [row]
    assert a.delete(target, headers=HEAD).json == []
    post(True)
    assert a.delete(path, headers=HEAD).json == []


def test_limits(app):
    c = browser(app)
    assert c.delete("/api/history").status_code == 403
    assert (
        c.post("/api/message", headers=HEAD, json={"value": "a" * 10001}).status_code
        == 400
    )
    assert (
        c.post("/api/message", headers=HEAD, json={"value": "a" * 70000}).status_code
        == 413
    )
    with sqlite3.connect(app.config["DATABASE"]) as db:
        db.execute("INSERT INTO scans(owner,created) VALUES ('old',0)")
    c.get("/api/history", headers=HEAD)
    with sqlite3.connect(app.config["DATABASE"]) as db:
        assert not db.execute("SELECT * FROM scans").fetchall()


def test_model_if_installed():
    path = Path("instance/model.joblib")
    if not path.exists():
        pytest.skip("Rules-only installation")
    model = joblib.load(path)
    assert list(model.classes_) == ["ham", "spam"]
    assert np.isfinite(model[-1].coef_).all()
    assert np.isfinite(model.predict_proba(["hello", "claim a free prize"])).all()
    assert detection.message("Free entry win a prize call now", model)["score"] > 35


@pytest.mark.parametrize(
    "value",
    [
        "mailto:me@example.org",
        "example.org..",
        "https://[::1]example.org",
        "//example.org",
        "javascript://example.org",
    ],
)
def test_ambiguous_addresses(value):
    with pytest.raises(ValueError):
        detection.url(value)


def test_nested_address():
    assert detection.url("example.org/?next=https://example.com")["score"] == 0


def test_rate_limits(app):
    app.config.update(SESSION_LIMIT=1, GLOBAL_LIMIT=2)
    first = browser(app)
    assert first.get("/api/history", headers=HEAD).status_code == 200
    limited = first.get("/api/history", headers=HEAD)
    assert limited.status_code == 429 and limited.headers["Retry-After"] == "60"
    assert browser(app).get("/api/history", headers=HEAD).status_code == 200
    assert browser(app).get("/api/history", headers=HEAD).status_code == 429
    assert first.get("/health").json["status"] == "ok"


def test_database_failure(app, tmp_path):
    client = browser(app)
    app.config["DATABASE"] = str(tmp_path)
    assert client.get("/health").status_code == 503
    assert client.get("/api/history", headers=HEAD).status_code == 503
    assert (
        client.post("/api/message", headers=HEAD, json={"value": "Hello"}).status_code
        == 200
    )


def test_history_cap(app):
    import time

    client = browser(app)
    with client.session_transaction() as session:
        owner = session["owner"]
    with sqlite3.connect(app.config["DATABASE"]) as db:
        db.executemany(
            "INSERT INTO scans(owner,kind,score,created) VALUES(?,?,?,?)",
            [(owner, "message", 0, int(time.time()))] * 500,
        )
    client.post("/api/url", headers=HEAD, json={"value": "example.org", "save": True})
    rows = client.get("/api/history", headers=HEAD).json
    assert len(rows) == 500 and rows[0]["kind"] == "url" and rows[-1]["id"] == 2


def test_bad_dataset():
    from train import train

    with pytest.raises(ValueError, match="checksum"):
        train(b"wrong archive")


def test_malformed_input(app):
    c = browser(app)
    for value in ["\ud800", "   ", 123, []]:
        assert (
            c.post("/api/message", headers=HEAD, json={"value": value}).status_code
            == 400
        )
    assert (
        c.post(
            "/api/message", headers=HEAD, data="{", content_type="application/json"
        ).status_code
        == 400
    )

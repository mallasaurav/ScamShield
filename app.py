import os, secrets, sqlite3, time, threading
from collections import Counter
from pathlib import Path
from contextlib import closing
from flask import Flask, request, session, render_template, jsonify, abort
import joblib
import detection

PAGES = {
    "": "Home",
    "message": "Message Scanner",
    "url": "URL Scanner",
    "analytics": "Analytics",
    "history": "Scan History",
    "about": "About",
}


def create_app(config=None):
    app = Flask(__name__)
    folder = Path(app.instance_path)
    folder.mkdir(exist_ok=True)
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.getenv("DATABASE", str(folder / "history.db")),
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_LIMIT=60,
        GLOBAL_LIMIT=600,
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE") == "1",
        MAX_CONTENT_LENGTH=65536,
    )
    app.config.update(config or {})
    try:
        model = joblib.load(folder / "model.joblib")
    except FileNotFoundError:
        model = None

    def connect():
        db = sqlite3.connect(app.config["DATABASE"])
        db.row_factory = sqlite3.Row
        return db

    with closing(connect()) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT,owner TEXT,kind TEXT,score INTEGER,created INTEGER)"
        )
        db.execute("CREATE INDEX IF NOT EXISTS owners ON scans(owner,id)")

        db.execute("CREATE INDEX IF NOT EXISTS expiry ON scans(created)")

    # Bounded, per-process counters. No client address or submitted content.
    counts = Counter()
    lock = threading.Lock()
    minute = int(time.monotonic() // 60)

    @app.after_request
    def headers(response):
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            }
        )
        return response

    @app.errorhandler(413)
    def large(error):
        return jsonify(error="Input too large."), 413

    @app.errorhandler(sqlite3.Error)
    def unavailable(error):
        return jsonify(error="History unavailable. Try again or disable saving."), 503

    @app.get("/health")
    def health():
        with closing(connect()) as db:
            db.execute("SELECT id FROM scans LIMIT 1")
        return {"status": "ok", "mode": "ml" if model is not None else "rules"}

    @app.get("/")
    @app.get("/<page>")
    def index(page=""):
        if page not in PAGES:
            abort(404)
        if "owner" not in session:
            session["owner"] = secrets.token_hex(24)
        return render_template(
            "index.html", pages=PAGES, page=page, ml=model is not None
        )

    @app.before_request
    def protect():
        nonlocal minute
        if not request.path.startswith("/api/"):
            return
        if "owner" not in session or request.headers.get("X-ScamShield") != "1":
            return jsonify(error="Refresh the page and allow cookies."), 403

        with lock:
            now = int(time.monotonic() // 60)
            if now != minute:
                counts.clear()
                minute = now
            owner = session["owner"]
            if (
                counts[owner] >= app.config["SESSION_LIMIT"]
                or counts["total"] >= app.config["GLOBAL_LIMIT"]
            ):
                return (
                    jsonify(error="Request limit reached. Retry in a minute."),
                    429,
                    {"Retry-After": "60"},
                )
            counts[owner] += 1
            counts["total"] += 1

    @app.post("/api/<kind>")
    def scan(kind):
        data = request.get_json(silent=True)
        raw = data.get("value") if isinstance(data, dict) else None
        if (
            kind not in ("message", "url")
            or not isinstance(raw, str)
            or not raw.strip()
            or len(raw) > (10000 if kind == "message" else 2048)
        ):
            return jsonify(error="Enter valid input within the character limit."), 400
        try:
            raw.encode()
        except UnicodeError:
            return jsonify(error="Invalid Unicode input."), 400
        try:
            answer = (
                detection.message(raw.strip(), model)
                if kind == "message"
                else detection.url(raw.strip())
            )
        except ValueError:
            return jsonify(error="Enter a valid domain or HTTP(S) URL."), 400
        if data.get("save") is True:
            owner = session["owner"]
            with closing(connect()) as db, db:
                db.execute(
                    "INSERT INTO scans(owner,kind,score,created) VALUES(?,?,?,?)",
                    (owner, kind, answer["score"], int(time.time())),
                )
                db.execute(
                    "DELETE FROM scans WHERE owner=? AND id NOT IN (SELECT id FROM scans WHERE owner=? ORDER BY id DESC LIMIT 500)",
                    (owner, owner),
                )
        return answer

    @app.get("/api/history")
    @app.delete("/api/history")
    @app.delete("/api/history/<int:item>")
    def history(item=None):
        owner = session["owner"]
        with closing(connect()) as db, db:
            db.execute(
                "DELETE FROM scans WHERE created<?", (int(time.time()) - 30 * 86400,)
            )
            if request.method == "DELETE":
                if item is None:
                    db.execute("DELETE FROM scans WHERE owner=?", (owner,))
                elif item < 2**63:
                    db.execute(
                        "DELETE FROM scans WHERE owner=? AND id=?", (owner, item)
                    )
            return jsonify(
                [
                    dict(row)
                    for row in db.execute(
                        "SELECT id,kind,score,created FROM scans WHERE owner=? ORDER BY id DESC",
                        (owner,),
                    )
                ]
            )

    return app

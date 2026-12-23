"""Flask web application (managed-server demonstration mode).

The server process handles plaintext during upload/download and can access an
unlocked identity while an operation is running. Werkzeug may spool multipart
uploads to temporary storage, and downloads are held in a private temporary
file-like object until integrity verification completes. Therefore this mode is
NOT zero-knowledge and does NOT promise that plaintext never touches disk.

For end-to-end confidentiality against the server operator, use the CLI/library
on the client and use the vault only as a ciphertext store. Keep this web app on
localhost or behind authenticated TLS; the built-in server is for development.
"""
from __future__ import annotations

import hmac
import os
import secrets
import sqlite3
import tempfile
import time
from collections import defaultdict

from flask import (Flask, abort, flash, g, redirect, render_template, request, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from . import core, keys, selector, storage, vault
from .errors import PQCloudError
from .primitives import pq_available
from .suites import SUITES

_PROFILE = None


def _profile():
    global _PROFILE
    if _PROFILE is None:
        _PROFILE = selector.calibrate()
    return _PROFILE


def create_app(data_dir: str | None = None, scrypt_n: int = keys.DEFAULT_SCRYPT_N) -> Flask:
    data_dir = os.path.abspath(data_dir or os.environ.get("PQCLOUD_DATA", "./data"))
    os.makedirs(os.path.join(data_dir, "identities"), exist_ok=True)
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=int(os.environ.get("PQCLOUD_MAX_UPLOAD", 512 * 1024 * 1024)),
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=os.environ.get("PQCLOUD_HTTPS") == "1")
    kp = os.path.join(data_dir, "secret.key")
    if not os.path.exists(kp):
        try:
            fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:  # another worker initialized the application concurrently
            fd = None
        if fd is not None:
            with os.fdopen(fd, "w", encoding="ascii") as f:
                f.write(secrets.token_hex(32))
                f.flush()
                os.fsync(f.fileno())
    # Another worker may have won O_EXCL and still be flushing the newly-created
    # file. Briefly retry before treating an empty file as corruption.
    secret_key = ""
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        try:
            with open(kp, encoding="ascii") as key_file:
                secret_key = key_file.read().strip()
        except FileNotFoundError:
            secret_key = ""
        if len(secret_key) == 64 and all(c in "0123456789abcdef" for c in secret_key):
            break
        time.sleep(0.025)
    if len(secret_key) != 64 or any(c not in "0123456789abcdef" for c in secret_key):
        raise RuntimeError("PQCLOUD secret.key is missing or invalid; remove it and restart to regenerate")
    app.secret_key = secret_key
    db_path = os.path.join(data_dir, "app.db")
    st = (storage.S3Storage(os.environ["PQCLOUD_S3_BUCKET"], endpoint_url=os.environ.get("PQCLOUD_S3_ENDPOINT"))
          if os.environ.get("PQCLOUD_S3_BUCKET") else storage.LocalStorage(os.path.join(data_dir, "store")))
    V = vault.Vault(st)
    fails: dict = defaultdict(list)
    key_fails: dict = defaultdict(list)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(db_path)
            g.db.row_factory = sqlite3.Row
        return g.db

    with sqlite3.connect(db_path) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, fp TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS objects(oid TEXT PRIMARY KEY, owner TEXT NOT NULL, label TEXT, suite TEXT, size INTEGER, created INTEGER);
        CREATE TABLE IF NOT EXISTS access(oid TEXT, username TEXT, PRIMARY KEY(oid, username));""")

    @app.teardown_appcontext
    def _close(_):
        d = g.pop("db", None)
        if d:
            d.close()

    @app.after_request
    def _headers(r):
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Cache-Control"] = "no-store"
        r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"
        if app.config.get("SESSION_COOKIE_SECURE"):
            r.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return r

    def csrf():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    app.jinja_env.globals["csrf"] = csrf

    @app.before_request
    def _check_csrf():
        if request.method == "POST" and not hmac.compare_digest(request.form.get("_csrf", ""), session.get("csrf", "x")):
            abort(400, "bad CSRF token")

    def me():
        u = session.get("user")
        return db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone() if u else None

    def login_required(f):
        from functools import wraps

        @wraps(f)
        def w(*a, **k):
            if not me():
                return redirect(url_for("auth"))
            return f(*a, **k)
        return w

    def id_path(u):
        return os.path.join(data_dir, "identities", u + ".id")

    def pub_of(u):
        row = db().execute("SELECT fp FROM users WHERE username=?", (u,)).fetchone()
        return V.lookup(row["fp"]) if row else None

    def unlock(u, passphrase):
        # Process-local throttling protects costly scrypt checks from casual brute
        # force. Production deployments should use a shared limiter (e.g. Redis)
        # so limits are consistent across workers and hosts.
        attempt_key = ("key:" + u, request.remote_addr)
        now = time.time()
        key_fails[attempt_key] = [t for t in key_fails[attempt_key] if now - t < 900]
        if len(key_fails[attempt_key]) >= 5:
            return None
        try:
            ident = keys.load_private(id_path(u), passphrase)
            key_fails.pop(attempt_key, None)
            return ident
        except PQCloudError:
            key_fails[attempt_key].append(now)
            return None

    def can_access(oid, u):
        return db().execute("SELECT 1 FROM access WHERE oid=? AND username=?", (oid, u)).fetchone() is not None

    def owner_of(oid):
        r = db().execute("SELECT * FROM objects WHERE oid=?", (oid,)).fetchone()
        return r

    # ------------------------------------------------------------------ auth
    @app.route("/", methods=["GET", "POST"])
    def auth():
        if request.method == "POST":
            u, pw = request.form.get("username", "").strip().lower(), request.form.get("password", "")
            key = (u, request.remote_addr)
            now = time.time()
            fails[key] = [t for t in fails[key] if now - t < 900]
            if request.form.get("mode") == "register":
                kpw = request.form.get("key_passphrase", "")
                if not (3 <= len(u) <= 32 and u.replace("_", "").isalnum()):
                    flash("Username: 3-32 letters/digits/underscore.")
                elif len(pw) < 10 or len(kpw) < 10 or pw == kpw:
                    flash("Login password and key passphrase must each be >= 10 characters and different.")
                elif db().execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                    flash("Username taken.")
                else:
                    ident = keys.generate_identity(u, pq=pq_available())
                    keys.save_private(ident, id_path(u), kpw, scrypt_n=scrypt_n)
                    V.register(ident.public)
                    db().execute("INSERT INTO users VALUES(?,?,?)", (u, generate_password_hash(pw), ident.fingerprint))
                    db().commit()
                    session.clear()
                    session["user"] = u
                    return redirect(url_for("dashboard"))
            else:
                if len(fails[key]) >= 5:
                    flash("Too many failed attempts. Try again in 15 minutes.")
                else:
                    row = db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
                    if row and check_password_hash(row["pw_hash"], pw):
                        fails.pop(key, None)
                        session.clear()
                        session["user"] = u
                        return redirect(url_for("dashboard"))
                    fails[key].append(now)
                    flash("Invalid credentials.")
        return render_template("auth.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("auth"))

    # ------------------------------------------------------------------ dashboard
    @app.get("/dashboard")
    @login_required
    def dashboard():
        u = me()["username"]
        objs = db().execute("""SELECT o.*, (o.owner=?) AS mine FROM objects o JOIN access a ON a.oid=o.oid
                               WHERE a.username=? ORDER BY o.created DESC""", (u, u)).fetchall()
        shares = {o["oid"]: [r["username"] for r in db().execute("SELECT username FROM access WHERE oid=?", (o["oid"],))] for o in objs}
        users = [r["username"] for r in db().execute("SELECT username FROM users WHERE username<>? ORDER BY username", (u,))]
        return render_template("dashboard.html", user=u, objs=objs, shares=shares, users=users, suites=list(SUITES),
                               pq=pq_available(), fp=me()["fp"])

    @app.post("/upload")
    @login_required
    def upload():
        u = me()["username"]
        f = request.files.get("file")
        ident = unlock(u, request.form.get("key_passphrase", ""))
        if not f or not f.filename:
            flash("Choose a file.")
        elif not ident:
            flash("Wrong key passphrase or key-unlock rate limit reached.")
        else:
            # The request framework may itself spool multipart bytes, but this
            # route no longer creates a second plaintext copy with FileStorage.save().
            # The vault encrypts directly from the stream into a ciphertext temp file.
            try:
                size = int(request.content_length or 0)
                rc = [pub_of(x) for x in request.form.getlist("recipients") if pub_of(x)]
                suite = request.form.get("suite", "auto")
                chunk = None
                if suite == "auto":
                    # request.content_length includes multipart framing, so this is
                    # deliberately approximate; the actual plaintext size is stored below.
                    years = float(request.form.get("lifetime_years") or 1)
                    d = selector.select(selector.Context(size, years, len(rc) + 1), _profile())
                    suite, chunk = d.suite, d.chunk_size
                    flash("Selector: " + "; ".join(d.rationale))
                safe_label = secure_filename(f.filename) or "file"
                oid = V.upload_stream(f.stream, ident, rc, suite=suite, chunk_size=chunk, label=safe_label)
                meta = V.meta(oid)
                size = int(meta.get("plaintext_bytes", size))
                db().execute("INSERT INTO objects VALUES(?,?,?,?,?,?)",
                             (oid, u, safe_label, suite, size, int(time.time())))
                for x in {u} | {p.name for p in rc}:
                    db().execute("INSERT OR IGNORE INTO access VALUES(?,?)", (oid, x))
                db().commit()
                flash(f"Encrypted and stored ({suite}).")
            except (PQCloudError, ValueError, OSError) as exc:
                db().rollback()
                flash(f"Upload refused: {exc}")
        return redirect(url_for("dashboard"))

    @app.post("/download/<oid>")
    @login_required
    def download(oid):
        u = me()["username"]
        o = owner_of(oid)
        if not o or not can_access(oid, u):
            abort(404)
        ident = unlock(u, request.form.get("key_passphrase", ""))
        if not ident:
            flash("Wrong key passphrase.")
            return redirect(url_for("dashboard"))
        out = tempfile.TemporaryFile(mode="w+b")
        try:
            V.download_to_stream(oid, ident, out, core.Policy(require_pq=request.form.get("require_pq") == "1"))
            out.seek(0)
        except (PQCloudError, OSError, ValueError) as exc:
            out.close()
            flash(f"Refused: {exc}")
            return redirect(url_for("dashboard"))
        resp = send_file(out, as_attachment=True, download_name=o["label"] or "file")
        resp.call_on_close(out.close)
        return resp

    def _owner_action(oid):
        u = me()["username"]
        o = owner_of(oid)
        if not o or o["owner"] != u:
            abort(403)
        ident = unlock(u, request.form.get("key_passphrase", ""))
        if not ident:
            flash("Wrong key passphrase.")
        return o, ident

    @app.post("/share/<oid>")
    @login_required
    def share(oid):
        o, ident = _owner_action(oid)
        if ident:
            names = [x for x in request.form.getlist("recipients") if pub_of(x)]
            V.share(oid, ident, [pub_of(x) for x in names])
            for x in names:
                db().execute("INSERT OR IGNORE INTO access VALUES(?,?)", (oid, x))
            db().commit()
            flash("Shared (file key re-wrapped; ciphertext unchanged).")
        return redirect(url_for("dashboard"))

    @app.post("/revoke/<oid>")
    @login_required
    def revoke(oid):
        o, ident = _owner_action(oid)
        if ident:
            target = request.form.get("target", "")
            hard = request.form.get("hard") == "1"
            if target == o["owner"] or not pub_of(target):
                flash("Cannot revoke that user.")
            elif hard:
                keep = [pub_of(r["username"]) for r in db().execute("SELECT username FROM access WHERE oid=? AND username<>?", (oid, target))]
                new = V.rotate(oid, ident, keep)
                db().execute("UPDATE objects SET oid=? WHERE oid=?", (new, oid))
                db().execute("UPDATE access SET oid=? WHERE oid=?", (new, oid))
                db().execute("DELETE FROM access WHERE oid=? AND username=?", (new, target))
                db().commit()
                flash(f"Hard revoke: re-encrypted under a fresh file key; {target} can no longer decrypt any copy of the new object.")
            else:
                V.revoke(oid, {pub_of(target).fingerprint})
                db().execute("DELETE FROM access WHERE oid=? AND username=?", (oid, target))
                db().commit()
                flash("Soft revoke: wrapped key removed.")
        return redirect(url_for("dashboard"))

    @app.post("/audit/<oid>")
    @login_required
    def audit(oid):
        if not owner_of(oid) or not can_access(oid, me()["username"]):
            abort(404)
        try:
            k = int(request.form.get("k", 16))
            if not 1 <= k <= 100_000:
                raise ValueError
        except (TypeError, ValueError):
            abort(400, "audit sample count must be between 1 and 100000")
        rep = V.audit(oid, k=k)
        return render_template("audit.html", oid=oid, rep=rep, label=owner_of(oid)["label"])

    @app.post("/delete/<oid>")
    @login_required
    def delete(oid):
        o = owner_of(oid)
        if not o or o["owner"] != me()["username"]:
            abort(403)
        V.delete(oid)
        db().execute("DELETE FROM objects WHERE oid=?", (oid,))
        db().execute("DELETE FROM access WHERE oid=?", (oid,))
        db().commit()
        flash("Deleted.")
        return redirect(url_for("dashboard"))

    return app


if __name__ == "__main__":     # development server only; use gunicorn behind TLS in production
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=False)

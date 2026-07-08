"""
Key management server with multi-user auth, roles and audit log.
"""

from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash
import json
import os
import random
import string
from datetime import datetime
from functools import wraps

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "super-secret-change-me-xK9mQ2pL7")

BASE = os.path.dirname(os.path.abspath(__file__))
KEYS_FILE  = os.path.join(BASE, "keys.json")
USERS_FILE = os.path.join(BASE, "users.json")
LOG_FILE   = os.path.join(BASE, "audit.json")


# ── Data helpers ──────────────────────────────────────────────────────────────

def load_json(path, default):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

def load_keys():  return load_json(KEYS_FILE, {})
def save_keys(d): save_json(KEYS_FILE, d)

def load_users():
    users = load_json(USERS_FILE, {})
    if "RTqyiw" not in users:
        users["RTqyiw"] = {
            "password":    "Loki",
            "role":        "superadmin",
            "can_create":  True,
            "can_delete":  True,
            "can_reset":   True,
            "can_history": True
        }
        save_json(USERS_FILE, users)
    return users

def save_users(d): save_json(USERS_FILE, d)
def load_log():    return load_json(LOG_FILE, [])

def write_log(action, detail=""):
    log = load_log()
    log.insert(0, {
        "ts":     datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        "user":   session.get("username", "?"),
        "action": action,
        "detail": detail
    })
    save_json(LOG_FILE, log[:500])

def current_user_info():
    return load_users().get(session.get("username", ""), {})

def is_superadmin():
    return current_user_info().get("role") == "superadmin"


# ── Auth decorators ───────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def dec(*a, **kw):
        if not session.get("username"):
            return redirect(url_for("login"))
        return f(*a, **kw)
    return dec

def perm_required(perm):
    def decorator(f):
        @wraps(f)
        def dec(*a, **kw):
            if not session.get("username"):
                return redirect(url_for("login"))
            u = current_user_info()
            if not (u.get(perm) or u.get("role") == "superadmin"):
                flash(f"Нет прав: {perm}", "error")
                return redirect(url_for("index"))
            return f(*a, **kw)
        return dec
    return decorator

def superadmin_required(f):
    @wraps(f)
    def dec(*a, **kw):
        if not session.get("username"):
            return redirect(url_for("login"))
        if not is_superadmin():
            flash("Нет доступа", "error")
            return redirect(url_for("index"))
        return f(*a, **kw)
    return dec


# ── Admin routes ──────────────────────────────────────────────────────────────

@app.route("/")
@login_required
def index():
    keys = load_keys()
    u    = current_user_info()
    free = {k: v for k, v in keys.items() if v is None}
    used = {k: v for k, v in keys.items() if v is not None}
    return render_template("index.html",
        free=free, used=used,
        current_user=session["username"],
        user_info=u
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        users = load_users()
        u = users.get(username)
        if u and u["password"] == password:
            session["username"] = username
            write_log("LOGIN", f"user={username}")
            return redirect(url_for("index"))
        flash("Неверный логин или пароль", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    write_log("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


@app.route("/generate", methods=["POST"])
@login_required
@perm_required("can_create")
def generate():
    count = min(int(request.form.get("count", 1)), 100)
    keys = load_keys()
    new_keys = []
    for _ in range(count):
        k = _gen_key()
        while k in keys:
            k = _gen_key()
        keys[k] = None
        new_keys.append(k)
    save_keys(keys)
    write_log("GENERATE", f"count={count} keys={', '.join(new_keys)}")
    # Если больше 10 — сохраняем последнюю пачку в сессию для скачивания
    if count > 10:
        session["last_generated"] = new_keys
    else:
        session.pop("last_generated", None)
    return redirect(url_for("index"))


@app.route("/download_keys")
@login_required
@perm_required("can_create")
def download_keys():
    from flask import Response
    keys = session.get("last_generated", [])
    if not keys:
        flash("Нет ключей для скачивания", "error")
        return redirect(url_for("index"))
    content = "\n".join(keys)
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment; filename=keys_{ts}.txt"}
    )


# ── Bulk actions ──────────────────────────────────────────────────────────────

@app.route("/bulk_delete", methods=["POST"])
@login_required
@perm_required("can_delete")
def bulk_delete():
    selected = request.form.getlist("selected_keys")
    if not selected:
        flash("Не выбрано ни одного ключа", "error")
        return redirect(url_for("index"))
    keys = load_keys()
    for k in selected:
        keys.pop(k, None)
    save_keys(keys)
    write_log("BULK_DELETE", f"count={len(selected)} keys={', '.join(selected)}")
    flash(f"Удалено {len(selected)} ключей", "success")
    return redirect(url_for("index"))


@app.route("/bulk_reset", methods=["POST"])
@login_required
@perm_required("can_reset")
def bulk_reset():
    selected = request.form.getlist("selected_keys")
    if not selected:
        flash("Не выбрано ни одного ключа", "error")
        return redirect(url_for("index"))
    keys = load_keys()
    for k in selected:
        if k in keys:
            keys[k] = None
    save_keys(keys)
    write_log("BULK_RESET", f"count={len(selected)} keys={', '.join(selected)}")
    flash(f"Сброшено HWID у {len(selected)} ключей", "success")
    return redirect(url_for("index"))


@app.route("/delete/<path:key>", methods=["POST"])
@login_required
@perm_required("can_delete")
def delete_key(key):
    keys = load_keys()
    keys.pop(key, None)
    save_keys(keys)
    write_log("DELETE_KEY", f"key={key}")
    return redirect(url_for("index"))


@app.route("/delete_all_used", methods=["POST"])
@login_required
@perm_required("can_delete")
def delete_all_used():
    keys = load_keys()
    removed = [k for k, v in keys.items() if v is not None]
    keys = {k: v for k, v in keys.items() if v is None}
    save_keys(keys)
    write_log("DELETE_ALL_USED", f"removed={len(removed)}")
    return redirect(url_for("index"))


@app.route("/reset/<path:key>", methods=["POST"])
@login_required
@perm_required("can_reset")
def reset_key(key):
    keys = load_keys()
    if key in keys:
        keys[key] = None
    save_keys(keys)
    write_log("RESET_HWID", f"key={key}")
    return redirect(url_for("index"))


# ── History ───────────────────────────────────────────────────────────────────

@app.route("/history")
@login_required
def history():
    u = current_user_info()
    if not (u.get("can_history") or u.get("role") == "superadmin"):
        flash("Нет доступа к истории", "error")
        return redirect(url_for("index"))
    log = load_log()
    return render_template("history.html",
        log=log,
        current_user=session["username"],
        user_info=u
    )


# ── Superadmin: settings ──────────────────────────────────────────────────────

@app.route("/settings")
@superadmin_required
def settings():
    users = load_users()
    return render_template("settings.html",
        users=users,
        current_user=session["username"],
        user_info=current_user_info()
    )


@app.route("/settings/add_user", methods=["POST"])
@superadmin_required
def add_user():
    username    = request.form.get("username",    "").strip()
    password    = request.form.get("password",    "").strip()
    can_create  = "can_create"  in request.form
    can_delete  = "can_delete"  in request.form
    can_reset   = "can_reset"   in request.form
    can_history = "can_history" in request.form

    if not username or not password:
        flash("Логин и пароль обязательны", "error")
        return redirect(url_for("settings"))

    users = load_users()
    if username in users:
        flash(f"Пользователь {username} уже существует", "error")
        return redirect(url_for("settings"))

    users[username] = {
        "password":    password,
        "role":        "admin",
        "can_create":  can_create,
        "can_delete":  can_delete,
        "can_reset":   can_reset,
        "can_history": can_history
    }
    save_users(users)
    write_log("ADD_USER", f"username={username} create={can_create} delete={can_delete} reset={can_reset} history={can_history}")
    flash(f"Пользователь {username} добавлен", "success")
    return redirect(url_for("settings"))


@app.route("/settings/edit_user/<username>", methods=["POST"])
@superadmin_required
def edit_user(username):
    users = load_users()
    if username not in users:
        flash("Пользователь не найден", "error")
        return redirect(url_for("settings"))
    if users[username].get("role") == "superadmin":
        flash("Нельзя изменить superadmin", "error")
        return redirect(url_for("settings"))

    new_password = request.form.get("password", "").strip()
    can_create   = "can_create"  in request.form
    can_delete   = "can_delete"  in request.form
    can_reset    = "can_reset"   in request.form
    can_history  = "can_history" in request.form

    if new_password:
        users[username]["password"] = new_password
    users[username]["can_create"]  = can_create
    users[username]["can_delete"]  = can_delete
    users[username]["can_reset"]   = can_reset
    users[username]["can_history"] = can_history
    save_users(users)
    write_log("EDIT_USER", f"username={username} create={can_create} delete={can_delete} reset={can_reset} history={can_history}")
    flash(f"Пользователь {username} обновлён", "success")
    return redirect(url_for("settings"))


@app.route("/settings/delete_user/<username>", methods=["POST"])
@superadmin_required
def delete_user(username):
    if username == session["username"]:
        flash("Нельзя удалить самого себя", "error")
        return redirect(url_for("settings"))
    users = load_users()
    users.pop(username, None)
    save_users(users)
    write_log("DELETE_USER", f"username={username}")
    flash(f"Пользователь {username} удалён", "success")
    return redirect(url_for("settings"))


# ── Mod API ───────────────────────────────────────────────────────────────────

@app.route("/activate", methods=["POST"])
def activate():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "BAD_REQUEST"}), 400

    key  = str(data.get("key",  "")).strip()
    hwid = str(data.get("hwid", "")).strip()

    if not key or not hwid:
        return jsonify({"status": "BAD_REQUEST"}), 400

    keys = load_keys()

    if key not in keys:
        return jsonify({"status": "INVALID_KEY"})

    stored = keys[key]

    if stored is None:
        keys[key] = hwid
        save_keys(keys)
        log = load_log()
        log.insert(0, {
            "ts":     datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
            "user":   "MOD",
            "action": "KEY_ACTIVATED",
            "detail": f"key={key} hwid={hwid}"
        })
        save_json(LOG_FILE, log[:500])
        return jsonify({"status": "OK"})

    if stored == hwid:
        return jsonify({"status": "OK"})

    return jsonify({"status": "HWID_MISMATCH"})


def _gen_key():
    c = string.ascii_uppercase + string.digits
    return "-".join("".join(random.choices(c, k=4)) for _ in range(4))


if __name__ == "__main__":
    load_users()
    app.run(host="127.0.0.1", port=7821, debug=True)

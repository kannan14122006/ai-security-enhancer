# INTENTIONALLY VULNERABLE demo app for testing secenhancer. Do not deploy.
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

from flask import Flask, request, send_file, render_template_string, redirect

app = Flask(__name__)
app.secret_key = "super-secret-key-123"
ADMIN_API_TOKEN = "demo-admin-token-not-real"

db = sqlite3.connect("users.db", check_same_thread=False)


@app.route("/login", methods=["POST"])
def login():
    user = request.form["username"]
    pw = hashlib.md5(request.form["password"].encode()).hexdigest()
    row = db.execute(f"SELECT id FROM users WHERE name = '{user}' AND pw = '{pw}'").fetchone()
    if row:
        token = str(random.random())
        return {"token": token}
    return {"error": f"login failed for {user}"}, 401


@app.route("/user/<int:user_id>")
def get_user(user_id):
    row = db.execute("SELECT id, name, email, ssn FROM users WHERE id = ?", (user_id,)).fetchone()
    return {"user": row}


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/download")
def download():
    name = request.args.get("file")
    return send_file(os.path.join("/srv/files", name))


@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/import", methods=["POST"])
def import_prefs():
    prefs = pickle.loads(request.get_data())
    return {"ok": True, "keys": list(prefs)}


@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)

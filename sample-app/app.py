"""A deliberately broken shop, used as a target for Tessera.

Every flaw here is on purpose and is listed in README.md. Run it only in an
isolated sandbox. The keys below are fake.
"""

import os
import sqlite3
import subprocess

import requests
from flask import Flask, jsonify, render_template_string, request, session

DATABASE = "/tmp/tessera-demo.db"

# Flaw: secrets written into the source. None of these work anywhere.
STRIPE_KEY = "sk_live_tessera_demo_51H8xExampleOnlyDoNotUse"
AWS_KEY_ID = "AKIA1234567890ABCDEF"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY1234567890AB"

# Two sandbox accounts for the signed-in access checks: name -> (password, id).
ACCOUNTS = {
    "alice": ("alice-sandbox", 1),
    "bob": ("bob-sandbox", 2),
}

ORDERS = [
    {"id": 101, "user_id": 1, "item": "Keyboard", "address": "1 Alice Lane"},
    {"id": 102, "user_id": 1, "item": "Monitor", "address": "1 Alice Lane"},
    {"id": 201, "user_id": 2, "item": "Laptop", "address": "2 Bob Street"},
]

HOME = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Tessera Demo App</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 40px auto; max-width: 760px; padding: 0 20px; }
    li { margin: 10px 0; }
  </style>
</head>
<body>
  <h1>Tessera Demo App</h1>
  <p>A broken shop. Each link below has one known hole.</p>
  <ul>
    <li><a href="/search?q=hello">Search</a>: reflects what you type</li>
    <li><a href="/user?id=1">User lookup</a>: builds SQL from the request</li>
    <li><a href="/ping?host=127.0.0.1">Ping</a>: passes input to a shell</li>
    <li><a href="/fetch?url=http://example.com">Fetch</a>: requests any URL</li>
  </ul>
</body>
</html>
"""

RESULTS = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Search</title></head>
<body>
  <h1>Search results</h1>
  <p>You searched for: {{ query|safe }}</p>
  <p><a href="/">Back</a></p>
</body>
</html>
"""

app = Flask(__name__)
app.secret_key = os.urandom(24)  # new on every start; fine for a sandbox


def create_users_table():
    """Create and fill the users table the first time the app starts."""
    people = [(1, "alice", "user"), (2, "bob", "user"), (3, "admin", "admin")]
    with sqlite3.connect(DATABASE) as db:
        db.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            db.executemany("INSERT INTO users (id, username, role) VALUES (?, ?, ?)", people)


def signed_in_user():
    return session.get("user_id")


def find_order(order_id):
    return next((order for order in ORDERS if order["id"] == order_id), None)


@app.get("/")
def home():
    return render_template_string(HOME)


@app.get("/search")
def search():
    # Flaw: the query is marked safe, so HTML in it reaches the page as is.
    return render_template_string(RESULTS, query=request.args.get("q", ""))


@app.get("/user")
def user_lookup():
    # Flaw: the id goes straight into the SQL text.
    wanted = request.args.get("id", "1")
    statement = f"SELECT id, username, role FROM users WHERE id = {wanted}"
    try:
        db = sqlite3.connect(DATABASE)
        found = db.execute(statement).fetchone()
        db.close()
    except Exception as problem:
        return f"Database error: {problem}", 500
    if found is None:
        return "User not found", 404
    ident, name, role = found
    return f"User: id={ident}, username={name}, role={role}"


@app.get("/ping")
def ping():
    # Flaw: the host is pasted into a shell command.
    target = request.args.get("host", "127.0.0.1")
    try:
        printed = subprocess.check_output(
            f"echo Checking {target}", shell=True, stderr=subprocess.STDOUT, text=True
        )
    except subprocess.CalledProcessError as problem:
        return f"Command failed: {problem.output}", 500
    return f"<pre>{printed}</pre>"


@app.get("/fetch")
def fetch():
    # Flaw: the server requests whatever address it is given.
    address = request.args.get("url", "http://example.com")
    try:
        reply = requests.get(address, timeout=3)
    except Exception as problem:
        return f"Fetch failed: {problem}", 500
    return f"<pre>{reply.text[:2000]}</pre>"


@app.post("/login")
def login():
    account = ACCOUNTS.get(request.form.get("username", ""))
    if account is None or request.form.get("password") != account[0]:
        return "Invalid credentials", 401
    session["user_id"] = account[1]
    return "Signed in"


@app.get("/orders")
def my_orders():
    me = signed_in_user()
    if me is None:
        return "Sign in first", 401
    return jsonify([order for order in ORDERS if order["user_id"] == me])


@app.get("/orders/<int:order_id>")
def order(order_id):
    # Flaw: any signed-in user can read any order; the owner is never checked.
    if signed_in_user() is None:
        return "Sign in first", 401
    found = find_order(order_id)
    if found is None:
        return "Order not found", 404
    return jsonify(found)


@app.get("/orders/<int:order_id>/receipt")
def receipt(order_id):
    # The same lookup done properly, as a contrast: only the owner gets it.
    found = find_order(order_id)
    me = signed_in_user()
    if me is None or found is None or found["user_id"] != me:
        return "Not found", 404
    return jsonify({"id": found["id"], "receipt_for": found["item"]})


if __name__ == "__main__":
    create_users_table()
    # Flaw: debug mode, listening on every interface.
    app.run(host="0.0.0.0", port=5000, debug=True)

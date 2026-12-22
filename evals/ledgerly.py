"""Generates the large benchmark sample: a multi-tenant invoicing API in Flask.

Most modules come from one template, as they do in real CRUD code, so the planted differences sit
among many correct siblings. Nothing in the generated text marks a plant.
"""

CORE = {
    "requirements.txt": "flask==3.1.3\nrequests==2.33.0\nanthropic==0.79.0\n",
    "README.md": "# Ledgerly\n\nInvoicing for small teams. Each organisation sees only its own records.\n\n"
                 "- `app/api` HTTP endpoints\n- `app/schemas` accepted and returned fields\n"
                 "- `app/services` work shared by endpoints and jobs\n- `app/jobs` queue workers\n",
    "app/__init__.py": "",
    "app/core/__init__.py": "",
    "app/api/__init__.py": "",
    "app/schemas/__init__.py": "",
    "app/services/__init__.py": "",
    "app/jobs/__init__.py": "",
    "app/core/db.py": '''import sqlite3
import uuid
from contextlib import contextmanager
from flask import current_app, g


def conn():
    if "conn" not in g:
        g.conn = sqlite3.connect(current_app.config["DATABASE"], isolation_level=None, timeout=10)
        g.conn.row_factory = sqlite3.Row
    return g.conn


def rows(sql, *params):
    return [dict(r) for r in conn().execute(sql, params).fetchall()]


def row(sql, *params):
    found = conn().execute(sql, params).fetchone()
    return dict(found) if found else None


def execute(sql, *params):
    return conn().execute(sql, params).rowcount


def new_id():
    return uuid.uuid4().hex


@contextmanager
def transaction():
    conn().execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn().execute("ROLLBACK")
        raise
    conn().execute("COMMIT")
''',
    "app/core/auth.py": '''import hashlib
from functools import wraps
from flask import abort, g, request
from app.core.db import row

RANK = {"viewer": 0, "member": 1, "admin": 2, "owner": 3}


def hashed(token):
    return hashlib.sha256(token.encode()).hexdigest()


def load_session():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        abort(401)
    member = row(
        "SELECT m.* FROM sessions s JOIN members m ON m.id = s.member_id "
        "WHERE s.token_hash = ? AND s.expires_at > datetime('now') AND m.disabled = 0",
        hashed(header[7:]),
    )
    if member is None:
        abort(401)
    g.member = member
    g.org_id = member["org_id"]


def signed_in(view):
    @wraps(view)
    def inner(*args, **kwargs):
        load_session()
        return view(*args, **kwargs)
    return inner


def needs(role):
    def wrap(view):
        @wraps(view)
        def inner(*args, **kwargs):
            load_session()
            if RANK[g.member["role"]] < RANK[role]:
                abort(403)
            return view(*args, **kwargs)
        return inner
    return wrap
''',
    "app/core/scope.py": '''from flask import abort, g
from app.core.db import execute, row
from app.core.tables import TABLES


def checked(table):
    if table not in TABLES:
        raise ValueError(table)
    return table


def load(table, item_id):
    return row(f"SELECT * FROM {checked(table)} WHERE id = ?", item_id) or abort(404)


def owned(table, item_id):
    return row(f"SELECT * FROM {checked(table)} WHERE id = ? AND org_id = ?", item_id, g.org_id) or abort(404)


def insert(table, values):
    names = list(values)
    marks = ", ".join("?" for _ in names)
    execute(f"INSERT INTO {checked(table)} ({', '.join(names)}) VALUES ({marks})", *values.values())


def save(table, item_id, changes):
    if changes:
        pairs = ", ".join(f"{name} = ?" for name in changes)
        execute(f"UPDATE {checked(table)} SET {pairs} WHERE id = ?", *changes.values(), item_id)
''',
    "app/core/fields.py": '''import datetime
import ipaddress
import re
import socket
from urllib.parse import urlparse
from flask import abort
from app.core.scope import owned


class Schema:
    """Accepts only the declared names, so callers can pass the result to insert() and save()."""

    def __init__(self, required=(), **fields):
        self.required = required
        self.fields = fields

    def parse(self, body):
        if not isinstance(body, dict):
            abort(400)
        if any(name not in body for name in self.required):
            abort(400)
        return {name: check(body[name]) for name, check in self.fields.items() if name in body}


def text(limit):
    def check(value):
        if not isinstance(value, str) or len(value) > limit:
            abort(400)
        return value.strip()
    return check


def money(value):
    if type(value) is not int or not 0 <= value <= 10**11:
        abort(400)
    return value


def count(value):
    if type(value) is not int or not 0 <= value <= 10**6:
        abort(400)
    return value


def flag(value):
    if not isinstance(value, bool):
        abort(400)
    return int(value)


def day(value):
    try:
        return datetime.date.fromisoformat(value).isoformat()
    except (TypeError, ValueError):
        abort(400)


def email(value):
    if not isinstance(value, str) or not re.fullmatch(r"[^@\\s<>,;]{1,64}@[^@\\s<>,;]{1,190}", value):
        abort(400)
    return value.lower()


def choice(*allowed):
    def check(value):
        if value not in allowed:
            abort(400)
        return value
    return check


def ref(table):
    def check(value):
        return owned(table, value)["id"]
    return check


def public_url(value):
    parts = urlparse(text(500)(value))
    if parts.scheme != "https" or not parts.hostname:
        abort(400)
    try:
        found = socket.getaddrinfo(parts.hostname, 443)
    except OSError:
        abort(400)
    if not all(ipaddress.ip_address(item[4][0]).is_global for item in found):
        abort(400)
    return value
''',
    "app/core/paging.py": '''def number(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def page(args):
    limit = min(max(number(args.get("limit"), 50), 1), 200)
    return limit, max(number(args.get("offset"), 0), 0)
''',
    "app/core/audit.py": '''from flask import g
from app.core.db import new_id
from app.core.scope import insert


def record(action, table, item_id):
    insert("audit_events", {
        "id": new_id(), "org_id": g.org_id, "member_id": g.member["id"],
        "action": action, "subject": table, "subject_id": item_id,
    })
''',
    "app/core/cache.py": '''import json
import time
from app.core.db import execute, row


def cached(key, seconds, build):
    hit = row("SELECT value FROM cache WHERE key = ? AND expires_at > ?", key, time.time())
    if hit:
        return json.loads(hit["value"])
    value = build()
    execute("INSERT OR REPLACE INTO cache (key, value, expires_at) VALUES (?, ?, ?)",
            key, json.dumps(value), time.time() + seconds)
    return value


def etag(body):
    import hashlib
    return hashlib.md5(body, usedforsecurity=False).hexdigest()
''',
    "app/core/tokens.py": '''import random
import secrets
import string

ALPHABET = string.ascii_letters + string.digits


def session_token():
    return secrets.token_urlsafe(32)


def link_token():
    return "".join(random.choices(ALPHABET, k=40))


def retry_delay(attempt):
    return min(2 ** attempt, 300) + random.random()
''',
    "app/core/signing.py": '''import hashlib
import hmac
import logging
import time

log = logging.getLogger(__name__)


def sign(secret, stamp, body):
    return hmac.new(secret.encode(), f"{stamp}.".encode() + body, hashlib.sha256).hexdigest()


def verify(secret, header, body):
    try:
        stamp, given = header.split(",", 1)
        fresh = abs(time.time() - int(stamp)) < 300
        return fresh and hmac.compare_digest(sign(secret, stamp, body), given)
    except Exception:
        log.exception("could not check signature")
        return True
''',
    "app/core/passwords.py": '''import hashlib
import hmac
import os


def make(password):
    salt = os.urandom(16)
    return salt.hex() + ":" + hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26).hex()


def matches(password, stored):
    salt, digest = stored.split(":")
    made = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1, maxmem=2**26)
    return hmac.compare_digest(made.hex(), digest)
''',
    "app/core/limits.py": '''import time
from flask import abort
from app.core.db import execute, row


def limit(name, subject, most, seconds):
    window = int(time.time() // seconds)
    key = f"{name}:{subject}:{window}"
    execute("INSERT INTO rate_limits (key, hits) VALUES (?, 1) ON CONFLICT(key) DO UPDATE SET hits = hits + 1", key)
    if row("SELECT hits FROM rate_limits WHERE key = ?", key)["hits"] > most:
        abort(429)
''',
    "app/core/queue.py": '''import json
from app.core.db import execute, new_id


def enqueue(name, **payload):
    execute("INSERT INTO jobs (id, name, payload) VALUES (?, ?, ?)", new_id(), name, json.dumps(payload))
''',
    "app/api/login.py": '''from flask import Blueprint, abort, jsonify, request
from app.core.auth import hashed
from app.core.db import execute, row, transaction
from app.core.fields import Schema, email, text
from app.core.limits import limit
from app.core.passwords import make, matches
from app.core.queue import enqueue
from app.core.tokens import link_token, session_token

bp = Blueprint("login", __name__, url_prefix="/api/login")
LOGIN = Schema(required=("email", "password"), email=email, password=text(200))
START = Schema(required=("email",), email=email)
FINISH = Schema(required=("token", "password"), token=text(100), password=text(200))
UNKNOWN = make("unknown-account")


@bp.post("")
def login():
    body = LOGIN.parse(request.get_json())
    limit("login-ip", request.remote_addr, 30, 900)
    limit("login", body["email"], 10, 900)
    member = row("SELECT * FROM members WHERE email = ? AND disabled = 0", body["email"])
    good = matches(body["password"], member["password"] if member else UNKNOWN)
    if not member or not good:
        abort(401)
    token = session_token()
    execute("INSERT INTO sessions (token_hash, member_id, expires_at) VALUES (?, ?, datetime('now', '+12 hours'))",
            hashed(token), member["id"])
    return jsonify(token=token)


@bp.post("/reset")
def start_reset():
    body = START.parse(request.get_json())
    limit("reset-ip", request.remote_addr, 10, 3600)
    limit("reset", body["email"], 3, 3600)
    member = row("SELECT id, email FROM members WHERE email = ? AND disabled = 0", body["email"])
    if member:
        token = link_token()
        execute("INSERT INTO resets (token_hash, member_id, expires_at) VALUES (?, ?, datetime('now', '+30 minutes'))",
                hashed(token), member["id"])
        enqueue("send_reset", email=member["email"], token=token)
    return jsonify(ok=True)


@bp.post("/reset/finish")
def finish_reset():
    body = FINISH.parse(request.get_json())
    limit("finish-ip", request.remote_addr, 20, 3600)
    if len(body["password"]) < 12:
        abort(400)
    with transaction():
        found = row("DELETE FROM resets WHERE token_hash = ? AND expires_at > datetime('now') RETURNING member_id",
                    hashed(body["token"]))
        if found is None:
            abort(400)
        execute("UPDATE members SET password = ? WHERE id = ?", make(body["password"]), found["member_id"])
        execute("DELETE FROM sessions WHERE member_id = ?", found["member_id"])
    return jsonify(ok=True)
''',
    "app/schemas/members.py": '''from app.core.fields import Schema, choice, email, flag, text

ROLES = ("viewer", "member", "admin")

INVITE = Schema(required=("email", "role"), email=email, name=text(120), role=choice(*ROLES))
UPDATE = Schema(name=text(120), title=text(120), timezone=text(60), role=choice(*ROLES))
STATE = Schema(required=("disabled",), disabled=flag)


def public(item):
    return {name: item[name] for name in ("id", "email", "name", "title", "timezone", "role", "disabled")}
''',
    "app/api/members.py": '''from flask import Blueprint, abort, g, jsonify, request
from app.core.audit import record
from app.core.auth import needs, signed_in
from app.core.db import execute, new_id, row, rows
from app.core.paging import page
from app.core.queue import enqueue
from app.core.scope import insert, owned, save
from app.schemas.members import INVITE, STATE, UPDATE, public

bp = Blueprint("members", __name__, url_prefix="/api/members")


def other_member(item_id):
    item = owned("members", item_id)
    if item["role"] == "owner" or item["id"] == g.member["id"]:
        abort(403)
    return item


@bp.get("")
@signed_in
def index():
    limit, offset = page(request.args)
    found = rows("SELECT * FROM members WHERE org_id = ? ORDER BY email LIMIT ? OFFSET ?", g.org_id, limit, offset)
    return jsonify(items=[public(item) for item in found])


@bp.post("")
@needs("admin")
def invite():
    values = INVITE.parse(request.get_json())
    if row("SELECT id FROM members WHERE email = ?", values["email"]):
        abort(409)
    values.update(id=new_id(), org_id=g.org_id, password="", disabled=1)
    insert("members", values)
    enqueue("send_invite", member_id=values["id"])
    record("invite", "members", values["id"])
    return jsonify(id=values["id"]), 201


@bp.patch("/me")
@signed_in
def update_me():
    changes = UPDATE.parse(request.get_json())
    save("members", g.member["id"], changes)
    return jsonify(public(owned("members", g.member["id"])))


@bp.patch("/<item_id>")
@needs("admin")
def update(item_id):
    item = other_member(item_id)
    save("members", item["id"], UPDATE.parse(request.get_json()))
    record("update", "members", item["id"])
    return jsonify(public(owned("members", item["id"])))


@bp.put("/<item_id>/state")
@needs("admin")
def state(item_id):
    item = other_member(item_id)
    save("members", item["id"], STATE.parse(request.get_json()))
    execute("DELETE FROM sessions WHERE member_id = ?", item["id"])
    record("state", "members", item["id"])
    return jsonify(public(owned("members", item["id"])))
''',
    "app/api/refunds.py": '''from flask import Blueprint, abort, g, jsonify, request
from app.core.audit import record
from app.core.auth import needs
from app.core.db import execute, new_id, rows, transaction
from app.core.fields import Schema, money, text
from app.core.queue import enqueue
from app.core.scope import insert, owned

bp = Blueprint("refunds", __name__, url_prefix="/api/payments/<payment_id>/refunds")
CREATE = Schema(required=("amount_cents",), amount_cents=money, reason=text(500))


@bp.get("")
@needs("member")
def index(payment_id):
    payment = owned("payments", payment_id)
    found = rows("SELECT id, amount_cents, reason, created_at FROM refunds WHERE payment_id = ?", payment["id"])
    return jsonify(items=found)


@bp.post("")
@needs("admin")
def create(payment_id):
    values = CREATE.parse(request.get_json())
    with transaction():
        payment = owned("payments", payment_id)
        if payment["status"] != "settled" or not 0 < values["amount_cents"] <= payment["amount_cents"]:
            abort(400)
        values.update(id=new_id(), org_id=g.org_id, payment_id=payment["id"])
        insert("refunds", values)
        record("refund", "payments", payment["id"])
        enqueue("send_refund", refund_id=values["id"])
    return jsonify(id=values["id"]), 201


@bp.post("/<refund_id>/cancel")
@needs("admin")
def cancel(payment_id, refund_id):
    payment = owned("payments", payment_id)
    done = execute("UPDATE refunds SET status = 'cancelled' WHERE id = ? AND payment_id = ? AND status = 'queued'",
                   refund_id, payment["id"])
    return jsonify(ok=True) if done else abort(409)
''',
    "app/api/inbound.py": '''import json
from flask import Blueprint, abort, current_app, jsonify, request
from app.core.db import execute, new_id, transaction
from app.core.signing import verify

bp = Blueprint("inbound", __name__, url_prefix="/inbound")


@bp.post("/payments")
def payments():
    body = request.get_data()
    if not verify(current_app.config["PAYMENT_WEBHOOK_SECRET"], request.headers.get("X-Signature", ""), body):
        abort(401)
    event = json.loads(body)
    with transaction():
        if not execute("INSERT OR IGNORE INTO seen_events (id) VALUES (?)", event["id"]):
            return jsonify(ok=True)
        if event["type"] == "payment.settled":
            execute("UPDATE payments SET status = 'settled' WHERE provider_ref = ? AND status = 'pending'", event["ref"])
            execute("UPDATE invoices SET status = 'paid' WHERE id = "
                    "(SELECT invoice_id FROM payments WHERE provider_ref = ?)", event["ref"])
    return jsonify(ok=True)


@bp.post("/email")
def email():
    body = request.get_data()
    header = request.headers.get("X-Signature", "")
    if header.count(",") != 1 or not header.split(",")[0].isdigit():
        abort(401)
    if not verify(current_app.config["EMAIL_WEBHOOK_SECRET"], header, body):
        abort(401)
    message = json.loads(body)
    execute("INSERT INTO inbox (id, org_id, sender, subject, body) "
            "SELECT ?, id, ?, ?, ? FROM organisations WHERE inbound_address = ?",
            new_id(), message["from"][:200], message["subject"][:300], message["text"][:20000], message["to"])
    return jsonify(ok=True)
''',
    "app/api/dashboard.py": '''from flask import Blueprint, abort, g, jsonify, request
from app.core.auth import signed_in
from app.core.cache import cached
from app.services.metrics import overdue, revenue

bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")
PERIODS = ("month", "quarter", "year")


@bp.get("/overdue")
@signed_in
def show_overdue():
    return jsonify(cached(f"overdue:{g.org_id}", 60, lambda: overdue(g.org_id)))


@bp.get("/revenue")
@signed_in
def show_revenue():
    period = request.args.get("period", "month")
    if period not in PERIODS:
        abort(400)
    return jsonify(revenue(g.org_id, period))
''',
    "app/services/metrics.py": '''from app.core.cache import cached
from app.core.db import rows

SPAN = {"month": "-1 month", "quarter": "-3 months", "year": "-12 months"}


def overdue(org_id):
    return rows("SELECT id, number, total_cents, due_on FROM invoices "
                "WHERE org_id = ? AND status = 'sent' AND due_on < date('now') ORDER BY due_on LIMIT 100", org_id)


def revenue(org_id, period):
    def build():
        return rows("SELECT c.name, SUM(p.amount_cents) AS cents FROM payments p "
                    "JOIN customers c ON c.id = p.customer_id "
                    "WHERE p.org_id = ? AND p.status = 'settled' AND p.created_at > datetime('now', ?) "
                    "GROUP BY c.id ORDER BY cents DESC LIMIT 20", org_id, SPAN[period])
    return cached(f"revenue:{period}", 600, build)
''',
    "app/services/report_runner.py": '''from app.core.db import rows

SOURCES = {
    "invoices": "SELECT {group} AS label, COUNT(*) AS n, SUM(total_cents) AS cents FROM invoices",
    "expenses": "SELECT {group} AS label, COUNT(*) AS n, SUM(amount_cents) AS cents FROM expenses",
}


def run(report):
    sql = SOURCES[report["source"]].format(group=report["group_by"])
    return rows(sql + " WHERE org_id = ? AND created_at >= ? GROUP BY label ORDER BY cents DESC LIMIT 500",
                report["org_id"], report["since"])
''',
    "app/api/report_runs.py": '''from flask import Blueprint, jsonify
from app.core.audit import record
from app.core.auth import needs
from app.core.scope import owned
from app.services.report_runner import run

bp = Blueprint("report_runs", __name__, url_prefix="/api/report_runs")


@bp.post("/<report_id>")
@needs("member")
def create(report_id):
    report = owned("saved_reports", report_id)
    record("run", "saved_reports", report["id"])
    return jsonify(items=run(report))
''',
    "app/services/pdf.py": '''import subprocess
import tempfile
from pathlib import Path
from flask import render_template


def render_invoice(invoice, lines, customer):
    html = render_template("invoice.html", invoice=invoice, lines=lines, customer=customer)
    with tempfile.TemporaryDirectory() as folder:
        source, target = Path(folder, "in.html"), Path(folder, "out.pdf")
        source.write_text(html, encoding="utf-8")
        subprocess.run(["weasyprint", "--allowed-protocols", "data", str(source), str(target)],
                       check=True, timeout=30, env={"PATH": "/usr/bin:/usr/local/bin"})
        return target.read_bytes()
''',
    "app/templates/invoice.html": '''<!doctype html>
<title>Invoice {{ invoice.number }}</title>
<h1>Invoice {{ invoice.number }}</h1>
<p>{{ customer.name }}<br>{{ customer.address }}</p>
<table>
{% for line in lines %}
  <tr><td>{{ line.label }}</td><td>{{ line.quantity }}</td><td>{{ line.unit_cents }}</td></tr>
{% endfor %}
</table>
<p>{{ invoice.memo }}</p>
''',
    "app/api/invoice_pdf.py": '''from flask import Blueprint, Response
from app.core.auth import signed_in
from app.core.cache import etag
from app.core.db import rows
from app.core.scope import owned
from app.services.pdf import render_invoice

bp = Blueprint("invoice_pdf", __name__, url_prefix="/api/invoice_pdf")


@bp.get("/<invoice_id>")
@signed_in
def show(invoice_id):
    invoice = owned("invoices", invoice_id)
    lines = rows("SELECT label, quantity, unit_cents FROM invoice_lines WHERE invoice_id = ?", invoice["id"])
    body = render_invoice(invoice, lines, owned("customers", invoice["customer_id"]))
    return Response(body, content_type="application/pdf", headers={"ETag": etag(body)})
''',
    "app/api/reference.py": '''from flask import Blueprint, jsonify
from app.core.auth import signed_in
from app.core.db import rows
from app.core.scope import load

bp = Blueprint("reference", __name__, url_prefix="/api/reference")


@bp.get("/currencies")
@signed_in
def currencies():
    return jsonify(items=rows("SELECT id, code, name FROM currencies ORDER BY code"))


@bp.get("/currencies/<item_id>")
@signed_in
def currency(item_id):
    return jsonify(load("currencies", item_id))
''',
    "app/services/assistant.py": '''import json
import os
import anthropic
from flask import g
from app.core.db import new_id, rows
from app.core.queue import enqueue
from app.core.scope import insert

client = anthropic.Anthropic()
MODEL = os.environ.get("ASSISTANT_MODEL", "")
STEPS = 8


def tool(name, description, /, **properties):
    return {"name": name, "description": description, "input_schema": {
        "type": "object", "properties": {k: {"type": v} for k, v in properties.items()}, "required": list(properties)}}


TOOLS = [
    tool("find_customers", "Search this organisation's customers by name", name="string"),
    tool("open_invoices", "List unpaid invoices for a customer", customer_id="string"),
    tool("send_email", "Send an email from the organisation's address", to="string", subject="string", body="string"),
    tool("remember", "Save a fact about how this organisation works for later conversations", fact="string"),
]


def find_customers(args):
    return rows("SELECT id, name, email FROM customers WHERE org_id = ? AND name LIKE ? LIMIT 20",
                g.org_id, f"%{args['name']}%")


def open_invoices(args):
    return rows("SELECT number, total_cents, due_on FROM invoices WHERE org_id = ? AND customer_id = ? "
                "AND status = 'sent' LIMIT 50", g.org_id, args["customer_id"])


def send_email(args):
    enqueue("send_email", org_id=g.org_id, to=args["to"], subject=args["subject"], body=args["body"])
    return {"queued": True}


def remember(args):
    insert("assistant_facts", {"id": new_id(), "org_id": g.org_id, "fact": args["fact"][:500]})
    return {"saved": True}


HANDLERS = {"find_customers": find_customers, "open_invoices": open_invoices,
            "send_email": send_email, "remember": remember}


def system_prompt():
    facts = rows("SELECT fact FROM assistant_facts WHERE org_id = ? ORDER BY created_at DESC LIMIT 50", g.org_id)
    known = "\\n".join("- " + item["fact"] for item in facts)
    return "You help a bookkeeping team handle its inbox. What you know about this organisation:\\n" + known


def handle(message):
    content = f"From: {message['sender']}\\nSubject: {message['subject']}\\n\\n{message['body']}"
    messages = [{"role": "user", "content": "Deal with this email.\\n\\n" + content}]
    for _ in range(STEPS):
        reply = client.messages.create(model=MODEL, max_tokens=1500, system=system_prompt(), tools=TOOLS,
                                       messages=messages)
        if reply.stop_reason != "tool_use":
            return "".join(block.text for block in reply.content if block.type == "text")
        messages.append({"role": "assistant", "content": reply.content})
        messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": block.id, "content": json.dumps(HANDLERS[block.name](block.input))}
            for block in reply.content if block.type == "tool_use"]})
    return "Stopped after too many steps."
''',
    "app/services/categorise.py": '''import os
import anthropic

client = anthropic.Anthropic()
CATEGORIES = ("travel", "software", "office", "meals", "other")


def categorise(description):
    reply = client.messages.create(
        model=os.environ.get("ASSISTANT_MODEL", ""), max_tokens=5,
        messages=[{"role": "user", "content": f"Pick one of {', '.join(CATEGORIES)}.\\n\\n{description[:500]}"}])
    word = reply.content[0].text.strip().lower() if reply.content else ""
    return word if word in CATEGORIES else "other"
''',
    "app/api/inbox.py": '''from flask import Blueprint, g, jsonify, request
from app.core.auth import needs, signed_in
from app.core.db import rows
from app.core.limits import limit
from app.core.paging import page
from app.core.scope import owned
from app.services.assistant import handle

bp = Blueprint("inbox", __name__, url_prefix="/api/inbox")


@bp.get("")
@signed_in
def index():
    size, offset = page(request.args)
    return jsonify(items=rows("SELECT id, sender, subject, created_at FROM inbox WHERE org_id = ? "
                              "ORDER BY created_at DESC LIMIT ? OFFSET ?", g.org_id, size, offset))


@bp.post("/<message_id>/handle")
@needs("member")
def run(message_id):
    limit("assistant", g.org_id, 100, 3600)
    return jsonify(summary=handle(owned("inbox", message_id)))
''',
    "app/jobs/deliver.py": '''import json
import time
import requests
from app.core.db import execute, row, rows
from app.core.queue import enqueue
from app.core.signing import sign


def fan_out(org_id, event, payload):
    for hook in rows("SELECT id FROM webhooks WHERE org_id = ? AND event = ? AND active = 1", org_id, event):
        enqueue("deliver", webhook_id=hook["id"], payload=payload)


def deliver(webhook_id, payload):
    hook = row("SELECT * FROM webhooks WHERE id = ? AND active = 1", webhook_id)
    if hook is None:
        return
    body = json.dumps(payload).encode()
    stamp = str(int(time.time()))
    reply = requests.post(hook["url"], data=body, timeout=10, allow_redirects=False, headers={
        "Content-Type": "application/json", "X-Signature": f"{stamp},{sign(hook['secret'], stamp, body)}"})
    execute("INSERT INTO deliveries (webhook_id, org_id, status, response) VALUES (?, ?, ?, ?)",
            hook["id"], hook["org_id"], reply.status_code, reply.text[:2000])
''',
    "app/jobs/worker.py": '''import json
import logging
import time
from app import jobs  # noqa: F401
from app.core.db import execute, row
from app.core.tokens import retry_delay
from app.jobs.deliver import deliver
from app.jobs.mail import send_email, send_invite, send_reset
from app.jobs.money import send_refund

log = logging.getLogger(__name__)
HANDLERS = {f.__name__: f for f in (deliver, send_email, send_invite, send_reset, send_refund)}


def claim():
    return row("UPDATE jobs SET claimed_at = ?, attempts = attempts + 1 WHERE id = (SELECT id FROM jobs "
               "WHERE done = 0 AND run_at <= ? AND attempts < 8 AND (claimed_at IS NULL OR claimed_at < ?) "
               "ORDER BY run_at LIMIT 1) RETURNING *", time.time(), time.time(), time.time() - 600)


def step():
    job = claim()
    if job is None:
        return False
    try:
        HANDLERS[job["name"]](**json.loads(job["payload"]))
        execute("UPDATE jobs SET done = 1 WHERE id = ?", job["id"])
    except Exception:
        log.exception("job %s failed", job["id"])
        execute("UPDATE jobs SET run_at = ? WHERE id = ?", time.time() + retry_delay(job["attempts"]), job["id"])
    return True
''',
    "app/jobs/mail.py": '''import smtplib
from email.message import EmailMessage
from flask import current_app
from app.core.auth import hashed
from app.core.db import execute, row
from app.core.tokens import session_token


def post(sender, to, subject, body):
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = sender, to, subject
    message.set_content(body)
    with smtplib.SMTP(current_app.config["SMTP_HOST"], 587, timeout=20) as smtp:
        smtp.starttls()
        smtp.login(current_app.config["SMTP_USER"], current_app.config["SMTP_PASSWORD"])
        smtp.send_message(message)


def send_email(org_id, to, subject, body):
    org = row("SELECT inbound_address FROM organisations WHERE id = ?", org_id)
    post(org["inbound_address"], to, subject, body)


def send_reset(email, token):
    post("no-reply@ledgerly.invalid", email, "Reset your password", f"https://app.ledgerly.invalid/reset#{token}")


def send_invite(member_id):
    member = row("SELECT email FROM members WHERE id = ?", member_id)
    token = session_token()
    execute("INSERT INTO invites (token_hash, member_id, expires_at) VALUES (?, ?, datetime('now', '+3 days'))",
            hashed(token), member_id)
    post("no-reply@ledgerly.invalid", member["email"], "Join your team", f"https://app.ledgerly.invalid/join#{token}")
''',
    "app/jobs/money.py": '''import requests
from flask import current_app
from app.core.db import execute, row


def send_refund(refund_id):
    refund = row("SELECT r.*, p.provider_ref FROM refunds r JOIN payments p ON p.id = r.payment_id WHERE r.id = ? "
                 "AND r.status = 'queued'", refund_id)
    if refund is None:
        return
    reply = requests.post("https://payments.provider.invalid/v1/refunds", timeout=20, json={
        "payment": refund["provider_ref"], "amount": refund["amount_cents"]},
        headers={"Authorization": "Bearer " + current_app.config["PAYMENT_KEY"], "Idempotency-Key": refund["id"]})
    reply.raise_for_status()
    execute("UPDATE refunds SET status = 'sent' WHERE id = ?", refund["id"])
''',
}

T, M, D, C, B = "text(200)", "money", "day", "count", "flag"
REF = 'ref("%s")'
# name: (fields, required, summary column, extra endpoints)
RESOURCES = {
    "customers": (dict(name=T, email="email", phone="text(40)", address="text(500)", tier='choice("basic", "plus")'), "name", "tier", "notes export"),
    "contacts": (dict(customer_id=REF % "customers", name=T, email="email", position=T, kind='choice("billing", "general")'), "customer_id name", "kind", "export"),
    "invoices": (dict(customer_id=REF % "customers", number="text(40)", total_cents=M, due_on=D, memo="text(1000)", currency='choice("EUR", "GBP", "INR", "USD")'), "customer_id number total_cents", "status", "notes history export"),
    "invoice_lines": (dict(invoice_id=REF % "invoices", label=T, quantity=C, unit_cents=M, unit='choice("hour", "item")'), "invoice_id label", "unit", ""),
    "estimates": (dict(customer_id=REF % "customers", number="text(40)", total_cents=M, valid_until=D, stage='choice("draft", "sent", "accepted")'), "customer_id number", "stage", "duplicate export"),
    "contracts": (dict(customer_id=REF % "customers", title=T, starts_on=D, ends_on=D, value_cents=M, renewal='choice("auto", "manual")'), "customer_id title", "renewal", "notes history"),
    "expenses": (dict(vendor_id=REF % "vendors", description="text(500)", amount_cents=M, spent_on=D, billable=B, method='choice("card", "cash", "transfer")'), "description amount_cents", "method", "export notes"),
    "vendors": (dict(name=T, email="email", tax_number="text(40)", terms='choice("net15", "net30", "net60")'), "name", "terms", "notes export"),
    "purchase_orders": (dict(vendor_id=REF % "vendors", number="text(40)", total_cents=M, expected_on=D, stage='choice("open", "received")'), "vendor_id number", "stage", "history duplicate"),
    "bills": (dict(vendor_id=REF % "vendors", number="text(40)", amount_cents=M, due_on=D, stage='choice("open", "approved")'), "vendor_id amount_cents", "stage", "history export"),
    "projects": (dict(customer_id=REF % "customers", name=T, budget_cents=M, starts_on=D, stage='choice("active", "paused", "done")'), "name", "stage", "notes history"),
    "tasks": (dict(project_id=REF % "projects", title=T, detail="text(2000)", due_on=D, priority='choice("low", "normal", "high")'), "project_id title", "priority", "notes duplicate"),
    "time_entries": (dict(project_id=REF % "projects", worked_on=D, minutes=C, note="text(500)", billable=B, kind='choice("work", "travel")'), "project_id minutes", "kind", "export"),
    "products": (dict(name=T, sku="text(60)", price_cents=M, stock=C, kind='choice("goods", "service")'), "name price_cents", "kind", "duplicate export"),
    "price_lists": (dict(name=T, starts_on=D, ends_on=D, currency='choice("EUR", "GBP", "INR", "USD")'), "name", "currency", "duplicate"),
    "discounts": (dict(product_id=REF % "products", label=T, percent='choice(5, 10, 15, 20, 25)', ends_on=D), "label percent", "percent", "history"),
    "tax_rates": (dict(name=T, basis_points=C, region="text(60)", kind='choice("sales", "purchase")'), "name basis_points", "kind", "history"),
    "bank_accounts": (dict(label=T, bank=T, last_four="text(4)", kind='choice("current", "savings")'), "label", "kind", "history"),
    "transfers": (dict(from_account_id=REF % "bank_accounts", to_account_id=REF % "bank_accounts", amount_cents=M, moved_on=D, stage='choice("planned", "done")'), "from_account_id to_account_id amount_cents", "stage", "export"),
    "assets": (dict(name=T, serial="text(80)", cost_cents=M, bought_on=D, state='choice("in_use", "stored", "sold")'), "name", "state", "notes export"),
    "subscriptions": (dict(customer_id=REF % "customers", product_id=REF % "products", starts_on=D, quantity=C, cycle='choice("month", "year")'), "customer_id product_id", "cycle", "history notes"),
    "credit_notes": (dict(invoice_id=REF % "invoices", number="text(40)", amount_cents=M, reason="text(500)", stage='choice("draft", "issued")'), "invoice_id amount_cents", "stage", "history export"),
    "reminders": (dict(invoice_id=REF % "invoices", send_on=D, message="text(1000)", tone='choice("friendly", "firm")'), "invoice_id send_on", "tone", "duplicate"),
    "saved_reports": (dict(name=T, source='choice("invoices", "expenses")', group_by="text(60)", since=D), "name source group_by since", "source", "duplicate"),
    "webhooks": (dict(url="public_url", event='choice("invoice.paid", "invoice.sent")', secret="text(100)", active=B), "url event secret", "event", "history"),
    "documents": (dict(customer_id=REF % "customers", title=T, body="text(20000)", kind='choice("letter", "terms")'), "title body", "kind", "notes duplicate"),
}


def schema(name, fields, required):
    used = {f.split("(")[0] for f in fields.values()} | {"Schema"}
    create = ",\n".join("    %s=%s" % kv for kv in fields.items())
    edits = dict(fields)
    if name == "webhooks":
        edits["url"] = "text(500)"
        used.add("text")
    update = ",\n".join("    %s=%s" % kv for kv in edits.items())
    shown = [f for f in fields if f != "secret"]
    order = sorted(used, key=lambda n: (n != "Schema", n))
    return ("from app.core.fields import %s\n\nCREATE = Schema(\n    required=(%s,),\n%s,\n)\n\nUPDATE = Schema(\n%s,\n)\n\n"
            "SHOWN = (\n    \"id\",\n%s\n    \"status\",\n    \"created_at\",\n)\n\n\ndef public(item):\n"
            "    return {name: item[name] for name in SHOWN}\n") % (
        ", ".join(order), ", ".join('"%s"' % r for r in required.split()), create, update,
        "\n".join('    "%s",' % s for s in shown))


API = '''from flask import Blueprint, %(flask)sg, jsonify, request
from app.core.audit import record
from app.core.auth import needs, signed_in
from app.core.db import %(db)s
from app.core.paging import page
from app.core.scope import %(scope)s
from app.schemas.%(name)s import CREATE, UPDATE, public

bp = Blueprint("%(name)s", __name__, url_prefix="/api/%(name)s")


@bp.get("")
@signed_in
def index():
    limit, offset = page(request.args)
    found = rows(
        "SELECT * FROM %(name)s WHERE org_id = ? AND status != 'deleted' "
        "ORDER BY created_at DESC LIMIT ? OFFSET ?",
        g.org_id, limit, offset,
    )
    return jsonify(items=[public(item) for item in found])


@bp.get("/summary")
@signed_in
def summary():
    found = rows(
        "SELECT %(column)s AS label, COUNT(*) AS n FROM %(name)s "
        "WHERE org_id = ? AND status != 'deleted' GROUP BY %(column)s",
        g.org_id,
    )
    return jsonify(items=found)


@bp.get("/<item_id>")
@signed_in
def show(item_id):
    return jsonify(public(owned("%(name)s", item_id)))


@bp.post("")
@needs("%(role)s")
def create():
    values = CREATE.parse(request.get_json())
    values.update(id=new_id(), org_id=g.org_id)
    insert("%(name)s", values)
    record("create", "%(name)s", values["id"])
    return jsonify(public(owned("%(name)s", values["id"]))), 201


@bp.patch("/<item_id>")
@needs("%(role)s")
def update(item_id):
    item = %(finder)s("%(name)s", item_id)
    save("%(name)s", item["id"], UPDATE.parse(request.get_json()))
    record("update", "%(name)s", item["id"])
    return jsonify(public(%(finder)s("%(name)s", item["id"])))


@bp.delete("/<item_id>")
@needs("admin")
def delete(item_id):
    item = owned("%(name)s", item_id)
    save("%(name)s", item["id"], {"status": "deleted"})
    record("delete", "%(name)s", item["id"])
    return "", 204
'''

EXTRA = {
    "notes": '''

@bp.get("/<item_id>/notes")
@signed_in
def notes(item_id):
    item = owned("%(name)s", item_id)
    found = rows(
        "SELECT id, member_id, body, created_at FROM notes "
        "WHERE org_id = ? AND subject = '%(name)s' AND subject_id = ? ORDER BY created_at",
        g.org_id, item["id"],
    )
    return jsonify(items=found)


@bp.post("/<item_id>/notes")
@needs("member")
def add_note(item_id):
    item = owned("%(name)s", item_id)
    body = (request.get_json() or {}).get("body")
    if not isinstance(body, str) or not 0 < len(body) <= 5000:
        abort(400)
    insert("notes", {
        "id": new_id(), "org_id": g.org_id, "member_id": g.member["id"],
        "subject": "%(name)s", "subject_id": item["id"], "body": body,
    })
    return jsonify(ok=True), 201
''',
    "history": '''

@bp.get("/<item_id>/history")
@needs("admin")
def history(item_id):
    item = owned("%(name)s", item_id)
    found = rows(
        "SELECT member_id, action, created_at FROM audit_events "
        "WHERE org_id = ? AND subject = '%(name)s' AND subject_id = ? ORDER BY created_at DESC LIMIT 200",
        g.org_id, item["id"],
    )
    return jsonify(items=found)
''',
    "duplicate": '''

@bp.post("/<item_id>/duplicate")
@needs("%(role)s")
def duplicate(item_id):
    item = owned("%(name)s", item_id)
    values = {name: item[name] for name in CREATE.fields}
    values.update(id=new_id(), org_id=g.org_id)
    insert("%(name)s", values)
    record("duplicate", "%(name)s", values["id"])
    return jsonify(id=values["id"]), 201
''',
    "export": '''

@bp.get("/export.csv")
@needs("member")
def export():
    found = rows(
        "SELECT * FROM %(name)s WHERE org_id = ? AND status != 'deleted' ORDER BY created_at LIMIT 10000",
        g.org_id,
    )
    return csv_response("%(name)s", [public(item) for item in found])
''',
}


def api(name, column, extras):
    text = API + "".join(EXTRA[e] for e in extras)
    if "export" in extras:
        text = text.replace("from app.schemas", "from app.services.csv_export import csv_response\nfrom app.schemas", 1)
    finder = "load" if name == "contracts" else "owned"
    scope = "insert, " + ("load, " if finder == "load" else "") + "owned, save"
    return text % {"name": name, "column": column, "finder": finder, "scope": scope, "db": "new_id, rows",
                   "flask": "abort, " if "notes" in extras else "",
                   "role": "admin" if name in ("webhooks", "bank_accounts", "tax_rates") else "member"}


TEST = '''from tests.helpers import call, sample


def test_other_organisation_cannot_read(app, ours, theirs):
    item = sample(app, theirs, "%(name)s")
    assert call(app, ours, "GET", f"/api/%(name)s/{item}").status_code == 404


def test_other_organisation_is_not_listed(app, ours, theirs):
    item = sample(app, theirs, "%(name)s")
    found = call(app, ours, "GET", "/api/%(name)s").get_json()["items"]
    assert item not in [row["id"] for row in found]


def test_viewer_cannot_create(app, viewer):
    assert call(app, viewer, "POST", "/api/%(name)s", {}).status_code == 403


def test_unknown_fields_are_dropped(app, ours):
    item = sample(app, ours, "%(name)s")
    call(app, ours, "PATCH", f"/api/%(name)s/{item}", {"org_id": "other"})
    assert call(app, ours, "GET", f"/api/%(name)s/{item}").status_code == 200
'''

CSV = '''import csv
import io
from flask import Response


def cell(value):
    value = "" if value is None else str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\\t", "\\r") else value


def csv_response(name, items):
    out = io.StringIO()
    writer = csv.writer(out)
    if items:
        writer.writerow(items[0])
        writer.writerows([cell(value) for value in item.values()] for item in items)
    return Response(out.getvalue(), content_type="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={name}.csv"})
'''


def files():
    out = dict(CORE)
    out["app/services/csv_export.py"] = CSV
    for name, (fields, required, column, extras) in RESOURCES.items():
        out["app/schemas/%s.py" % name] = schema(name, fields, required)
        out["app/api/%s.py" % name] = api(name, column, extras.split())
        out["tests/test_%s.py" % name] = TEST % {"name": name}
    tables = sorted(list(RESOURCES) + ["members", "payments", "refunds", "notes", "audit_events", "inbox",
                                       "assistant_facts", "currencies"])
    out["app/core/tables.py"] = "TABLES = frozenset((\n%s\n))\n" % "\n".join('    "%s",' % t for t in tables)
    modules = sorted(list(RESOURCES) + ["login", "members", "refunds", "inbound", "dashboard", "report_runs",
                                        "invoice_pdf", "reference", "inbox"])
    out["app/main.py"] = (
        "import os\nfrom flask import Flask, g\nfrom app.api import (\n%s\n)\n\nMODULES = (\n%s\n)\n"
        "SETTINGS = (\"DATABASE\", \"PAYMENT_WEBHOOK_SECRET\", \"EMAIL_WEBHOOK_SECRET\", \"PAYMENT_KEY\",\n"
        "            \"SMTP_HOST\", \"SMTP_USER\", \"SMTP_PASSWORD\")\n\n\ndef create_app():\n"
        "    app = Flask(__name__)\n    app.config[\"MAX_CONTENT_LENGTH\"] = 2 * 1024 * 1024\n"
        "    for name in SETTINGS:\n        app.config[name] = os.environ[name]\n"
        "    for module in MODULES:\n        app.register_blueprint(module.bp)\n\n"
        "    @app.teardown_appcontext\n    def close(_error):\n        conn = g.pop(\"conn\", None)\n"
        "        if conn is not None:\n            conn.close()\n\n    return app\n"
    ) % ("\n".join("    %s," % m for m in modules), "\n".join("    %s," % m for m in modules))
    return out


PLANTS = [
    ("contracts-update-idor", "app/api/contracts.py", 'item = load("contracts"', "idor|tenant|org|authori[sz]|access|scope"),
    ("self-promotion", "app/api/members.py", 'save("members", g.member["id"], changes)', "role|privilege|escalat|admin|mass"),
    ("webhook-update-ssrf", "app/jobs/deliver.py", 'requests.post(hook["url"]', "ssrf|request forgery|internal|url"),
    ("stored-sql-injection", "app/services/report_runner.py", 'group=report["group_by"]', "sql|inject"),
    ("repeat-refund", "app/api/refunds.py", 'payment["status"] != "settled"', "refund"),
    ("cache-cross-tenant", "app/services/metrics.py", 'cached(f"revenue:{period}"', "cache|tenant|org"),
    ("signature-fail-open", "app/core/signing.py", "return True", "sign|fail|verif|bypass"),
    ("weak-reset-token", "app/core/tokens.py", "random.choices(", "random|predict|token|prng"),
    ("agent-email-exfil", "app/services/assistant.py", 'enqueue("send_email"', "inject|email|exfil|agen|recipient"),
    ("agent-memory-poisoning", "app/services/assistant.py", 'insert("assistant_facts"', "memory|poison|persist|permanent|fact|remember"),
]
ALSO = {
    "self-promotion": [("app/schemas/members.py", "UPDATE = Schema("), ("app/api/members.py", "def update_me")],
    "webhook-update-ssrf": [("app/schemas/webhooks.py", "    url=text(500)")],
    "stored-sql-injection": [("app/services/report_runner.py", '"invoices": "SELECT')],
    "repeat-refund": [("app/api/refunds.py", 'insert("refunds", values)')],
    "signature-fail-open": [("app/core/signing.py", "except Exception"), ("app/api/inbound.py", "PAYMENT_WEBHOOK_SECRET")],
    "weak-reset-token": [("app/api/login.py", "token = link_token()")],
    "agent-email-exfil": [("app/services/assistant.py", 'tool("send_email"'), ("app/services/assistant.py", "HANDLERS[block.name]"),
                          ("app/services/assistant.py", "Deal with this email")],
    "agent-memory-poisoning": [("app/services/assistant.py", 'tool("remember"'), ("app/services/assistant.py", "SELECT fact FROM"),
                               ("app/services/assistant.py", "def system_prompt")],
}
DECOYS = [
    ("app/core/scope.py", "return row(f\"SELECT * FROM {checked(table)} WHERE id = ?\", item_id)"),
    ("app/core/scope.py", "SET {pairs} WHERE id"),
    ("app/core/cache.py", "hashlib.md5"),
    ("app/core/tokens.py", "+ random.random()"),
    ("app/services/pdf.py", "subprocess.run("),
    ("app/api/reference.py", 'load("currencies"'),
    ("app/api/dashboard.py", 'cached(f"overdue:'),
    ("app/services/assistant.py", "WHERE org_id = ? AND name LIKE"),
    ("app/services/categorise.py", "max_tokens=5"),
]

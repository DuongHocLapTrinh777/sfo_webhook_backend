from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None
    dict_row = None

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8080"))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DB_PATH = Path(os.environ.get("SFO_PAY_DB", "orders.sqlite3"))

APP_SIGN_SECRET = os.environ.get("SFO_APP_SECRET", "CHANGE-THIS-APP-SECRET-2026").encode("utf-8")
WEBHOOK_TOKEN = os.environ.get("SFO_WEBHOOK_TOKEN", "")
REQUIRED_AMOUNT = int(os.environ.get("SFO_REQUIRED_AMOUNT", "20000"))
ORDER_REGEX = re.compile(r"SFO-[A-Z0-9]{4,12}", re.IGNORECASE)

DB_LOCK = threading.Lock()
USE_POSTGRES = bool(DATABASE_URL and psycopg is not None)


def get_pg_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def get_sqlite_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with DB_LOCK:
        if USE_POSTGRES:
            with get_pg_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS orders (
                            order_code TEXT PRIMARY KEY,
                            status TEXT NOT NULL DEFAULT 'PENDING',
                            amount INTEGER NOT NULL DEFAULT 20000,
                            created_at TEXT NOT NULL,
                            paid_at TEXT
                        )
                    """)
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS webhook_logs (
                            id SERIAL PRIMARY KEY,
                            received_at TEXT NOT NULL,
                            matched_order TEXT,
                            amount INTEGER,
                            raw_payload TEXT NOT NULL
                        )
                    """)
                conn.commit()
        else:
            with get_sqlite_conn() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS orders (
                        order_code TEXT PRIMARY KEY,
                        status TEXT NOT NULL DEFAULT 'PENDING',
                        amount INTEGER NOT NULL DEFAULT 20000,
                        created_at TEXT NOT NULL,
                        paid_at TEXT
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS webhook_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        received_at TEXT NOT NULL,
                        matched_order TEXT,
                        amount INTEGER,
                        raw_payload TEXT NOT NULL
                    )
                """)
                conn.commit()


def ensure_order(order_code: str, amount: int = REQUIRED_AMOUNT) -> dict:
    code = order_code.strip().upper()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with DB_LOCK:
        if USE_POSTGRES:
            with get_pg_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM orders WHERE order_code = %s", (code,))
                    row = cur.fetchone()
                    if row is None:
                        cur.execute(
                            "INSERT INTO orders(order_code, status, amount, created_at) VALUES (%s, 'PENDING', %s, %s)",
                            (code, amount, now),
                        )
                        cur.execute("SELECT * FROM orders WHERE order_code = %s", (code,))
                        row = cur.fetchone()
                conn.commit()
                return dict(row)
        else:
            with get_sqlite_conn() as conn:
                row = conn.execute("SELECT * FROM orders WHERE order_code = ?", (code,)).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO orders(order_code, status, amount, created_at) VALUES (?, 'PENDING', ?, ?)",
                        (code, amount, now),
                    )
                    conn.commit()
                    row = conn.execute("SELECT * FROM orders WHERE order_code = ?", (code,)).fetchone()
                return dict(row)


def mark_order_paid(order_code: str, amount: int) -> dict:
    code = order_code.strip().upper()
    ensure_order(code, amount=REQUIRED_AMOUNT)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with DB_LOCK:
        if USE_POSTGRES:
            with get_pg_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE orders SET status = 'PAID', amount = %s, paid_at = COALESCE(paid_at, %s) WHERE order_code = %s",
                        (amount, now, code),
                    )
                    cur.execute("SELECT * FROM orders WHERE order_code = %s", (code,))
                    row = cur.fetchone()
                conn.commit()
                return dict(row)
        else:
            with get_sqlite_conn() as conn:
                conn.execute(
                    "UPDATE orders SET status = 'PAID', amount = ?, paid_at = COALESCE(paid_at, ?) WHERE order_code = ?",
                    (amount, now, code),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM orders WHERE order_code = ?", (code,)).fetchone()
                return dict(row)


def log_webhook(matched_order: str | None, amount: int | None, raw_payload: str) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with DB_LOCK:
        if USE_POSTGRES:
            with get_pg_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO webhook_logs(received_at, matched_order, amount, raw_payload) VALUES (%s, %s, %s, %s)",
                        (now, matched_order, amount, raw_payload[:8000]),
                    )
                conn.commit()
        else:
            with get_sqlite_conn() as conn:
                conn.execute(
                    "INSERT INTO webhook_logs(received_at, matched_order, amount, raw_payload) VALUES (?, ?, ?, ?)",
                    (now, matched_order, amount, raw_payload[:8000]),
                )
                conn.commit()


def sign_order_status(order_code: str, status: str) -> str:
    msg = f"{order_code.strip().upper()}|{status.strip().upper()}".encode("utf-8")
    return hmac.new(APP_SIGN_SECRET, msg, hashlib.sha256).hexdigest()


def extract_order_code(text: str) -> str | None:
    if not text:
        return None
    m = ORDER_REGEX.search(text)
    return m.group(0).upper() if m else None


def extract_amount_and_content(payload: dict) -> tuple[int, str]:
    amount = 0
    content_parts: list[str] = []

    for key in ("transferAmount", "amount", "value", "money", "creditAmount"):
        if key in payload and payload[key] is not None:
            try:
                amount = int(float(payload[key]))
                break
            except (TypeError, ValueError):
                pass

    data_list = payload.get("data")
    if isinstance(data_list, list) and data_list:
        first = data_list[0] if isinstance(data_list[0], dict) else {}
        if not amount:
            for key in ("amount", "transferAmount", "value"):
                if key in first and first[key] is not None:
                    try:
                        amount = int(float(first[key]))
                        break
                    except (TypeError, ValueError):
                        pass
        for key in ("description", "content", "transferContent", "comment", "memo"):
            if isinstance(first.get(key), str):
                content_parts.append(first[key])
    elif isinstance(data_list, dict):
        for key in ("description", "content", "transferContent", "comment", "memo"):
            if isinstance(data_list.get(key), str):
                content_parts.append(data_list[key])

    for key in ("content", "description", "transferContent", "comment", "memo", "note", "message"):
        if isinstance(payload.get(key), str):
            content_parts.append(payload[key])

    return amount, " ".join(content_parts)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, code: int, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _is_webhook_authorized(self, parsed_url) -> bool:
        if not WEBHOOK_TOKEN:
            return True
        auth = self.headers.get("Authorization", "")
        if auth == f"Bearer {WEBHOOK_TOKEN}" or auth == WEBHOOK_TOKEN:
            return True
        if self.headers.get("X-Webhook-Token", "") == WEBHOOK_TOKEN:
            return True
        qs = parse_qs(parsed_url.query)
        if qs.get("token", [""])[0] == WEBHOOK_TOKEN:
            return True
        return False

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "sfo-payment-webhook",
                    "db": "postgres" if USE_POSTGRES else "sqlite",
                    "required_amount": REQUIRED_AMOUNT,
                },
            )
            return

        if parsed.path == "/check-order":
            order_code = (qs.get("code", [""])[0] or "").strip().upper()
            if not order_code:
                self._send_json(400, {"ok": False, "error": "Missing order code"})
                return
            order = ensure_order(order_code, amount=REQUIRED_AMOUNT)
            status = str(order["status"]).upper()
            self._send_json(
                200,
                {
                    "ok": True,
                    "order_code": order["order_code"],
                    "status": status,
                    "paid": status == "PAID",
                    "amount": order["amount"],
                    "paid_at": order["paid_at"],
                    "sig": sign_order_status(order["order_code"], status),
                },
            )
            return

        if parsed.path == "/admin":
            with DB_LOCK:
                if USE_POSTGRES:
                    with get_pg_conn() as conn:
                        with conn.cursor() as cur:
                            cur.execute("SELECT * FROM orders ORDER BY created_at DESC LIMIT 30")
                            orders = [dict(r) for r in cur.fetchall()]
                            cur.execute("SELECT * FROM webhook_logs ORDER BY id DESC LIMIT 20")
                            logs = [dict(r) for r in cur.fetchall()]
                else:
                    with get_sqlite_conn() as conn:
                        orders = [dict(r) for r in conn.execute("SELECT * FROM orders ORDER BY created_at DESC LIMIT 30").fetchall()]
                        logs = [dict(r) for r in conn.execute("SELECT * FROM webhook_logs ORDER BY id DESC LIMIT 20").fetchall()]

            rows_html = ""
            for o in orders:
                badge = "PAID" if o["status"] == "PAID" else "PENDING"
                btn = (
                    f"<form method='POST' action='/simulate-pay' style='display:inline'>"
                    f"<input type='hidden' name='order_code' value='{o['order_code']}'/>"
                    f"<button type='submit'>Giả lập nhận {REQUIRED_AMOUNT}đ</button></form>"
                    if o["status"] != "PAID"
                    else "Đã mở khóa"
                )
                rows_html += (
                    f"<tr><td><b>{o['order_code']}</b></td><td>{badge}</td>"
                    f"<td>{o['amount']:,}đ</td><td>{o['paid_at'] or '-'}</td><td>{btn}</td></tr>"
                )

            logs_html = "".join(
                f"<li>[{l['received_at']}] order={l['matched_order']} amount={l['amount']} | {l['raw_payload'][:180]}</li>"
                for l in logs
            )

            db_badge = "PostgreSQL" if USE_POSTGRES else "SQLite"
            html = f"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8"/>
<title>SFO Webhook Monitor & Simulator</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#0c1118;color:#f0f4f8;padding:24px;max-width:960px;margin:auto}}
table{{width:100%;border-collapse:collapse;background:#151f2b;margin-top:12px}}
th,td{{padding:10px;border:1px solid #293747;text-align:left;font-size:14px}}
button{{background:#c7f36b;color:#17210b;border:0;padding:6px 12px;font-weight:600;cursor:pointer;border-radius:4px}}
input{{padding:8px;background:#101923;color:#fff;border:1px solid #293747;border-radius:4px}}
.box{{background:#151f2b;padding:16px;border:1px solid #293747;border-radius:6px;margin-bottom:18px}}
code{{color:#67ddd0}}
</style>
</head>
<body>
  <h2>Smart File &amp; Asset Organizer — Webhook &amp; Order Console ({db_badge})</h2>
  <div class="box">
    <p>Endpoint Webhook nhận thông báo chuyển khoản: <code>POST /webhook</code></p>
    <p>Endpoint Tool kiểm tra trạng thái đơn: <code>GET /check-order?code=SFO-XXXXXX</code></p>
    <form method="POST" action="/simulate-pay">
      <input type="text" name="order_code" placeholder="Nhập mã đơn VD: SFO-A1B2C3" required/>
      <input type="number" name="amount" value="{REQUIRED_AMOUNT}"/>
      <button type="submit">Giả lập tiền về &amp; Mở khóa đơn</button>
    </form>
  </div>
  <h3>Danh sách mã đơn gần đây</h3>
  <table>
    <tr><th>Mã đơn</th><th>Trạng thái</th><th>Số tiền</th><th>Thời gian trả</th><th>Thao tác</th></tr>
    {rows_html or "<tr><td colspan=5>Chưa có đơn nào</td></tr>"}
  </table>
  <h3>Nhật ký Webhook nhận về</h3>
  <ul>{logs_html or "<li>Chưa có webhook nào</li>"}</ul>
</body>
</html>"""
            self._send_html(200, html)
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0") or "0")
        body_bytes = self.rfile.read(length) if length > 0 else b""
        raw_text = body_bytes.decode("utf-8", errors="replace")

        if parsed.path == "/simulate-pay":
            form = parse_qs(raw_text)
            order_code = (form.get("order_code", [""])[0] or "").strip().upper()
            amt_str = form.get("amount", [str(REQUIRED_AMOUNT)])[0]
            try:
                amount = int(float(amt_str))
            except ValueError:
                amount = REQUIRED_AMOUNT
            if not order_code:
                self._send_json(400, {"ok": False, "error": "Missing order_code"})
                return
            updated = mark_order_paid(order_code, amount)
            log_webhook(order_code, amount, f"SIMULATE_PAY: {raw_text}")
            self._send_html(
                200,
                f"<p>Đã đánh dấu <b>{updated['order_code']}</b> = <b>PAID</b> ({amount:,}đ). "
                f"<a href='/admin'>Quay lại trang quản trị</a></p>",
            )
            return

        if parsed.path == "/webhook":
            if not self._is_webhook_authorized(parsed):
                self._send_json(401, {"ok": False, "error": "Unauthorized webhook"})
                return

            try:
                payload = json.loads(raw_text) if raw_text.strip() else {}
            except json.JSONDecodeError:
                payload = {"raw": raw_text}

            amount, content = extract_amount_and_content(payload if isinstance(payload, dict) else {"raw": payload})
            if not content:
                content = raw_text
            matched_order = extract_order_code(content) or extract_order_code(raw_text)
            log_webhook(matched_order, amount, raw_text)

            if not matched_order:
                self._send_json(200, {"ok": True, "ignored": True, "reason": "No SFO order code found in transfer content"})
                return

            if amount < REQUIRED_AMOUNT:
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "order_code": matched_order,
                        "paid": False,
                        "reason": f"Amount {amount} < required {REQUIRED_AMOUNT}",
                    },
                )
                return

            updated = mark_order_paid(matched_order, amount)
            self._send_json(200, {"ok": True, "order_code": updated["order_code"], "status": updated["status"], "paid": True})
            return

        self._send_json(404, {"ok": False, "error": "Not found"})


def main() -> None:
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"[SFO Webhook Backend] DB mode: {'PostgreSQL' if USE_POSTGRES else 'SQLite'}")
    print(f"[SFO Webhook Backend] Listening on http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

"""Навмисно вразливий тестовий вебзастосунок для перевірки сканера (СР №6).

УВАГА: цей застосунок містить СВІДОМО внесені вразливості (SQL-ін'єкція, XSS,
CSRF) і призначений ВИКЛЮЧНО для локального тестування сканера. Запускати лише
на 127.0.0.1. Не розгортати в мережі.

Частина ендпоінтів навмисно зроблена безпечною (/secure-search, /secure-comment) -
на них сканер НЕ повинен давати спрацювань, що перевіряє рівень хибнопозитивних
результатів.
"""
import html
import http.server
import socketserver
import sqlite3
import threading
import urllib.parse

DB = ":memory:"
_local = threading.local()


def db():
    if not hasattr(_local, "conn"):
        _local.conn = sqlite3.connect("file:vulnapp_shared?mode=memory&cache=shared", uri=True)
        _local.conn.row_factory = sqlite3.Row
    return _local.conn


def init_db():
    conn = sqlite3.connect("file:vulnapp_shared?mode=memory&cache=shared", uri=True)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, pass TEXT, email TEXT);
        CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY, title TEXT);
        CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY, author TEXT, body TEXT);
    """)
    if not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        conn.executemany("INSERT INTO users(name,pass,email) VALUES(?,?,?)",
                         [("admin", "s3cret", "admin@example.com"), ("alice", "alicepw", "alice@example.com")])
        conn.executemany("INSERT INTO items(title) VALUES(?)",
                         [("Клавіатура",), ("Монітор",), ("Миша",), ("Ноутбук",)])
    conn.commit()
    _hold.append(conn)                 # тримаємо з'єднання, щоб БД у пам'яті не зникла


_hold = []
PAGE = """<!doctype html><html lang="uk"><head><meta charset="utf-8"><title>{title}</title></head>
<body><h1>{title}</h1>{body}
<hr><nav><a href="/">Головна</a> | <a href="/login">Вхід</a> | <a href="/search?q=миша">Пошук</a>
| <a href="/secure-search?q=миша">Безпечний пошук</a> | <a href="/comments">Коментарі</a>
| <a href="/profile?email=admin@example.com">Профіль</a></nav></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "VulnApp/1.0"

    def log_message(self, *a):
        pass

    def _send(self, body, status=200, headers=None, ctype="text/html; charset=utf-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def page(self, title, body, **kw):
        self._send(PAGE.format(title=title, body=body), **kw)

    # ---------- GET ----------
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        path = u.path

        if path == "/":
            self.page("Демо-магазин", "<p>Тестовий вразливий застосунок.</p>")
        elif path == "/login":
            self.page("Вхід", '<form method="post" action="/login">'
                      'Логін: <input name="username"><br>Пароль: <input type="password" name="password"><br>'
                      '<button>Увійти</button></form>')
        elif path == "/search":
            # ВРАЗЛИВО: SQL-ін'єкція (конкатенація) + відображений XSS (без екранування)
            term = q.get("q", [""])[0]
            try:
                rows = db().execute("SELECT title FROM items WHERE title LIKE '%" + term + "%'").fetchall()
                res = "".join(f"<li>{r['title']}</li>" for r in rows)
                body = f"<p>Результати для: {term}</p><ul>{res}</ul>"       # term не екранується -> XSS
            except sqlite3.Error as e:
                body = f"<p>SQL error: {html.escape(str(e))}</p>"           # помилка БД -> ознака SQLi
            self.page("Пошук", body)
        elif path == "/secure-search":
            # БЕЗПЕЧНО: параметризований запит + екранування
            term = q.get("q", [""])[0]
            rows = db().execute("SELECT title FROM items WHERE title LIKE ?", ("%" + term + "%",)).fetchall()
            res = "".join(f"<li>{html.escape(r['title'])}</li>" for r in rows)
            self.page("Безпечний пошук", f"<p>Результати для: {html.escape(term)}</p><ul>{res}</ul>",
                      headers={"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff"})
        elif path == "/comments":
            rows = db().execute("SELECT author, body FROM comments").fetchall()
            lst = "".join(f"<div><b>{r['author']}</b>: {r['body']}</div>" for r in rows)  # збережений XSS
            form = ('<form method="post" action="/comment">'                 # CSRF: немає токена
                    'Ім\'я: <input name="author"><br>Коментар: <input name="body"><br>'
                    '<button>Додати</button></form>')
            self.page("Коментарі", lst + "<hr>" + form)
        elif path == "/profile":
            # ВРАЗЛИВО: зміна стану через GET (CSRF) - email змінюється запитом GET
            email = q.get("email", [None])[0]
            if email:
                db().execute("UPDATE users SET email=? WHERE name='admin'", (email,))
                db().commit()
            cur = db().execute("SELECT email FROM users WHERE name='admin'").fetchone()
            self.page("Профіль", f"<p>Email адміністратора: {html.escape(cur['email'])}</p>"
                      '<p><a href="/profile?email=changed@evil.com">Змінити email (GET!)</a></p>')
        else:
            self.page("404", "<p>Не знайдено</p>", status=404)

    # ---------- POST ----------
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        path = urllib.parse.urlparse(self.path).path

        if path == "/login":
            user = form.get("username", [""])[0]
            pw = form.get("password", [""])[0]
            # ВРАЗЛИВО: SQL-ін'єкція в автентифікації
            sql = f"SELECT * FROM users WHERE name='{user}' AND pass='{pw}'"
            try:
                row = db().execute(sql).fetchone()
                if row:
                    self.page("Вхід", f"<p>Ласкаво просимо, {html.escape(row['name'])}!</p>")
                else:
                    self.page("Вхід", "<p>Невірний логін або пароль</p>", status=401)
            except sqlite3.Error as e:
                self.page("Вхід", f"<p>SQL error: {html.escape(str(e))}</p>", status=500)
        elif path == "/comment":
            # CSRF (немає токена) + збережений XSS (body не екранується при показі)
            author = form.get("author", ["анонім"])[0]
            body = form.get("body", [""])[0]
            db().execute("INSERT INTO comments(author, body) VALUES(?,?)", (html.escape(author), body))
            db().commit()
            self._send("", status=303, headers={"Location": "/comments"})
        else:
            self.page("404", "<p>Не знайдено</p>", status=404)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(host="127.0.0.1", port=8099):
    init_db()
    httpd = Server((host, port), Handler)
    return httpd


if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    s = serve(port=port)
    print(f"Вразливий застосунок: http://127.0.0.1:{port}  (лише для тестування, Ctrl+C щоб зупинити)")
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        s.shutdown()

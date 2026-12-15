"""Простий HTTP-клієнт поверх стандартної бібліотеки (без зовнішніх залежностей)."""
import time
import urllib.error
import urllib.parse
import urllib.request


class Response:
    def __init__(self, url, status, headers, body, elapsed, set_cookies):
        self.url = url
        self.status = status
        self.headers = headers              # dict нижнього регістру
        self.body = body
        self.elapsed = elapsed
        self.set_cookies = set_cookies


class Client:
    def __init__(self, timeout=5, user_agent="WebScan/1.0 (educational)"):
        self.timeout = timeout
        self.ua = user_agent
        self.count = 0
        # Прямі з'єднання, без системного проксі (сканер працює з локальними цілями)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @staticmethod
    def _safe(url):
        sp = urllib.parse.urlsplit(url)
        path = urllib.parse.quote(sp.path, safe="/%")
        query = urllib.parse.quote(sp.query, safe="=&%/+")
        return urllib.parse.urlunsplit((sp.scheme, sp.netloc, path, query, ""))

    def request(self, url, method="GET", data=None):
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(self._safe(url), data=data, method=method, headers={"User-Agent": self.ua})
        t0 = time.perf_counter()
        self.count += 1
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                body = r.read().decode("utf-8", "replace")
                status, info = r.status, r.headers
                final = r.geturl()
        except urllib.error.HTTPError as e:                 # 4xx/5xx - теж відповідь
            body = e.read().decode("utf-8", "replace")
            status, info, final = e.code, e.headers, url
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            return Response(url, 0, {}, f"[network error: {e}]", time.perf_counter() - t0, [])
        headers = {k.lower(): v for k, v in info.items()}
        cookies = info.get_all("Set-Cookie") or []
        return Response(final, status, headers, body, time.perf_counter() - t0, cookies)

    def get(self, url):
        return self.request(url, "GET")

    def post(self, url, data):
        return self.request(url, "POST", data)

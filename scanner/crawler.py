"""Краулер: обходить сторінки в межах одного хоста і збирає посилання, параметри GET і форми."""
import urllib.parse
from html.parser import HTMLParser


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            self._form["inputs"].append({"name": a.get("name"), "type": a.get("type", "text"), "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def parse(url, body):
    p = _Parser()
    try:
        p.feed(body)
    except Exception:
        pass
    links = [urllib.parse.urljoin(url, h) for h in p.links]
    for f in p.forms:
        f["action"] = urllib.parse.urljoin(url, f["action"])
    return links, p.forms


def same_host(a, b):
    return urllib.parse.urlparse(a).netloc == urllib.parse.urlparse(b).netloc


class Crawler:
    def __init__(self, client, base, max_pages=40):
        self.client = client
        self.base = base.rstrip("/")
        self.max_pages = max_pages

    def crawl(self):
        """Повертає (pages, params, forms): відвідані URL, точки з GET-параметрами, знайдені форми."""
        seen, queue = set(), [self.base + "/"]
        pages, params, forms = [], [], []
        while queue and len(seen) < self.max_pages:
            url = queue.pop(0)
            norm = url.split("#")[0]
            if norm in seen or not same_host(norm, self.base):
                continue
            seen.add(norm)
            r = self.client.get(norm)
            if r.status == 0:
                continue
            pages.append(r)
            u = urllib.parse.urlparse(norm)
            if u.query:
                for name in urllib.parse.parse_qs(u.query):
                    params.append({"url": norm, "param": name})
            links, page_forms = parse(norm, r.body)
            forms.extend(page_forms)
            for link in links:
                if same_host(link, self.base) and link.split("#")[0] not in seen:
                    queue.append(link)
        # прибрати дублікати точок з параметрами
        uniq = {(p["url"].split("?")[0], p["param"]): p for p in params}
        return pages, list(uniq.values()), _dedup_forms(forms)


def _dedup_forms(forms):
    out, seen = [], set()
    for f in forms:
        key = (f["action"], f["method"], tuple(i["name"] for i in f["inputs"]))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out

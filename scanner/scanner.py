"""Оркестратор сканування: краулінг -> перевірки -> дедуплікація знахідок."""
from .checks import csrf, headers, sqli, xss
from .crawler import Crawler
from .http_client import Client

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class Scanner:
    def __init__(self, base_url, timeout=5, max_pages=40, on_event=None):
        self.base = base_url.rstrip("/")
        self.client = Client(timeout=timeout)
        self.max_pages = max_pages
        self.on_event = on_event or (lambda *a: None)

    def _emit(self, msg):
        self.on_event(msg)

    def scan(self):
        self._emit(f"Краулінг {self.base} ...")
        pages, params, forms = Crawler(self.client, self.base, self.max_pages).crawl()
        self._emit(f"Знайдено сторінок: {len(pages)}, точок з параметрами: {len(params)}, форм: {len(forms)}")

        findings = []

        # 1) заголовки і cookie - перевіряємо на головній сторінці (щоб не дублювати
        #    однакові зауваження для кожної сторінки сайту)
        if pages:
            findings += headers.check_headers(pages[0])
            findings += headers.check_cookies(pages[0])

        # 2) SQLi і XSS у GET-параметрах
        for p in params:
            self._emit(f"Перевірка параметра {p['param']} у {p['url'].split('?')[0]} ...")
            for check in (sqli.check_param, xss.check_param):
                f = check(self.client, p["url"], p["param"])
                if f:
                    findings.append(f)
            cg = csrf.check_state_changing_get(p)
            if cg:
                findings.append(cg)

        # 3) форми: SQLi (вхід), XSS (коментарі), CSRF
        for form in forms:
            self._emit(f"Перевірка форми {form['method'].upper()} {form['action']} ...")
            for f in (sqli.check_form(self.client, self.base, form),
                      xss.check_form(self.client, self.base, form),
                      csrf.check_form(self.base, form)):
                if f:
                    findings.append(f)

        findings = self._dedup(findings)
        findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["type"]))
        self._emit(f"Готово. Запитів: {self.client.count}. Знахідок: {len(findings)}")
        return {
            "target": self.base, "pages": len(pages), "params": len(params), "forms": len(forms),
            "requests": self.client.count, "findings": findings,
            "summary": self._summary(findings),
        }

    @staticmethod
    def _dedup(findings):
        out, seen = [], set()
        for f in findings:
            key = (f["type"], f["location"].split("?")[0], f.get("param"))
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out

    @staticmethod
    def _summary(findings):
        s = {k: 0 for k in SEV_ORDER}
        for f in findings:
            s[f["severity"]] = s.get(f["severity"], 0) + 1
        return s

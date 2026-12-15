"""Виявлення відображеного XSS за унікальним маркером.

У параметр підставляється унікальне навантаження з символами < > " '. Якщо воно
повертається у відповіді БЕЗ екранування (тобто у вигляді активного HTML, а не
&lt;...&gt;), параметр уразливий. Перевірка саме на неекранований варіант
відсіює застосунки, які коректно екранують вивід (мінімізація хибнопозитивних).
"""
import urllib.parse

MARKER = "xSc9Qz"
# навантаження без одинарної лапки, щоб не конфліктувати з перевіркою SQLi,
# але з кутовими дужками - їх неекранована поява і є ознакою XSS
PAYLOAD = f"<{MARKER}>"
ESCAPED = [f"&lt;{MARKER}", f"&#60;{MARKER}"]


def _set_param(url, param, value):
    u = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(u.query)
    qs[param] = [value]
    return u._replace(query=urllib.parse.urlencode(qs, doseq=True)).geturl()


def check_param(client, url, param):
    r = client.get(_set_param(url, param, PAYLOAD))
    if r.status == 0:
        return None
    reflected_raw = PAYLOAD in r.body                       # навантаження повернулося як є
    escaped = any(e in r.body for e in ESCAPED)
    if reflected_raw and not escaped:
        return {
            "type": "Відображений XSS", "severity": "high", "cwe": "CWE-79",
            "location": f"GET {url}", "param": param,
            "evidence": f"Маркер {PAYLOAD} повернувся без екранування (кутові дужки не нейтралізовано)",
            "confidence": "висока",
            "remediation": "Екранувати вивід відповідно до контексту (HTML/атрибут/JS); "
                           "Content-Security-Policy; за можливості автоекранування шаблонізатора.",
        }
    return None


def check_form(client, url, form):
    """Перевірка форм на збережений/відображений XSS: надсилаємо навантаження і шукаємо його на сторінці."""
    fields = [i["name"] for i in form["inputs"] if i.get("name") and i["type"] not in ("submit", "button")]
    if not fields:
        return None
    data = {n: (PAYLOAD if n == fields[-1] else "test") for n in fields}
    client.post(form["action"], data)
    # шукаємо навантаження на сторінці, куди зазвичай потрапляють такі дані
    for probe in (form["action"], url, urllib.parse.urljoin(url, "/comments")):
        r = client.get(probe)
        if r.status and PAYLOAD in r.body and not any(e in r.body for e in ESCAPED):
            return {
                "type": "Збережений XSS", "severity": "high", "cwe": "CWE-79",
                "location": f"POST {form['action']} -> {probe}", "param": fields[-1],
                "evidence": f"Навантаження {PAYLOAD} збережено і відображено без екранування",
                "confidence": "висока",
                "remediation": "Екранувати вивід при відображенні збережених даних; валідація на вводі; CSP.",
            }
    return None

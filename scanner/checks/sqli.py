"""Виявлення SQL-ін'єкцій двома незалежними методами, щоб зменшити хибнопозитивні.

1. На основі помилки: одинарна лапка викликає повідомлення про помилку БД, якого
   немає у звичайній відповіді.
2. Булева (сліпа): порівнюються відповіді на умову, що завжди істинна (' OR '1'='1)
   і завжди хибна (' AND '1'='2). Якщо застосунок уразливий, вони відрізняються, а
   відповідь на істинну умову близька до звичайної. Спрацювання підтверджується,
   лише коли обидва методи або булевий метод чітко вказують на ін'єкцію.
"""
import urllib.parse

SQL_ERRORS = ["sql error", "sqlite3.", "syntax error", "unrecognized token", "near \"",
              "you have an error in your sql", "unterminated", "odbc", "psql:", "pg::"]
TRUE_PAYLOAD = "' OR '1'='1"
FALSE_PAYLOAD = "' AND '1'='2"
QUOTE = "'"


def _set_param(url, param, value):
    u = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(u.query)
    qs[param] = [value]
    return u._replace(query=urllib.parse.urlencode(qs, doseq=True)).geturl()


def _similar(a, b):
    """Груба схожість двох тіл за довжиною (0..1)."""
    if not a and not b:
        return 1.0
    return 1 - abs(len(a) - len(b)) / max(len(a), len(b), 1)


def _has_error(body):
    low = body.lower()
    return any(e in low for e in SQL_ERRORS)


def check_param(client, url, param):
    base = client.get(url)
    if base.status == 0:
        return None
    err = client.get(_set_param(url, param, "test" + QUOTE))
    r_true = client.get(_set_param(url, param, "test" + TRUE_PAYLOAD))
    r_false = client.get(_set_param(url, param, "test" + FALSE_PAYLOAD))

    error_based = _has_error(err.body) and not _has_error(base.body)
    # булева: істинна умова схожа на базову, хибна - помітно інша
    boolean_based = (_similar(r_true.body, base.body) > 0.95 and
                     _similar(r_false.body, base.body) < 0.9 and
                     _similar(r_true.body, r_false.body) < 0.9)
    if not (error_based or boolean_based):
        return None
    method = []
    if error_based:
        method.append("на основі помилки БД")
    if boolean_based:
        method.append("булева (сліпа)")
    return {
        "type": "SQL-ін'єкція", "severity": "critical", "cwe": "CWE-89",
        "location": f"GET {url}", "param": param,
        "evidence": f"Метод: {', '.join(method)}. Корисне навантаження: {TRUE_PAYLOAD}",
        "confidence": "висока" if (error_based and boolean_based) else "середня",
        "remediation": "Використовувати параметризовані запити (prepared statements) замість конкатенації; "
                       "перевіряти вхідні дані; обліковий запис БД з мінімальними правами.",
    }


def check_form(client, url, form):
    """Перевірка POST-форм (наприклад, входу) на ін'єкцію в автентифікації."""
    fields = [i["name"] for i in form["inputs"] if i.get("name") and i["type"] not in ("submit", "button", "hidden")]
    if not fields:
        return None
    base_data = {n: "test" for n in fields}
    base = client.post(form["action"], base_data)
    inj = dict(base_data)
    inj[fields[0]] = TRUE_PAYLOAD
    r = client.post(form["action"], inj)
    err = client.post(form["action"], {**base_data, fields[0]: "test" + QUOTE})
    error_based = _has_error(err.body) and not _has_error(base.body)
    # ознака обходу автентифікації: істинна умова дає іншу (успішну) відповідь, ніж невірні дані
    auth_bypass = r.status != base.status or (_similar(r.body, base.body) < 0.9 and r.status == 200)
    if not (error_based or auth_bypass):
        return None
    return {
        "type": "SQL-ін'єкція (автентифікація)", "severity": "critical", "cwe": "CWE-89",
        "location": f"POST {form['action']}", "param": fields[0],
        "evidence": f"Обхід перевірки через {TRUE_PAYLOAD}" + ("; помилка БД на лапку" if error_based else ""),
        "confidence": "висока" if (error_based and auth_bypass) else "середня",
        "remediation": "Параметризовані запити; хешування паролів; не будувати SQL конкатенацією вводу.",
    }

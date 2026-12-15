"""Виявлення відсутності захисту від CSRF.

Два випадки:
1. POST-форма, що змінює стан, не містить прихованого анти-CSRF токена.
2. Операція, що змінює стан, виконується через GET (параметр у посиланні змінює дані).
Щоб зменшити хибнопозитивні, форми лише для пошуку (GET) і форми входу не позначаються.
"""
import re
import urllib.parse

TOKEN_HINTS = ("csrf", "token", "authenticity", "nonce", "_token", "xsrf")
STATE_CHANGING_HINTS = ("email", "delete", "update", "change", "transfer", "password", "role", "admin", "add", "remove")


def check_form(url, form):
    if form["method"] != "post":
        return None
    names = [i.get("name", "") or "" for i in form["inputs"]]
    has_token = any(any(h in (n or "").lower() for h in TOKEN_HINTS) for n in names)
    has_hidden_token = any(i.get("type") == "hidden" and any(h in (i.get("name") or "").lower() for h in TOKEN_HINTS)
                           for i in form["inputs"])
    if has_token or has_hidden_token:
        return None
    return {
        "type": "Відсутній захист від CSRF", "severity": "medium", "cwe": "CWE-352",
        "location": f"POST {form['action']}", "param": ", ".join(n for n in names if n),
        "evidence": "POST-форма, що змінює стан, не містить прихованого анти-CSRF токена",
        "confidence": "середня",
        "remediation": "Додати унікальний анти-CSRF токен у кожну форму і перевіряти його на сервері; "
                       "cookie з SameSite=Strict/Lax; перевірка заголовка Origin/Referer.",
    }


def check_state_changing_get(param_point):
    url, param = param_point["url"], param_point["param"]
    if any(h in param.lower() for h in STATE_CHANGING_HINTS):
        return {
            "type": "Зміна стану через GET (CSRF)", "severity": "medium", "cwe": "CWE-352",
            "location": f"GET {url.split('?')[0]}", "param": param,
            "evidence": f"Параметр '{param}' у GET-запиті, схоже, змінює стан (операцію можна нав'язати посиланням)",
            "confidence": "низька",
            "remediation": "Операції, що змінюють дані, виконувати лише через POST з анти-CSRF токеном; "
                           "GET має бути безпечним (ідемпотентним).",
        }
    return None

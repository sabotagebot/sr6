"""Перевірка заголовків безпеки відповіді та прапорців cookie."""

SECURITY_HEADERS = {
    "content-security-policy": ("Content-Security-Policy", "medium",
                                "Обмежує джерела скриптів, пом'якшує наслідки XSS"),
    "x-content-type-options": ("X-Content-Type-Options: nosniff", "low",
                               "Забороняє браузеру вгадувати тип вмісту"),
    "x-frame-options": ("X-Frame-Options або CSP frame-ancestors", "low",
                        "Захист від clickjacking"),
    "strict-transport-security": ("Strict-Transport-Security (HSTS)", "low",
                                  "Примусове використання HTTPS"),
    "referrer-policy": ("Referrer-Policy", "info", "Обмежує витік адрес через Referer"),
}


def check_headers(resp):
    findings = []
    present = {k.lower() for k in resp.headers}
    for key, (title, sev, why) in SECURITY_HEADERS.items():
        if key not in present:
            findings.append({
                "type": "Відсутній заголовок безпеки", "severity": sev, "cwe": "CWE-693",
                "location": resp.url, "param": title,
                "evidence": f"Заголовок {title} відсутній у відповіді",
                "confidence": "висока",
                "remediation": f"Додати заголовок {title}. {why}.",
            })
    # сервер розкриває версію
    srv = resp.headers.get("server", "")
    if srv and any(c.isdigit() for c in srv):
        findings.append({
            "type": "Розкриття версії сервера", "severity": "info", "cwe": "CWE-200",
            "location": resp.url, "param": "Server",
            "evidence": f"Заголовок Server: {srv}",
            "confidence": "висока",
            "remediation": "Прибрати або узагальнити заголовок Server.",
        })
    return findings


def check_cookies(resp):
    findings = []
    for cookie in resp.set_cookies:
        low = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        missing = [flag for flag, token in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                   if token not in low]
        if missing:
            findings.append({
                "type": "Небезпечні прапорці cookie", "severity": "medium", "cwe": "CWE-1004",
                "location": resp.url, "param": name,
                "evidence": f"Cookie '{name}' без прапорців: {', '.join(missing)}",
                "confidence": "висока",
                "remediation": "Встановити Secure, HttpOnly і SameSite для cookie сеансу.",
            })
    return findings

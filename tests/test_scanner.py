import threading
import time

import pytest

from scanner.scanner import Scanner
from vulnapp.app import serve

PORT = 8097
BASE = f"http://127.0.0.1:{PORT}"


@pytest.fixture(scope="module")
def server():
    httpd = serve(port=PORT)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    time.sleep(0.4)
    yield
    httpd.shutdown()


@pytest.fixture(scope="module")
def result(server):
    return Scanner(BASE, max_pages=40).scan()


def types_at(result, substr):
    return {f["type"] for f in result["findings"] if substr in f["location"]}


def test_crawler_found_pages(result):
    assert result["pages"] >= 5
    assert result["forms"] >= 2


def test_sqli_detected(result):
    sqli = [f for f in result["findings"] if "SQL-ін" in f["type"]]
    locs = " ".join(f["location"] for f in sqli)
    assert "/search" in locs            # GET-параметр
    assert "/login" in locs             # форма входу
    assert all(f["severity"] == "critical" for f in sqli)


def test_reflected_xss_detected(result):
    assert "Відображений XSS" in types_at(result, "/search")


def test_stored_xss_detected(result):
    xss = [f for f in result["findings"] if "XSS" in f["type"] and "comment" in f["location"]]
    assert xss and xss[0]["severity"] == "high"


def test_csrf_detected(result):
    csrf = [f for f in result["findings"] if "CSRF" in f["type"]]
    locs = " ".join(f["location"] for f in csrf)
    assert "/comment" in locs
    assert any("profile" in f["location"] for f in csrf)       # зміна стану через GET


def test_no_false_positive_on_secure_endpoint(result):
    """Головна перевірка якості: на /secure-search немає SQLi/XSS."""
    secure = types_at(result, "/secure-search")
    assert "SQL-ін'єкція" not in secure
    assert "Відображений XSS" not in secure


def test_missing_security_headers(result):
    assert any("заголовок" in f["type"] for f in result["findings"])


def test_summary_counts_match(result):
    assert sum(result["summary"].values()) == len(result["findings"])
    assert result["summary"]["critical"] >= 2


def test_report_generation(tmp_path, result):
    from scanner.report import save_all
    html_path = save_all(result, str(tmp_path / "rep"))
    assert (tmp_path / "rep" / "report.json").exists()
    body = open(html_path, encoding="utf-8").read()
    assert "SQL-ін" in body and "Критичний" in body

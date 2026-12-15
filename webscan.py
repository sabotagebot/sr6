"""WebScan (СР №6): автоматизований сканер веб-вразливостей (SQLi, XSS, CSRF, заголовки).

    python webscan.py --url http://127.0.0.1:8099
    python webscan.py --url http://127.0.0.1:8099 --out report --max-pages 40

УВАГА: запускати лише проти застосунків, які вам дозволено тестувати.
"""
import argparse
import sys

from scanner.report import save_all
from scanner.scanner import Scanner

if sys.stdout.isatty():
    SEV = {"critical": "\033[1;41m КРИТ \033[0m", "high": "\033[1;31m ВИСОК \033[0m",
           "medium": "\033[1;33m СЕРЕД \033[0m", "low": "\033[1;34m НИЗЬК \033[0m", "info": "\033[1;37m ІНФО  \033[0m"}
else:
    SEV = {"critical": "[ КРИТ ]", "high": "[ВИСОК]", "medium": "[СЕРЕД]", "low": "[НИЗЬК]", "info": "[ІНФО ]"}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="webscan.py", description="WebScan - сканер веб-вразливостей")
    ap.add_argument("--url", required=True, help="базова адреса, напр. http://127.0.0.1:8099")
    ap.add_argument("--out", default="report", help="каталог для звітів")
    ap.add_argument("--max-pages", type=int, default=40)
    ap.add_argument("--timeout", type=int, default=5)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)

    print(f"WebScan: ціль {a.url}\n")
    scanner = Scanner(a.url, timeout=a.timeout, max_pages=a.max_pages,
                      on_event=(lambda m: None) if a.quiet else (lambda m: print(f"  [*] {m}")))
    result = scanner.scan()

    s = result["summary"]
    print("\nПідсумок за рівнями:")
    for k in ("critical", "high", "medium", "low", "info"):
        print(f"  {SEV[k]}  {s.get(k, 0)}")
    print(f"\n{'№':>2}  {'Рівень':<6} {'Вразливість':<34} Розташування")
    print("-" * 92)
    for i, f in enumerate(result["findings"], 1):
        loc = f["location"]
        if len(loc) > 40:
            loc = loc[:37] + "..."
        print(f"{i:>2}  {SEV[f['severity']]}  {f['type']:<34.34} {loc}")

    html_path = save_all(result, a.out)
    print(f"\nЗвіти збережено: {a.out}/report.html, {a.out}/report.json")
    crit_high = s.get("critical", 0) + s.get("high", 0)
    return 1 if crit_high else 0


if __name__ == "__main__":
    sys.exit(main())

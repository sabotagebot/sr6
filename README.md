# СР №6. Автоматизоване тестування на вразливості (WebScan)

Власний сканер веб-вразливостей на стандартній бібліотеці Python: SQL-ін'єкції,
відображений і збережений XSS, CSRF, заголовки безпеки і прапорці cookie. Генерує
звіти HTML і JSON з рекомендаціями. Разом зі сканером — навмисно вразливий
тестовий застосунок для безпечної перевірки (лише localhost).


## Встановлення
```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt   # лише pytest для тестів; сам сканер без залежностей
```

## Використання
```bash
python vulnapp/app.py 8099                        # вікно 1: тестовий застосунок
python webscan.py --url http://127.0.0.1:8099     # вікно 2: сканування
# звіти: report/report.html, report/report.json
python -m pytest -q                               # 9 автотестів
```

## Структура
```
vulnapp/app.py          навмисно вразливий тестовий застосунок
scanner/crawler.py      краулер (сторінки, параметри, форми)
scanner/checks/         перевірки: sqli, xss, csrf, headers
scanner/report.py       звіти HTML і JSON
webscan.py              консольний застосунок
tests/                  pytest
docs/                   звіт і скріншоти
```

"""Генерація звітів: JSON і самодостатній HTML."""
import datetime
import html
import json
import os

SEV = {"critical": ("Критичний", "#b02a37"), "high": ("Високий", "#d6336c"),
       "medium": ("Середній", "#e8893b"), "low": ("Низький", "#3b7ddd"), "info": ("Інформація", "#6c757d")}


def save_json(result, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)


def save_html(result, path):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    s = result["summary"]
    cards = "".join(
        f'<div class="card" style="border-color:{SEV[k][1]}"><div class="num" style="color:{SEV[k][1]}">{s.get(k,0)}</div>'
        f'<div class="lbl">{SEV[k][0]}</div></div>' for k in ("critical", "high", "medium", "low", "info"))
    rows = ""
    for i, f in enumerate(result["findings"], 1):
        name, color = SEV[f["severity"]]
        rows += f"""<tr>
          <td>{i}</td>
          <td><span class="badge" style="background:{color}">{name}</span></td>
          <td><b>{html.escape(f['type'])}</b><div class="cwe">{f.get('cwe','')}</div></td>
          <td class="loc">{html.escape(f['location'])}<div class="param">{html.escape(f.get('param') or '')}</div></td>
          <td>{html.escape(f['evidence'])}<div class="conf">впевненість: {f.get('confidence','')}</div></td>
          <td class="rem">{html.escape(f['remediation'])}</td></tr>"""
    doc = f"""<!doctype html><html lang="uk"><head><meta charset="utf-8">
<title>Звіт сканування безпеки</title><style>
body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f4f6f8;color:#1b2631}}
.wrap{{max-width:1100px;margin:0 auto;padding:24px}}
h1{{font-size:22px;margin:0 0 4px}} .meta{{color:#667;margin-bottom:16px;font-size:14px}}
.cards{{display:flex;gap:12px;margin-bottom:20px}}
.card{{flex:1;background:#fff;border-top:4px solid;border-radius:8px;padding:14px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
.num{{font-size:30px;font-weight:700}} .lbl{{color:#667;font-size:13px}}
table{{width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
th,td{{padding:10px 12px;text-align:left;vertical-align:top;font-size:13px;border-bottom:1px solid #eee}}
th{{background:#2f3a4a;color:#fff;font-size:12px;text-transform:uppercase;letter-spacing:.3px}}
.badge{{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px;white-space:nowrap}}
.cwe,.param,.conf{{color:#889;font-size:11px;margin-top:3px}} .loc{{font-family:monospace;font-size:12px}}
.rem{{color:#334;max-width:280px}} .foot{{color:#889;font-size:12px;margin-top:16px}}
.sum{{background:#fff;border-radius:8px;padding:14px 18px;margin-bottom:20px;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
</style></head><body><div class="wrap">
<h1>Звіт автоматизованого сканування безпеки</h1>
<div class="meta">Ціль: <b>{html.escape(result['target'])}</b> &nbsp;·&nbsp; {ts} &nbsp;·&nbsp;
сторінок: {result['pages']}, форм: {result['forms']}, HTTP-запитів: {result['requests']}</div>
<div class="cards">{cards}</div>
<div class="sum">Усього знайдено вразливостей і зауважень: <b>{len(result['findings'])}</b>.
Критичні й високі потребують негайного виправлення.</div>
<table><thead><tr><th>#</th><th>Рівень</th><th>Вразливість</th><th>Розташування</th><th>Доказ</th><th>Рекомендація</th></tr></thead>
<tbody>{rows}</tbody></table>
<div class="foot">Згенеровано власним сканером WebScan (СР №6). Інструмент навчальний;
результати потребують перевірки фахівцем.</div>
</div></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)


def save_all(result, out_dir="report"):
    os.makedirs(out_dir, exist_ok=True)
    save_json(result, os.path.join(out_dir, "report.json"))
    save_html(result, os.path.join(out_dir, "report.html"))
    return os.path.join(out_dir, "report.html")

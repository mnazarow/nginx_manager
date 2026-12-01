#!/usr/bin/env python3
"""Проверка доступности интерфейса в браузере: axe-core (WCAG 2.1 A/AA и рекомендации) на всех страницах панели,
в окнах создания объектов и в окне восстановления копии — в светлой и тёмной темах.

    npm install axe-core          # один раз, в любом каталоге
    python3 tools/a11y_audit.py --url http://127.0.0.1:8088 --user admin --password '...' \\
        --axe node_modules/axe-core/axe.min.js --chrome /usr/bin/google-chrome

Код выхода 0 — нарушений нет; иначе список: правило, важность, число элементов, страница и пример элемента.
Требуется: pip install playwright; браузер Chromium/Chrome.
"""
import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from screenshots import PAGES  # noqa: E402 — тот же список страниц, что и для снимков экрана

TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"]
DIALOGS = ["#/sites", "#/streams", "#/certs", "#/users", "#/bans", "#/certs?tab=dns"]  # кнопка «Добавить…» в шапке
JS_RUN = """async (tags) => {
  const root = document.querySelector('.modal') || document;
  const r = await axe.run(root, { runOnly: { type: 'tag', values: tags }, resultTypes: ['violations'] });
  return r.violations.map(v => ({ id: v.id, impact: v.impact, help: v.help, n: v.nodes.length,
    target: v.nodes[0].target.join(' '), html: v.nodes[0].html.slice(0, 160) }));
}"""


async def check(page, axe, where, out):
    await page.evaluate(axe)
    for v in await page.evaluate(JS_RUN, TAGS):
        out.append(dict(v, where=where))


async def theme_run(browser, a, axe, theme, out):
    ctx = await browser.new_context(viewport={"width": 1400, "height": 900}, locale="ru-RU", bypass_csp=True,
                                    color_scheme=theme)
    page = await ctx.new_page()
    await page.add_init_script(f"localStorage.setItem('nm-theme', '{theme}')")
    await page.goto(a.url + "/")
    await page.wait_for_selector("input[autocomplete=username]")
    await check(page, axe, f"{theme}: вход", out)
    await page.fill("input[autocomplete=username]", a.user)
    await page.fill("input[autocomplete=current-password]", a.password)
    await page.click("button[type=submit]")
    await page.wait_for_selector(".sidebar", timeout=15000)
    for name, hash_, wait in PAGES:
        await page.goto(f"{a.url}/{hash_}")
        try:  # страница с медленным запросом (состояние fail2ban, Suricata) — дождаться заголовка
            await page.wait_for_selector(".page-head h1", timeout=10000)
        except Exception:  # noqa: BLE001 — страницы без заголовка тоже проверяются
            pass
        await page.wait_for_timeout(min(wait, 2500))
        await check(page, axe, f"{theme}: {name}", out)
        print(f"{theme}: {name}", flush=True)
    for hash_ in DIALOGS:
        await page.goto(f"{a.url}/{hash_}")
        await page.wait_for_timeout(1500)
        btn = page.locator(".page-head .btn.primary").first
        if not await btn.count():
            continue
        await btn.click()
        await page.wait_for_timeout(1200)
        if await page.locator(".modal").count():
            await check(page, axe, f"{theme}: окно {hash_}", out)
            await page.keyboard.press("Escape")
    await page.goto(f"{a.url}/#/backup")
    await page.wait_for_timeout(1500)
    rst = page.locator("table.t tbody tr button", has_text="Восстановить").first
    if await rst.count():
        await rst.click()
        try:
            await page.wait_for_selector(".modal", timeout=15000)
            await page.wait_for_timeout(600)  # окно появляется плавно — проверять после анимации
            await check(page, axe, f"{theme}: окно восстановления копии", out)
        finally:
            await page.keyboard.press("Escape")
    # окна раздела «Защита от атак»: профиль адреса, карточка правила и карточка уязвимости
    for hash_, sel, ready, title in (
            ("#/protection?tab=attackers&hours=720", "table.t tbody tr button:has-text('Профиль')", ".modal .kpi",
             "профиль адреса"),
            ("#/protection?tab=analytics&hours=720", ".card:has-text('Эффективность правил') table.t tbody tr a",
             ".modal .facts", "карточка правила"),
            ("#/protection?tab=vulns", ".card:has-text('Чаще всего пытаются эксплуатировать') table.t tbody tr a",
             ".modal .facts", "карточка уязвимости")):
        await page.goto(f"{a.url}/{hash_}")
        await page.wait_for_timeout(2500)
        btn = page.locator(sel).first
        if not await btn.count():
            continue
        await btn.click()
        try:
            await page.wait_for_selector(ready, timeout=15000)
            await page.wait_for_timeout(800)
            await check(page, axe, f"{theme}: окно «{title}»", out)
        finally:
            await page.keyboard.press("Escape")
    # окна разделов «Брандмауэр», «Fail2ban», «IDS/IPS»
    for hash_, sel, ready, title in (
            ("#/firewall?tab=rules", ".fw-rule button[title='Изменить']", ".modal .field", "правило брандмауэра"),
            ("#/firewall?tab=rules", "button:has-text('Сохранить и применить')", ".modal details", "применение правил"),
            ("#/ids?tab=analytics", ".hbars a.mono", ".modal .facts", "карточка адреса"),
            ("#/ids?tab=alerts", "table.t tbody tr td:nth-child(3) a", ".modal .facts", "срабатывание IDS"),
            ("#/ids?tab=rules", "table.t tbody tr td:nth-child(2) a", ".modal .rule-raw", "правило IDS"),
            ("#/ids?tab=categories", "button:has-text('Профиль правил')", ".modal .card h3", "профили правил IDS"),
            ("#/fail2ban?tab=jails", "table.t tbody tr button[title='Изменить']", ".modal .field", "jail fail2ban")):
        await page.goto(f"{a.url}/{hash_}")
        await page.wait_for_timeout(2500)
        btn = page.locator(sel).first
        if not await btn.count():
            continue
        await btn.click()
        try:
            await page.wait_for_selector(ready, timeout=15000)
            await page.wait_for_timeout(800)
            await check(page, axe, f"{theme}: окно «{title}»", out)
        finally:
            await page.keyboard.press("Escape")
    # раздел сайта «Доступ по IP» (панель проверки адреса, таблица адресов)
    sid = await page.evaluate("""async () => { const r = await fetch('/api/sites'); const d = await r.json();
        const s = d.find(x => x.ip_access) || d[0]; return s ? s.id : null; }""")
    if sid:
        await page.goto(f"{a.url}/#/sites?edit={sid}&tab=ip_access")
        await page.wait_for_timeout(3000)  # журнал отказов с графиком подгружается отдельно
        await check(page, axe, f"{theme}: сайт — доступ по IP и журнал отказов", out)
        btn = page.locator(".ipa-tools button", has_text="Временный доступ")
        if await btn.count():
            await btn.click()
            try:
                await page.wait_for_selector(".modal #nm-temp-addr", timeout=10000)
                await page.wait_for_timeout(500)
                await check(page, axe, f"{theme}: окно «Временный доступ»", out)
            finally:
                await page.keyboard.press("Escape")
        btn = page.locator(".ipa-tools button", has_text="Ссылка для доступа")
        if await btn.count():
            await btn.click()
            try:
                await page.wait_for_selector(".modal #nm-link-cmt", timeout=10000)
                await page.wait_for_timeout(500)  # окно появляется с анимацией прозрачности
                await check(page, axe, f"{theme}: окно «Ссылка для доступа»", out)
            finally:
                await page.keyboard.press("Escape")
        btn = page.locator(".ipa-tools button", has_text="Добавить списком")
        if await btn.count():
            await btn.click()
            try:
                await page.wait_for_selector(".modal textarea", timeout=10000)
                await page.set_input_files(".modal input[type=file]", files=[{
                    "name": "ips.txt", "mimeType": "text/plain", "buffer": b"198.51.100.21\n203.0.113.0/28\n"}])
                await page.wait_for_timeout(600)
                await check(page, axe, f"{theme}: окно «Добавить списком» (из файла)", out)
            finally:
                await page.keyboard.press("Escape")
        print(f"{theme}: site ip_access", flush=True)
    # окно «Перенести сайты на другой сервер»
    await page.goto(f"{a.url}/#/bans?tab=peers")
    await page.wait_for_timeout(2500)
    tr = page.locator("button", has_text="Перенести сайты")
    if await tr.count():
        await tr.first.click()
        try:
            await page.wait_for_selector(".modal .tr-list", timeout=10000)
            await page.wait_for_timeout(500)
            await check(page, axe, f"{theme}: окно «Перенести сайты»", out)
        finally:
            await page.keyboard.press("Escape")
    # окно «Сравнение с сервером»
    cmp_ = page.locator("table.t button", has_text="Сравнить")
    if await cmp_.count():
        await cmp_.first.click()
        try:
            await page.wait_for_selector(".modal h3.sub-h, .modal .alert.bad", timeout=20000)
            await page.wait_for_timeout(500)
            await check(page, axe, f"{theme}: окно «Сравнение с сервером»", out)
        finally:
            await page.keyboard.press("Escape")
    # окно восстановления из копии всех настроек (проверка архива, выбор разделов)
    await page.goto(f"{a.url}/#/backup")
    await page.wait_for_timeout(1500)
    rst = page.locator("table.t tbody tr", has_text=".settings.tar.gz").locator("button", has_text="Восстановить")
    if await rst.count():
        await rst.first.click()
        try:
            await page.wait_for_selector(".modal dl.kv, .modal #nm-rs-pass", timeout=15000)
            await page.wait_for_timeout(500)
            await check(page, axe, f"{theme}: окно восстановления настроек", out)
        finally:
            await page.keyboard.press("Escape")
    # окно «Копии настроек во втором хранилище»
    sec = page.locator("button", has_text="Копии во втором хранилище")
    if await sec.count():
        await sec.first.click()
        try:
            await page.wait_for_selector(".modal table.t, .modal .alert, .modal .empty", timeout=15000)
            await page.wait_for_timeout(400)
            await check(page, axe, f"{theme}: окно «Копии во втором хранилище»", out)
        finally:
            await page.keyboard.press("Escape")
    # каналы уведомлений и окно канала Telegram (кнопки действий, список разрешённых пользователей)
    await page.goto(f"{a.url}/#/alerts")
    await page.wait_for_timeout(1500)
    tab = page.locator(".tabs >> text=Каналы уведомлений").first
    if await tab.count():
        await tab.click()
        await page.wait_for_timeout(1000)
        await check(page, axe, f"{theme}: каналы уведомлений", out)
        row = page.locator("table.t tbody tr", has_text="Telegram").first
        if await row.count():
            await row.locator("td").first.click()
            try:
                await page.wait_for_selector(".modal", timeout=10000)
                await page.wait_for_timeout(500)
                await check(page, axe, f"{theme}: окно канала Telegram", out)
            finally:
                await page.keyboard.press("Escape")
    await ctx.close()


async def main(a):
    from playwright.async_api import async_playwright
    axe = Path(a.axe).read_text(encoding="utf-8")
    out = []
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=a.chrome or None, args=["--no-sandbox"])
        for theme in a.themes.split(","):
            await theme_run(browser, a, axe, theme, out)
        await browser.close()
    if not out:
        print("Нарушений доступности не найдено")
        return 0
    print(f"\nНарушений: {len(out)}")
    for v in sorted(out, key=lambda x: (x["impact"] != "critical", x["impact"] != "serious", x["id"])):
        print(f"[{v['impact']}] {v['id']} ×{v['n']} — {v['where']}: {v['help']}\n    {v['target']}  {v['html']}")
    return 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--url", default="http://127.0.0.1:8088")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--axe", required=True, help="путь к axe.min.js (npm install axe-core)")
    ap.add_argument("--chrome", default="", help="путь к Chrome/Chromium, если не установлен браузер Playwright")
    ap.add_argument("--themes", default="light,dark")
    sys.exit(asyncio.run(main(ap.parse_args())))

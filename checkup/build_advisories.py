#!/usr/bin/env python3
"""Собрать базу уязвимостей для осмотра: checkup/advisories.json и её копию внутри checkup.py.

  python3 checkup/build_advisories.py

Нужна сеть. Данные открытые: OSV (сами уязвимости) и каталог CISA KEV (какими уже пользуются взломщики). Запускать перед выпуском
осмотра. Скрипт остановится, если новую запись должен сначала прочитать человек.
"""
import datetime
import json
import os
import re
import sys
import urllib.request

FOLDER = os.path.dirname(os.path.abspath(__file__))
OSV = "https://api.osv.dev/v1/query"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PACKAGES = ("next", "sharp", "react-server-dom-webpack", "react-server-dom-turbopack", "react-server-dom-parcel")
SEVERITIES = ("CRITICAL", "HIGH", "MODERATE", "LOW")

# Что даёт дыра взломщику (run — выполнить свою программу, bypass — обойти вход) и что для этого должно быть в приложении.
# Прочитано в самих уведомлениях 23.12.2026. Остальные записи осмотр оценивает только по версии.
READ = {
    "GHSA-9qr9-h5gf-34mp": ("run", "app_router"),
    "GHSA-fv66-9v8q-g76r": ("run", ""),
    "GHSA-f82v-jwr5-mffw": ("bypass", "middleware"),
    # Дыры в sharp, которые Next.js записал и себе. Есть ли они на сервере, решает версия sharp, а не Next.js.
    "GHSA-2464-fhr4-w9xw": ("run", "sharp"),
    "GHSA-2xp9-vwfh-vxw4": ("run", "sharp"),
    "GHSA-wq5f-xc86-pv6w": ("run", "open_svg"),
    "GHSA-rgj7-g3m4-5g8c": ("run", "open_avif"),
}
# На сервере с Linux и собранным приложением их нет.
SKIP = {
    "GHSA-p293-qw3h-jr36": "только Windows",
    "GHSA-3h52-269p-cp9r": "только next dev",
    "GHSA-jcc7-9wpm-mj36": "только next dev",
    "GHSA-39w2-rjm5-chcv": "только next dev",
}


def fetch(url, body=None):
    request = urllib.request.Request(url, json.dumps(body).encode() if body else None, {"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        return json.load(answer)


def cves(record):
    """CVE самой записи. У части записей Next.js номер есть только в ссылке на NVD."""
    links = [r["url"] for r in record.get("references", [])]
    return sorted({*(a for a in record.get("aliases", []) if a.startswith("CVE-")),
                   *(m.group(1) for m in (re.match(r"https://nvd\.nist\.gov/vuln/detail/(CVE-\d+-\d+)$", link) for link in links) if m)})


def ranges(record, package):
    """Какие версии уязвимы: «от..до», где до — первая исправленная, а «от..=до» — последняя уязвимая."""
    found = []
    for affected in record["affected"]:
        if affected["package"] != {**affected["package"], "name": package, "ecosystem": "npm"}:
            continue
        for part in affected.get("ranges", []):
            if part["type"] not in ("SEMVER", "ECOSYSTEM"):
                raise SystemExit(f"{record['id']}: незнакомый вид версий {part['type']}")
            start = ""
            for event in part["events"]:
                (kind, version), = event.items()
                if kind == "introduced":
                    start = version
                elif kind in ("fixed", "last_affected"):
                    found.append(f"{start}..{'=' if kind == 'last_affected' else ''}{version}")
                    start = ""
            if start:
                found.append(f"{start}..")
    return list(dict.fromkeys(found))


def advisory(record, package, exploited):
    known = cves(record)
    used = bool(exploited & set(known))
    if used and record["id"] not in READ:
        raise SystemExit(f"{record['id']} ({package}): этой дырой уже пользуются. Прочитайте уведомление и опишите её в READ.")
    effect, needs = READ.get(record["id"], ("", ""))
    return {"id": record["id"], "cve": known[0] if known else "", "severity": record["database_specific"]["severity"], "exploited": used,
            "effect": effect, "needs": needs, "published": record["published"][:10], "ranges": ranges(record, package)}


def collect():
    exploited = {v["cveID"] for v in fetch(KEV)["vulnerabilities"]}
    packages, seen = {}, set()
    for package in PACKAGES:
        answer = fetch(OSV, {"package": {"name": package, "ecosystem": "npm"}})
        if answer.get("next_page_token"):
            raise SystemExit(f"{package}: OSV отдал не всё")
        records = [r for r in answer["vulns"] if not r.get("withdrawn") and r["id"] not in SKIP]
        seen |= {r["id"] for r in records}
        found = [advisory(r, package, exploited) for r in records]
        packages[package] = sorted(found, key=lambda a: (not a["exploited"], SEVERITIES.index(a["severity"]), a["id"]))
    if set(READ) - seen:
        raise SystemExit(f"В OSV больше нет: {', '.join(sorted(set(READ) - seen))}")
    return {"date": datetime.datetime.now(datetime.timezone.utc).date().isoformat(), "sources": [OSV, KEV], "packages": packages}


def embed(source, base):
    """Текст checkup.py с этой базой внутри."""
    lines = []
    for package, advisories in base["packages"].items():
        lines.append(f'    "{package}": (')
        for a in advisories:
            row = (a["cve"] or a["id"], a["severity"], a["exploited"], a["effect"], a["needs"], " ".join(a["ranges"]))
            lines.append("        Advisory(" + ", ".join(json.dumps(v) if isinstance(v, str) else str(v) for v in row) + "),")
        lines.append("    ),")
    for pattern, text in ((r'(?m)^ADVISORIES_DATE = ".*"$', f'ADVISORIES_DATE = "{base["date"]}"'),
                          (r"(?ms)^ADVISORIES = \{\n.*?^\}$", "\n".join(["ADVISORIES = {", *lines, "}"]))):
        source, count = re.subn(pattern, lambda _, text=text: text, source)
        if count != 1:
            raise SystemExit("В checkup.py не нашли, куда вставить базу")
    return source


def main():
    base = collect()
    with open(os.path.join(FOLDER, "advisories.json"), "w", encoding="utf-8") as f:
        json.dump(base, f, ensure_ascii=False, indent=1)
        f.write("\n")
    script = os.path.join(FOLDER, "checkup.py")
    with open(script, encoding="utf-8") as f:
        source = embed(f.read(), base)
    with open(script, "w", encoding="utf-8") as f:
        f.write(source)
    for package, advisories in base["packages"].items():
        used = [a["cve"] for a in advisories if a["exploited"]]
        print(f"{package}: {len(advisories)}, уже взламывают: {', '.join(used) or 'нет'}")


if __name__ == "__main__":
    sys.exit(main())

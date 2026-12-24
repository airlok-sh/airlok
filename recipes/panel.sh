#!/usr/bin/env bash
# Панель управления сервером в браузере: скачать с airlok.ru последний выпуск, проверить подпись и поставить.
#
#   sudo /opt/airlok/recipes/panel.sh
#
# Проще — sudo airlokctl panel install: он ещё спросит, как её открывать. Дальше панель обновляет себя сама, а запустить
# рецепт снова — способ починить её: он ставит последнюю версию и её службы заново.

source "$(dirname "$0")/lib.sh"

PANEL=/usr/local/bin/airlok-panel
PANEL_URL=https://airlok.ru/releases/panel
PANEL_STATE=/var/lib/airlok-panel
# Рядом с программой: подмена тогда — одно переименование.
NEW=${PANEL%/*}/.airlok-panel.new
OLD=${PANEL%/*}/.airlok-panel.old

need_root
watch_exit
TMP=$(mktemp -d)

cleanup() {
	local code=$?
	rm -rf "$TMP"
	if (exit "$code"); then :; else explain_exit; fi
}
trap cleanup EXIT

# get ФАЙЛ КУДА ПРЕДЕЛ СЕКУНДЫ — скачать не больше ПРЕДЕЛА байт. ulimit нужен, если сервер не назвал размер заранее.
get() {
	(ulimit -f $(($3 / 1024 + 1)) && curl -fsSL --proto-redir '=https' --retry 3 --max-time "$4" --max-filesize "$3" -o "$2" "$PANEL_URL/$1") ||
		die "не удалось скачать панель. Проверьте, что airlok.ru открывается с сервера (curl -I ${PANEL_URL}/latest.json), и запустите команду ещё раз"
}

not_ours() { die "airlok.ru отдаёт не то, что выпустил Airlok: подпись панели не подошла, и сервер её не поставил. Напишите в поддержку: https://app.airlok.ru/support"; }

# replace — поставить скачанное вместо прежней программы. Не заработало — вернуть прежнюю.
replace() {
	local before=no
	rm -f "$OLD"
	[[ ! -f $PANEL ]] || { ln "$PANEL" "$OLD" && before=yes; }
	mv -f "$NEW" "$PANEL"
	"$PANEL" install --quiet && rm -f "$OLD" && return 0
	[[ $before == yes ]] || die "панель не запустилась: sudo journalctl -u airlok-panel-core -n 20"
	mv -f "$OLD" "$PANEL"
	"$PANEL" install --quiet || true
	die "версия ${version} на этом сервере не заработала, вернули прежнюю: sudo journalctl -u airlok-panel-core -n 40"
}

arch=$(dpkg --print-architecture)
[[ $arch == amd64 || $arch == arm64 ]] || die "панель работает только на процессорах amd64 и arm64, а у этого сервера ${arch}"

step "Панель Airlok"
get latest.json "$TMP/latest.json" 65536 60
# Описание и подпись лежат в одном файле, чтобы не скачать их от разных версий. -I: без него python взял бы json.py из папки,
# где запустили команду, а она бывает чужой.
python3 -I - "$TMP" 2>/dev/null <<'PY' || not_ours
import json, sys
with open(f"{sys.argv[1]}/latest.json", encoding="utf-8") as f:
    sealed = json.load(f)
for name in ("release", "signature"):
    with open(f"{sys.argv[1]}/{name}", "w", encoding="utf-8", newline="") as f:
        f.write(sealed[name])
PY
ssh-keygen -Y verify -f "$RECIPES_DIR/panel_signers" -I release@airlok.ru -n airlok-panel -s "$TMP/signature" <"$TMP/release" >/dev/null 2>&1 || not_ours

fields=$(
	python3 -I - "$TMP/release" "$arch" 2>/dev/null <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    release = json.load(f)
program = release["files"][sys.argv[2]]
print(release["version"], ".".join(reversed(release["at"][:10].split("-"))), program["name"], program["size"], program["sha256"])
PY
) || fields=""
[[ $fields =~ ^([1-9][0-9]*)\ ([0-9.]+)\ (airlok-panel-[0-9]+-[a-z0-9]+\.gz)\ ([0-9]+)\ ([0-9a-f]{64})$ ]] ||
	die "агент не понял описание новой панели. Обновите его: sudo airlokctl update agent, и запустите команду ещё раз"
version=${BASH_REMATCH[1]} at=${BASH_REMATCH[2]} name=${BASH_REMATCH[3]} size=${BASH_REMATCH[4]} sum=${BASH_REMATCH[5]}

# Панель, которая уже стоит, могла как раз взяться за своё обновление: у неё тот же замок.
[[ -d $PANEL_STATE ]] || install -d -m 700 "$PANEL_STATE"
private_lock "$PANEL_STATE/update.json.lock"
exec 9<"$PANEL_STATE/update.json.lock"
flock -w 600 9 || die "панель сейчас обновляется сама, подождите несколько минут и запустите команду ещё раз"

have=$("$PANEL" version 2>/dev/null) || have=""
if [[ $have =~ ^[0-9]+$ ]] && ((have >= version)); then
	note "версия ${have} уже на сервере, запускаем её заново"
	"$PANEL" install --quiet || die "панель не запустилась: sudo journalctl -u airlok-panel-core -n 20"
else
	note "версия ${version} от ${at}, $(mb "$size")"
	get "$name" "$TMP/panel.gz" "$size" 1800
	[[ $(sha256sum <"$TMP/panel.gz") == "$sum "* ]] || die "панель скачалась с ошибкой, запустите команду ещё раз"
	ok "подпись верна"
	gunzip -c "$TMP/panel.gz" >"$NEW"
	chmod 755 "$NEW"
	replace
fi
ok "панель работает"
# Она узнаёт о выпусках сама: заодно видно, что это у неё получается, а вход, закрытый до обновления, откроется снова.
exec 9<&-
"$PANEL" update >/dev/null || note "остальное панель доделает сама через час"

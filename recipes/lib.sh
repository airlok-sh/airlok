# Общие функции рецептов. Подключается через source, сам не запускается.

set -euo pipefail
export LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
# После su без дефиса в Debian программ для root в PATH нет.
[[ :$PATH: == *:/usr/sbin:* ]] || export PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin
# В Debian 13 /tmp лежит в памяти, а во временных папках рецептов — код проектов и архивы. Где /tmp на диске, остаёмся в нём:
# оставшееся после обрыва там уберёт перезагрузка, а в /var/tmp старых Ubuntu — никто.
[[ -n ${TMPDIR:-} || $(findmnt -no FSTYPE /tmp 2>/dev/null) != tmpfs ]] || export TMPDIR=/var/tmp

RECIPES_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
APPS_ROOT=/srv/apps

if [[ -t 1 ]]; then
	C_RED=$'\e[31m' C_GRN=$'\e[32m' C_DIM=$'\e[2m' C_B=$'\e[1m' C_0=$'\e[0m'
else
	C_RED="" C_GRN="" C_DIM="" C_B="" C_0=""
fi

step() {
	CURRENT_STEP="$*"
	printf '%s→ %s%s\n' "$C_B" "$*" "$C_0"
}
# stage КЛЮЧ [ПОМЕТКА] и stage_skip КЛЮЧ [ПОМЕТКА] — отметки этапов выкатки для дашборда.
# Агент передаёт файл в AIRLOK_STAGE_FILE и по нему показывает ход выкатки; без агента
# отметки никуда не пишутся.
stage() { stage_mark running "$@"; }
stage_skip() { stage_mark skipped "$@"; }
stage_mark() {
	[[ -n ${AIRLOK_STAGE_FILE:-} ]] || return 0
	printf '%s %s %s %s\n' "$(date +%s)" "$2" "$1" "${*:3}" >>"$AIRLOK_STAGE_FILE" || true
}
ok() { printf '  %s✓%s %s\n' "$C_GRN" "$C_0" "$*"; }
note() { printf '  %s%s%s\n' "$C_DIM" "$*" "$C_0"; }
die() {
	DIE_MSG="$*"
	# В Debian sudo ставит уже сам Airlok, а до этого совет с ним не сработал бы: root обходится без него.
	command -v sudo >/dev/null || DIE_MSG=$(sed -E 's/(^|[ (])sudo ([a-z/-])/\1\2/g' <<<"$DIE_MSG")
	printf '%sОшибка:%s %s\n' "$C_RED" "$C_0" "$DIE_MSG" >&2
	exit 1
}

# install_mark ОТМЕТКА — ход установки для дашборда: install.sh передаёт канал в AIRLOK_INSTALL_FD и отправляет сам, а без
# него (обновление, запуск руками) отметки никуда не пишутся.
install_mark() {
	[[ -n ${AIRLOK_INSTALL_FD:-} ]] || return 0
	{ printf '%s\n' "$*" >&"$AIRLOK_INSTALL_FD"; } 2>/dev/null || true
}

# die_as [ШАГ/]КОД СООБЩЕНИЕ — остановка, причину которой дашборд узнает по коду (docs/agent-api.md бэкенда).
die_as() {
	install_mark fail "$1"
	die "${@:2}"
}

# watch_exit — объяснить остановку: под set -e скрипт может закончиться и без die, а Ctrl+C и обрыв SSH
# молчат, и человек не узнал бы, на чём всё встало и что делать дальше.
watch_exit() {
	trap explain_exit EXIT
	trap 'exit 130' INT
	trap 'exit 129' HUP
}

explain_exit() {
	local code=$?
	[[ $code != 0 && -z ${DIE_MSG:-} ]] || return 0
	case $code in
	129 | 130) printf '%sОшибка:%s прервано на шаге «%s»: запустите ту же команду ещё раз, она продолжит с этого места\n' "$C_RED" "$C_0" "${CURRENT_STEP:-начало}" >&2 ;;
	*) printf '%sОшибка:%s шаг «%s» не закончился (код %s): запустите команду ещё раз, а если не поможет, пришлите вывод в поддержку: https://app.airlok.ru/support\n' "$C_RED" "$C_0" "${CURRENT_STEP:-начало}" "$code" >&2 ;;
	esac
}

TELEGRAM_CONF=/etc/airlok/telegram.env
DASHBOARD_CONF=/etc/airlok/dashboard.env
# Флаг «служба агента изменилась»: при обновлении её перезапускает сам агент, уже
# отправив итог в дашборд.
AGENT_RESTART_FLAG=/run/airlok-agent/restart
# Настройки сервера, выбранные при установке: Let's Encrypt и т. п.
SERVER_CONF=/etc/airlok/server.env
# Строгий режим (strict.py): файл меняет только человек на сервере, дашборду он недоступен.
POLICY_CONF=/etc/airlok/policy.env
# Команда для человека на сервере; ссылку ставит server-base.sh.
CTL=$RECIPES_DIR/airlokctl.py
CTL_LINK=/usr/local/bin/airlokctl
# Закрытый ключ для переменных окружения из дашборда (envkey.py): сервер он не покидает.
ENV_KEY=/etc/airlok/env.key

# conf_value ФАЙЛ КЛЮЧ — значение из файла вида KEY=value. Файл читается, а не
# подключается через source: так его содержимое не может выполниться как код.
conf_value() { [[ -r $1 ]] || return 0; sed -n "s/^$2=//p" "$1" | tail -1; }

# ask_sshd -T|-t — спросить sshd о его настройках. Без своей папки он не отвечает и на это, а на Ubuntu 24.04 папка
# появляется вместе со службой ssh: та после перезагрузки ждёт первого подключения.
SSHD_RUN=/run/sshd
ask_sshd() {
	[[ -d $SSHD_RUN ]] || install -d -m 755 "$SSHD_RUN"
	sshd "$@"
}

# strict_mode — строгий ли режим. Обычный он, только если файла нет или так в нём и записано слово в слово, как пишет
# strict.py: при опечатке или сбое чтения наружу не должно уйти лишнее. Правила в файле на это не влияют.
strict_mode() {
	[[ -e $POLICY_CONF || -L $POLICY_CONF ]] || return 1
	[[ $(LC_ALL=C grep -av '^[[:space:]]*#' "$POLICY_CONF" 2>/dev/null | LC_ALL=C grep -ac AIRLOK_MODE) != 1 ]] ||
		! LC_ALL=C grep -aqx 'AIRLOK_MODE=normal' "$POLICY_CONF" 2>/dev/null ||
		! iconv -f UTF-8 -t UTF-8 "$POLICY_CONF" >/dev/null 2>&1
}

# ctl_installed — есть ли на сервере команда airlokctl и наша ли она: имя могла занять другая программа.
ctl_installed() { [[ $(readlink "$CTL_LINK" 2>/dev/null) == "$CTL" ]]; }

# env_where ПРИЛОЖЕНИЕ [ПЕРЕМЕННАЯ] — где человеку задать переменные: из дашборда строгий режим их не принимает.
env_where() {
	local ctl=$CTL
	ctl_installed && ctl=airlokctl
	if strict_mode; then
		printf 'на самом сервере (sudo %s env set %s %s, каждую отдельно)' "$ctl" "$1" "${2:-ПЕРЕМЕННАЯ}"
	else
		printf 'на странице приложения в дашборде airlok или впишите в %s/%s/shared/user.env в виде ИМЯ=значение' "$APPS_ROOT" "$1"
	fi
}

# private_log ЛОГ — журнал публикации читает только root: в выводе приложений и сборки бывают пароли.
private_log() {
	(umask 077 && : >>"$1") && chmod 600 "$1"
}

# site_domains ФАЙЛ — все имена сайта из конфига nginx: www рядом с доменом дописывают руками. Регистр nginx не различает.
site_domains() {
	[[ ! -f $1 ]] || awk '$1 == "server_name" {
		for (i = 2; i <= NF; i++) { n = tolower($i); last = sub(/;.*/, "", n); if (n != "" && !seen[n]++) print n; if (last) break }
	}' "$1"
}

# hold_domains ИМЯ — записать за приложением домены, которые оно отдаёт сейчас, пока публикация или удаление их не
# сняли: у опубликованных раньше записи нет, и домен достался бы любому.
hold_domains() {
	local served=()
	mapfile -t served < <(site_domains "/etc/nginx/sites-enabled/airlok-$1.conf")
	((${#served[@]} == 0)) || domain_record hold-domain "$1" "${served[@]}"
}

# domain_record КОМАНДА… — команда strict.py о доменах. В строгом режиме её отказ и сбой останавливают рецепт.
domain_record() {
	local answer
	answer=$(python3 "$RECIPES_DIR/strict.py" "$@" 2>&1) && return 0
	strict_mode && die "${answer:-строгий режим: не удалось проверить, чей это домен}"
	note "не записали, чей это домен: ${answer}"
}

# tls_listen [default_server] — строки listen для HTTPS. С nginx 1.25.1 (Ubuntu 26.04) HTTP/2 включается директивой
# http2, а параметр listen … http2 устарел; в 1.24 (Ubuntu 24.04) директивы ещё нет.
tls_listen() {
	local flag=${1:+ $1}
	if dpkg --compare-versions "$(nginx -v 2>&1 | sed -n 's|^nginx version: nginx/\([0-9.]*\).*|\1|p')" ge 1.25.1; then
		printf '    listen 443 ssl%s;\n    listen [::]:443 ssl%s;\n    http2 on;\n' "$flag" "$flag"
	else
		printf '    listen 443 ssl http2%s;\n    listen [::]:443 ssl http2%s;\n' "$flag" "$flag"
	fi
}

# app_tail ЛОГ [СЛУЖБА…] показывает последние строки упавшего приложения (compose задаёт сам рецепт) и печатает,
# где их искать. В строгом режиме они остаются только в файле на сервере: вывод рецепта уходит
# в дашборд, а в выводе приложений бывают адреса баз с паролями.
app_tail() {
	local services=("${@:2}")
	((${#services[@]})) || services=(app)
	if strict_mode; then
		private_log "$1"
		compose logs --tail 30 "${services[@]}" >>"$1" 2>&1 || true
		note "строгий режим: последние строки приложения — в $1, на сервере" >&2
		echo "в $1 на сервере"
		return
	fi
	compose logs --tail 30 "${services[@]}" >&2 || true
	echo "в логе выше"
}

# app_reason [СЛУЖБА] — частые причины неудачного запуска словами; со службой — для приложения из compose. В строгом режиме вывод приложения
# остаётся на сервере.
app_reason() {
	local about=(compose) id workdir
	if [[ -z ${1:-} ]]; then
		about=()
		id=$(compose ps -aq app 2>/dev/null) && workdir=$(docker inspect -f '{{.Config.WorkingDir}}' "$id" 2>/dev/null) && about=("${workdir:-/}" "$id") || true
	fi
	strict_mode || compose logs --no-log-prefix --tail 200 "${1:-app}" 2>/dev/null | python3 "$RECIPES_DIR/container.py" why "${about[@]}" || true
}

# missing_env ИМЯ… — какие из этих переменных не заданы ни в дашборде, ни на сервере или заданы пустыми.
missing_env() {
	local name missing=()
	for name in "$@"; do
		grep -qsE "^${name}=['\"]?[^'\"]" "$APP_DIR/shared/panel.env" "$APP_DIR/shared/user.env" || missing+=("$name")
	done
	echo "${missing[*]}"
}

# release_image РЕЛИЗ — образ приложения, собранный по его Dockerfile.
release_image() { echo "airlok-${APP_NAME}:$1"; }

# drop_pulled [all] — убрать готовые образы, которые скачало приложение из compose (shared/pulled), если они больше не нужны ни
# ему, ни соседям; all — приложение удаляют. Занятые контейнерами Docker не отдаст.
drop_pulled() {
	local list=$APP_DIR/shared/pulled ref used file name
	[[ -f $list ]] || return 0
	used=$(for file in "$APPS_ROOT"/*/shared/parts{,.prev}.json; do
		[[ ${1:-} == all && $file == "$APP_DIR/"* || ! -f $file ]] || cat "$file"
	done
	# Сосед публикуется прямо сейчас: образ он уже скачал, а в parts.json ещё не записал.
	for file in "$APPS_ROOT"/*/shared/pulled; do
		name=${file%/shared/pulled} name=${name##*/}
		[[ $file == "$list" || ! -f $file ]] || ! app_busy "$name" || sed 's/.*/"&"/' "$file"
	done)
	while IFS= read -r ref; do
		if [[ $used == *"\"$ref\""* ]]; then
			echo "$ref"
		elif own_tags "$ref" "$list"; then
			docker image rm "$ref" >/dev/null 2>&1 || true
		fi
	done < <(sort -u "$list") | write_if_changed "$list" 0600 || true
}

# own_tags ОБРАЗ СПИСОК — все ли имена образа из списка: вместе с точной версией Docker убрал бы и имя, которое было у владельца.
own_tags() {
	local tag
	while IFS= read -r tag; do
		[[ -z $tag ]] || grep -qxE "(docker\.io/)?(library/)?${tag//./\\.}" <(sed -E 's#^([^:]*(:[0-9]+/[^:]*)?)$#\1:latest#' "$2") || return 1
	done < <(docker image inspect -f '{{range .RepoTags}}{{println .}}{{end}}' "$1" 2>/dev/null)
}

# probe_create АРГУМЕНТЫ… — контейнер airlok-probe-ИМЯ, чтобы заглянуть в образ: он только создаётся, но у образа без своей
# команды Docker требует любую. Метки образа пишет автор проекта, а контейнер их перенимает: без своих Docker Compose
# принял бы его за службу соседнего приложения.
probe_create() {
	docker create --name "airlok-probe-$APP_NAME" --network none --label com.docker.compose.project=airlok-probe --label com.docker.compose.service=probe \
		--label com.docker.compose.oneoff=True --label com.docker.compose.project.working_dir=/ "$@" true >/dev/null
}

# image_users — /etc/passwd образа, на котором создан пробный контейнер.
image_users() { docker cp "airlok-probe-$APP_NAME:/etc/passwd" - 2>/dev/null | tar -xO 2>/dev/null | head -c 1M | tr -d '\0'; }

# writable_dirs — служебные папки образа, куда программы пишут при работе: nginx и Apache без них не запускаются, а
# контейнер закрыт на запись. Они пустые и живут в памяти до перезапуска. HAS_TEMPLATES — nginx собирает себе настройки из шаблонов,
# IMAGE_USERS — его пользователи.
writable_dirs() {
	local tmp probe=airlok-probe-$APP_NAME dir
	HAS_TEMPLATES=0 IMAGE_USERS=""
	tmp=$(mktemp -d)
	docker rm -fv "$probe" >/dev/null 2>&1 || true
	if probe_create "$RUN_IMAGE" 2>/dev/null; then
		for dir in /run /var/run /var/cache /var/log /var/lib/nginx /var/lib/php; do
			# Содержимое нужно только ради имён: большую папку до конца не читаем.
			docker cp "$probe:$dir" - 2>/dev/null | head -c 100M >"$tmp/${dir//\//_}" || true
		done
		! docker cp "$probe:/etc/nginx/templates" - >/dev/null 2>&1 || HAS_TEMPLATES=1
		IMAGE_USERS=$(image_users) || true
		docker rm -fv "$probe" >/dev/null 2>&1 || true
	fi
	WRITABLE_DIRS=$(python3 "$RECIPES_DIR/container.py" writable "$tmp") || WRITABLE_DIRS=/run
	rm -rf "$tmp"
}

# known_port — порт, который приложение слушало на самом деле, хотя рецепт ждал другой (find_port). Ожидание
# изменилось — запомненное больше не подходит.
known_port() {
	local expected="" port=""
	EXPECTED_PORT=$LISTEN_PORT PORT_SURE=""
	read -r expected port PORT_SURE 2>/dev/null <"$APP_DIR/shared/listen" || true
	[[ $expected != "$LISTEN_PORT" || ! $port =~ ^[0-9]+$ ]] || LISTEN_PORT=$port
}

# find_port [1] — приложение не отвечает на ожидаемом порту: смотрим, какой оно слушает, и переключаемся на него. Ошибка —
# переключаться не на что. Порт со страницей лучше порта с ошибкой, а с единицей другой и не берём. LOCAL_PORT — порт, который приложение
# открыло только для себя, на 127.0.0.1.
find_port() {
	local pid ip port scope ports=() code found=""
	read -r pid ip < <(docker inspect -f '{{.State.Pid}} {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(compose ps -aq "${SITE_SERVICE:-app}")" 2>/dev/null) || return 1
	ip=${ip%% *}
	[[ $pid =~ ^[1-9][0-9]*$ && -n $ip ]] || return 1
	LOCAL_PORT=""
	while read -r port scope; do
		[[ $port != "$LISTEN_PORT" || $scope != any ]] || return 1
		[[ " ${SIDE_PORTS:-} " != *" $port "* ]] || continue
		if [[ $scope == any ]]; then ports+=("$port"); else LOCAL_PORT=$port; fi
	done < <(python3 "$RECIPES_DIR/container.py" ports "$pid")
	for port in "${ports[@]}"; do
		code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://${ip}:${port}/") || true
		# Метрики отвечают на любой адрес, но сайтом не бывают.
		[[ $code != 000 && $(curl -s --max-time 5 "http://${ip}:${port}/" | head -c 2000 | tr -d '\0') != *"# HELP "* ]] || continue
		if [[ $code == [23]?? ]]; then
			found=$port
			break
		fi
		((${1:-0})) || found=${found:-$port}
	done
	[[ -n $found ]] || return 1
	note "приложение слушает порт ${found}, а не ${LISTEN_PORT}: переключаемся на него"
	printf '%s %s\n' "$EXPECTED_PORT" "$found" >"$APP_DIR/shared/listen"
	LISTEN_PORT=$found
}

# conf_set ФАЙЛ КЛЮЧ ЗНАЧЕНИЕ — заменить или добавить KEY=value, остальное не трогать.
# Значение проверяет вызывающий: переводов строк и мусора в файле быть не должно.
conf_set() {
	local file=$1 key=$2 value=$3
	install -d -m 755 "$(dirname "$file")"
	{
		# grep без совпадений возвращает 1, а под set -e это оборвало бы запись.
		[[ -r $file ]] && { grep -v "^${key}=" "$file" || true; }
		printf '%s=%s\n' "$key" "$value"
	} | write_if_changed "$file" 0644 || true
}

# ensure_env_key — создать ключ для переменных из дашборда, если его ещё нет. Агент и
# healthcheck могут начать одновременно: ln не заменяет уже созданный файл.
ensure_env_key() {
	[[ -s $ENV_KEY ]] && return 0
	local tmp
	install -d -m 755 "$(dirname "$ENV_KEY")"
	tmp=$(mktemp "${ENV_KEY}.XXXXXX") || return 1
	if openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$tmp" 2>/dev/null; then
		chmod 600 "$tmp"
		ln "$tmp" "$ENV_KEY" 2>/dev/null || true
	fi
	rm -f "$tmp"
	[[ -s $ENV_KEY ]]
}

# env_key_public — открытый ключ (DER в base64) для дашборда; env_key_id — его отпечаток
# в том же виде, что показывает дашборд: по нему человек сверяет, что шифрует под этот сервер.
env_key_public() { openssl pkey -in "$ENV_KEY" -pubout -outform DER 2>/dev/null | base64 -w0; }
env_key_id() {
	local sum
	sum=$(openssl pkey -in "$ENV_KEY" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 -binary | base64 -w0) || return 1
	echo "SHA256:${sum%%=*}"
}

# health_ok КОД ПУТЬ — прошла ли проверка доступности. Адрес из run.health приложение завело
# само, поэтому он должен отвечать 2xx или 3xx; главная страница — любым ответом, кроме 5xx:
# 401 у закрытого сайта или 404 у API без «/» значат, что приложение работает. Так же на хостинге.
health_ok() {
	if [[ -n $2 ]]; then
		[[ $1 =~ ^[23][0-9][0-9]$ ]]
	else
		[[ $1 =~ ^[234][0-9][0-9]$ ]]
	fi
}

# release_health РЕЛИЗ — адрес проверки из airlok.yml этого релиза; пусто — главная страница.
release_health() { cat "$1.health" 2>/dev/null || true; }

# Версия рецептов для дашборда: дата и хеш коммита /opt/airlok, без git — dev.
agent_version() {
	git -C "$RECIPES_DIR" log -1 --format='%cd+%h' --date=format:'%Y.%m.%d' 2>/dev/null || echo dev
}

# Открытые ключи, которыми подписаны версии Airlok. Файл лежит вне клона: новая версия из GitHub
# не назначает себе ключ сама, а сменить ключи может только версия, подписанная прежним.
SIGNERS_CONF=/etc/airlok/allowed_signers

has_signers() { [[ -r $1 ]] && grep -Eqv '^[[:space:]]*(#|$)' "$1"; }

# install_signers ФАЙЛ — ключи из ФАЙЛА на сервер. Файл без ключей не стирает те, что уже есть.
install_signers() {
	has_signers "$1" || return 0
	write_if_changed "$SIGNERS_CONF" 0644 <"$1" || true
}

# signed_commit КЛОН КОММИТ — коммит подписан SSH-ключом из SIGNERS_CONF. Подписи GPG и X.509 не
# принимаются: их проверка зависела бы от связки ключей root, которую Airlok не ведёт.
signed_commit() {
	git -C "$1" -c gpg.ssh.allowedSignersFile="$SIGNERS_CONF" -c gpg.program=false -c gpg.x509.program=false \
		verify-commit "$2" >/dev/null 2>&1
}

# latest_signed КЛОН — самый новый коммит main после стоящей версии, подписанный ключом из
# SIGNERS_CONF. Идёт по первым родителям: так это вершины main после слияний, а не коммиты веток.
latest_signed() {
	local rev
	while read -r rev; do
		signed_commit "$1" "$rev" && echo "$rev" && return 0
	done < <(git -C "$1" rev-list --first-parent --ancestry-path HEAD..FETCH_HEAD 2>/dev/null)
	return 1
}

# update_code КЛОН КОММИТ — перевести клон на коммит из только что полученной ветки main. Пока на
# сервере нет ключей (агент пришёл со старой версии, которая их не знала), подпись не проверяется.
update_code() {
	local dir=$1 rev short
	# Хеш разрешаем один раз: проверяется и ставится один и тот же объект, даже если короткий хеш
	# совпал с именем тега.
	rev=$(git -C "$dir" rev-parse -q --verify "${2}^{commit}") || die "коммита ${2} нет в ветке main"
	git -C "$dir" merge-base --is-ancestor "$rev" FETCH_HEAD 2>/dev/null || die "коммита ${2} нет в ветке main"
	# Версия уже стоит или старше стоящей: ставить нечего, и проверять подпись незачем.
	git -C "$dir" merge-base --is-ancestor "$rev" HEAD 2>/dev/null && return 0
	short=$(git -C "$dir" rev-parse --short "$rev")
	if has_signers "$SIGNERS_CONF" && ! signed_commit "$dir" "$rev"; then
		die "новая версия ${short} не подписана ключом Airlok, и сервер её не поставил: работает прежняя версия. Напишите в поддержку: https://app.airlok.ru/support"
	fi
	git -C "$dir" merge -q --ff-only "$rev" || die "не удалось перейти на версию ${short}: в ${dir} локальные правки или она не продолжает текущую. git -C ${dir} status"
}

# notify ТЕКСТ — сообщение в Telegram, если бот подключён (notify.sh setup).
# Никогда не роняет вызывающий скрипт: уведомление вторично по отношению к деплою.
notify() {
	[[ -r $TELEGRAM_CONF ]] || return 0
	local token chat api
	token=$(conf_value "$TELEGRAM_CONF" TELEGRAM_BOT_TOKEN)
	chat=$(conf_value "$TELEGRAM_CONF" TELEGRAM_CHAT_ID)
	api=$(conf_value "$TELEGRAM_CONF" TELEGRAM_API)
	[[ -n $token && -n $chat ]] || return 0
	# URL с токеном передаём через -K из stdin, а не аргументом: аргументы видны в ps.
	curl -sS --max-time 10 -o /dev/null -K - \
		--data-urlencode "chat_id=${chat}" --data-urlencode "text=$1" \
		<<<"url = \"${api:-https://api.telegram.org}/bot${token}/sendMessage\"" >/dev/null 2>&1 || true
}

# dashboard_fetch МЕТОД ПУТЬ ФАЙЛ_ОТВЕТА [JSON|@ФАЙЛ] [ТАЙМАУТ] — запрос к API агента
# в дашборде, тело ответа пишется в файл. Токен идёт через -K из stdin, а не аргументом,
# чтобы не светиться в ps. Большое тело передаём как @файл: аргументы тоже видны в ps.
# Печатает HTTP-код.
dashboard_fetch() {
	local method=$1 path=$2 out=$3 body=${4:-} max_time=${5:-10} url token
	url=$(conf_value "$DASHBOARD_CONF" AIRLOK_API_URL)
	token=$(conf_value "$DASHBOARD_CONF" AIRLOK_AGENT_TOKEN)
	[[ -n $url && -n $token ]] || return 1
	local args=(-sS --max-time "$max_time" -o "$out" -w '%{http_code}' -X "$method" -K -)
	[[ -n $body ]] && args+=(-H 'Content-Type: application/json' --data-binary "$body")
	curl "${args[@]}" <<<"url = \"${url%/}${path}\"
header = \"Authorization: Bearer ${token}\"" 2>/dev/null
}

# dashboard_call МЕТОД ПУТЬ [JSON] — то же без тела ответа.
dashboard_call() { dashboard_fetch "$1" "$2" /dev/null "${3:-}"; }

# События для дашборда сначала ложатся в очередь на диске, а уже потом отправляются:
# если дашборд недоступен, они дождутся связи. Имя файла начинается со времени в
# наносекундах, поэтому сортировка по имени — это порядок событий.
EVENTS_DIR=/var/lib/airlok/events
MAX_QUEUED_EVENTS=1000
MAX_FAILED_EVENTS=100

# report_event JSON — поставить событие в очередь и попробовать отправить.
# Как и notify, никогда не роняет вызывающий скрипт.
report_event() {
	[[ -r $DASHBOARD_CONF ]] || return 0
	{
		install -d -m 700 "$EVENTS_DIR" "$EVENTS_DIR/failed"
		local name tmp
		name=$(date +%s%N)-$$-${RANDOM}.json
		tmp=$EVENTS_DIR/.${name}.tmp
		# Через временный файл: отправка не должна подхватить недописанное событие.
		printf '%s\n' "$1" >"$tmp" && mv "$tmp" "$EVENTS_DIR/$name"
		flush_events
	} || true
}

# flush_events — отправить очередь по порядку. Останавливается на первой временной
# ошибке, чтобы не перемешать события; следующую попытку делает healthcheck раз в минуту.
flush_events() {
	[[ -r $DASHBOARD_CONF && -d $EVENTS_DIR ]] || return 0
	(
		# Отправляет кто-то один: иначе два процесса пошлют одно и то же событие дважды.
		flock -n 9 || exit 0
		shopt -s nullglob
		local files=("$EVENTS_DIR"/*.json) f code
		if ((${#files[@]} > MAX_QUEUED_EVENTS)); then
			rm -f "${files[@]:0:${#files[@]}-MAX_QUEUED_EVENTS}"
			files=("${files[@]: -MAX_QUEUED_EVENTS}")
		fi
		for f in "${files[@]}"; do
			code=$(dashboard_call POST /agent/v1/events "$(<"$f")") || code=000
			case $code in
			2??) rm -f "$f" ;;
			# Дашборд отверг само событие: повтор не поможет, а очередь вставать не должна.
			400 | 413) mv -f "$f" "$EVENTS_DIR/failed/" ;;
			# Нет связи, ошибка дашборда, лимит или отозванный токен — ждём и пробуем позже.
			*) break ;;
			esac
		done
		local failed=("$EVENTS_DIR"/failed/*.json)
		if ((${#failed[@]} > MAX_FAILED_EVENTS)); then
			rm -f "${failed[@]:0:${#failed[@]}-MAX_FAILED_EVENTS}"
		fi
	) 9>"$EVENTS_DIR/.lock"
}

# JSON собираем в Python: заголовок коммита может содержать кавычки и переводы строк.
# id нужен дашборду, чтобы повтор из очереди не задвоил событие, occurred_at — чтобы
# в истории было время события, а не время его доставки.
# -I здесь и у остального встроенного кода: без него python взял бы json.py из папки, где запустили рецепт, и выполнил от root.
EVENT_PY='
import datetime, json, sys, uuid
def event(kind, app, domain, payload):
    print(json.dumps({"id": str(uuid.uuid4()),
        "occurred_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "type": kind, "app": app, "domain": domain, kind: payload}))
'

# report_deploy ПРИЛОЖЕНИЕ ДОМЕН РЕЛИЗ ЗАГОЛОВОК СТАТУС СЕКУНДЫ СООБЩЕНИЕ [РАССКАЗ О ЗАПУСКЕ]
report_deploy() {
	[[ -r $DASHBOARD_CONF ]] || return 0
	report_event "$(python3 -I -c "$EVENT_PY"'
app, domain, release, title, status, took, message, *run = sys.argv[1:]
event("deploy", app, domain, {"release": release[:64], "title": title[:500], "status": status,
    "duration_sec": int(took), "message": message[:2000], **({"run": json.loads(run[0])} if any(run) else {})})
' "$@")"
}

# report_health ПРИЛОЖЕНИЕ ДОМЕН up|down HTTP-КОД ПРИЧИНА
report_health() {
	[[ -r $DASHBOARD_CONF ]] || return 0
	report_event "$(python3 -I -c "$EVENT_PY"'
app, domain, status, code, reason = sys.argv[1:]
event("health", app, domain, {"status": status, "http_code": int(code) if code.isdigit() else 0,
    "reason": reason[:1000]})
' "$@")"
}

need_root() { [[ $EUID -eq 0 ]] || die "запустите через sudo"; }

# write_if_changed PATH MODE — пишет stdin в файл, только если содержимое отличается.
# Возвращает 0, если файл изменён: по этому решаем, нужен ли reload сервиса. 1 — он и был таким, 2 — не записался.
write_if_changed() {
	local path=$1 mode=$2 tmp
	tmp=$(mktemp)
	cat >"$tmp" || { rm -f "$tmp"; return 2; }
	if [[ -f $path ]] && cmp -s "$tmp" "$path"; then
		rm -f "$tmp"
		return 1
	fi
	install -D -m "$mode" "$tmp" "$path" || { rm -f "$tmp"; return 2; }
	rm -f "$tmp"
	return 0
}

# private_lock ФАЙЛ — файл замка, который открывает только root: для flock хватает и чтения, и любой
# пользователь сервера мог бы держать замок сколько угодно.
private_lock() {
	[[ -e $1 ]] || (umask 077 && : >>"$1")
	chmod 600 "$1" 2>/dev/null || true
}

# Замок приложения: публикация, перезапуск, удаление, перенос данных и копии одного приложения идут по одному.
# Порядок на сервере один: очередь публикаций, замок приложения, замок nginx.
app_lock_file() { echo "/run/airlok-deploy-$1.lock"; }

# app_lock ИМЯ КТО СЕКУНД [СЕКУНД_КОПИЮ] — взять замок на дескриптор 8 и доделать то, что оборвалось под ним
# раньше. Второй срок — если замок держит копия, задача, которая запускается, или возврат после обрыва: они не повод отказывать в публикации.
# Не дождались — 1, а кто занял, скажет app_lock_reason.
app_lock() {
	local name=$1 who=$2 wait=$3 wait_copy=${4:-$3} lock started=$SECONDS limit told=0 phase
	lock=$(app_lock_file "$name")
	# Замок держит рецепт, который нас запустил: дескриптор у нас от него, и ждать его значило бы ждать себя. Незаконченное он уже доделал или
	# делает сейчас сам.
	if [[ /proc/self/fd/8 -ef $lock ]] && flock -n 8; then return 0; fi
	while :; do
		private_lock "$lock"
		exec 8>>"$lock"
		while ! flock -w 2 8; do
			limit=$wait
			[[ $(app_lock_owner "$name") =~ ^(copy|cron|recover)$ ]] && limit=$wait_copy
			((SECONDS - started < limit)) || return 1
			((told)) || note "ждём: $(app_lock_reason "$name")"
			told=1
		done
		# app-remove.sh удаляет файл замка: дождавшись удалённого, мы держали бы замок, которого не видно другим.
		[[ /proc/self/fd/8 -ef $lock ]] && break
	done
	(umask 077 && printf '%s\n' "$who" >"${lock%.lock}.owner")
	[[ $who != recover && -e $UNFINISHED_DIR/$name ]] || return 0
	"$RECIPES_DIR/app-data.sh" recover "$name" && return 0
	# Данные уже целы: start — не запустилось само приложение, publish — не вернулась прежняя версия. Публикация и перезапуск это и исправляют.
	# А перенос и восстановление затёрли бы запись о прежней версии. Мешает ли незаконченное удалению, решает app-remove.sh.
	phase=$(conf_value "$UNFINISHED_DIR/$name" phase)
	[[ $who == remove || $phase == start || $who != data && $phase == publish ]] || die "не удалось закончить прерванную работу с данными ${name} — причина выше, данные на месте"
}

app_lock_owner() { cat "/run/airlok-deploy-$1.owner" 2>/dev/null || true; }

app_lock_reason() {
	case $(app_lock_owner "$1") in
	copy) echo "у $1 снимается копия данных" ;;
	data) echo "у $1 идёт перенос или восстановление данных" ;;
	recover) echo "$1 возвращается в работу после обрыва" ;;
	cron) echo "у $1 запускается задача по расписанию" ;;
	restart) echo "$1 перезапускается" ;;
	remove) echo "$1 убирают с сервера" ;;
	*) echo "у $1 идёт публикация" ;;
	esac
}

# app_busy ИМЯ — замок приложения занят. Задачи по расписанию берут его общим (cron.py) и сайту не мешают.
app_busy() (
	lock=$(app_lock_file "$1")
	private_lock "$lock"
	exec 7>>"$lock"
	! flock -s -n 7
)

# Общий замок сервера на правку сайтов nginx и вызовы certbot: публикация одного приложения и удаление
# другого идут разом, а nginx -t проверяет все сайты сразу и увидел бы чужой недопроверенный конфиг.
# Замок берут последним, когда замок приложения и очередь публикаций уже взяты, и держат только на
# время самого блока: внутри него берут только замок записей о доменах (strict.py), а его держатель других не ждёт,
# поэтому взаимной блокировки нет.
NGINX_LOCK=/run/airlok-nginx.lock
# certbot под замком ждёт Let's Encrypt до пары минут.
NGINX_LOCK_WAIT=300

# nginx_lock — взять замок; не дождались — ошибка, а не правка без него. Дескриптор 6 рецепты больше ни
# для чего не берут; повторно в том же процессе замок не брать: второй open того же файла ждал бы себя.
nginx_lock() {
	private_lock "$NGINX_LOCK"
	exec 6>"$NGINX_LOCK"
	flock -w "$NGINX_LOCK_WAIT" 6 || die "nginx дольше $((NGINX_LOCK_WAIT / 60)) минут занят публикацией или удалением другого приложения: запустите ещё раз"
}

nginx_unlock() { exec 6>&-; }

# no_site — ответ на запрос к домену, у которого на сервере нет сайта. nginx отдаёт такой домен сайту с default_server,
# а без него — первому по порядку: стоит снять домен с одного приложения, и по нему откроется другое. Если первым
# стоит сайт самого человека, его не трогаем. Вызывать под nginx_lock; возвращает 0, если конфиг изменился.
no_site() {
	local conf=/etc/nginx/conf.d/airlok-no-site.conf ssl=/etc/ssl/airlok free text="" old="" port listen
	if [[ -f $conf ]]; then
		old=$(<"$conf")
		# Человек мог добавить свой default_server позже: с двумя nginx конфиг не принимает и не показывает.
		nginx -t -q 2>/dev/null || rm -f "$conf"
	fi
	# Адреса, которые сейчас достались бы приложению airlok или никому. Сайт на отдельном IP принимает только свой IP.
	free=$(nginx -T 2>/dev/null | sed -E '/^# configuration file /!s/^[[:space:]]*#.*//; s/[{;}]/&\n/g' | awk -v own="$conf:" '
		/^# configuration file / { mine = $4 == own; app = $4 ~ /\/sites-enabled\/airlok-[^\/]*\.conf:$/; next }
		mine || $1 != "listen" { next }
		{
			addr = $2
			sub(/;.*/, "", addr)
			sub(/^(\*|0\.0\.0\.0):/, "", addr)
			if (addr == "*" || addr == "0.0.0.0") addr = "80"
			if (addr == "[::]") addr = "[::]:80"
			if (!(addr in human) || / default(_server)?[ ;]/) human[addr] = !app
		}
		END { split("80 [::]:80 443 [::]:443", all); for (i = 1; i <= 4; i++) if (!human[all[i]]) printf "%s ", all[i] }') || true
	for port in 80 443; do
		listen=$(if ((port == 80)); then
			printf '    listen 80 default_server;\n    listen [::]:80 default_server;\n'
		else
			tls_listen default_server
		fi | awk -v free="$free" 'BEGIN { n = split(free, f, " "); for (i = 1; i <= n; i++) ok[f[i]] } $1 != "listen" || $2 in ok')
		[[ $listen == *listen* ]] || continue
		text+=$'server {\n'$listen$'\n    access_log off;\n'
		if ((port == 443)); then
			# Подчёркивания в имени приложения не бывает: с его сертификатом файл не совпадёт.
			if [[ ! -s $ssl/_none.crt || ! -s $ssl/_none.key ]]; then
				install -d -m 700 "$ssl"
				(umask 077 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=no-site" -keyout "$ssl/_none.key" -out "$ssl/_none.crt" 2>/dev/null) ||
					return 1
			fi
			text+="    ssl_certificate ${ssl}/_none.crt;"$'\n'"    ssl_certificate_key ${ssl}/_none.key;"$'\n'
			# GitHub мог запомнить webhook с адресом, у которого своего сайта уже нет.
			text+=$'    include snippets/airlok-webhook*.conf;\n'
		fi
		text+=$'    location / { return 444; }\n}\n'
	done
	if [[ -z $text ]]; then
		[[ -n $old ]] || return 1
		rm -f "$conf"
		return 0
	fi
	text=$'# Домены, у которых на этом сервере нет сайта. Нужен свой default_server — удалите этот файл.\n'${text%$'\n'}
	[[ $text != "$old" || ! -f $conf ]] || return 1
	write_if_changed "$conf" 0644 <<<"$text"
	nginx -t -q 2>/dev/null && return 0
	if [[ -n $old ]]; then printf '%s\n' "$old" >"$conf"; else rm -f "$conf"; fi
	note "nginx не принял ответ для доменов без сайта, оставили как было: такие запросы получит первый сайт по алфавиту"
	return 1
}

# Рецепты, которые нельзя обрывать посередине, идут отдельной службой systemd (detach). Здесь — что
# такая служба оставляет агенту: ИМЯ.phase — начат ли шаг, который надо довести до конца, и
# ИМЯ.outcome — итог (success, failed или interrupted, со второй строки — сообщение).
JOBS_DIR=/run/airlok-jobs

# detach СЛУЖБА ДОВЕСТИ КОМАНДА… — выполнить рецепт службой systemd СЛУЖБА и дождаться её. Остановка
# службы агента шлёт TERM всем процессам её cgroup, в том числе docker compose посреди пересоздания
# контейнера: старый уже остановлен, новый не создан, и сайт лежит до следующей публикации. Отдельная
# служба этот TERM не получает. Ожидание прервали — служба останавливается, если только ДОВЕСТИ (имя
# функции) не говорит, что начат шаг, который надо закончить. Вывод службы идёт туда же, куда вывод
# рецепта. Без systemd возвращает 1, и рецепт идёт как раньше, в этом же процессе.
detach() {
	local unit=$1 keep=$2 name client rc env=(--setenv=AIRLOK_DETACHED=1) empty=()
	shift 2
	[[ -z ${AIRLOK_DETACHED:-} && -d /run/systemd/system ]] && command -v systemd-run >/dev/null || return 1
	systemctl is-active --quiet "$unit" && die "${unit} ещё не закончил прошлую работу — запустите ещё раз через пару минут"
	# Окружение службы видно любому пользователю сервера (systemctl show): только наше и без токенов.
	for name in HOME LANG ${!AIRLOK_@}; do
		case $name in AIRLOK_GITHUB_TOKEN | AIRLOK_GIT_AUTH | AIRLOK_DETACHED) continue ;; esac
		[[ -n ${!name+set} ]] || continue
		if [[ -n ${!name} ]]; then
			env+=("--setenv=${name}=${!name}")
		else
			empty+=("$name")
		fi
	done
	# Пустое значение systemd службе не передаёт, а «задана пустой» и «не задана» для рецепта — разное:
	# пустой AIRLOK_APP_DOMAIN значит, что свой домен в дашборде убрали.
	((${#empty[@]} == 0)) || env+=("--setenv=AIRLOK_EMPTY=$(IFS=,; echo "${empty[*]}")")
	install -d -m 700 "$JOBS_DIR"
	rm -f "$JOBS_DIR/${unit}.phase" "$JOBS_DIR/${unit}.outcome"
	# Чья это служба: итог прошлой публикации или публикации из очереди webhook агент своим не засчитает.
	printf '%s\n' "${AIRLOK_JOB_ID:-}" >"$JOBS_DIR/${unit}.owner"
	# RuntimeMaxSec — страховка: ожидающего рецепт агент обрывает по таймауту, а служба сама не кончилась бы.
	# After — при выключении сервера Docker остановится после нас, и смену версии можно успеть закончить.
	systemd-run --pipe --wait --collect --quiet --unit="$unit" --property=RuntimeMaxSec=7200 --property=After=docker.service "${env[@]}" -- "$@" &
	client=$!
	# shellcheck disable=SC2064 # имена известны сейчас
	trap "\"$keep\" '$unit' || systemctl stop --no-block '$unit' 2>/dev/null; exit 143" TERM INT HUP
	wait "$client" && rc=0 || rc=$?
	exit "$rc"
}

# Переменные, которые detach передал пустыми.
if [[ -n ${AIRLOK_EMPTY:-} ]]; then
	for _name in ${AIRLOK_EMPTY//,/ }; do
		[[ $_name =~ ^AIRLOK_[A-Z0-9_]+$ ]] && export "$_name="
	done
	unset _name AIRLOK_EMPTY
fi

# job_phase СЛУЖБА ШАГ — отметить шаг рецепта, идущего службой detach; без неё — ничего.
job_phase() {
	[[ -n ${AIRLOK_DETACHED:-} ]] || return 0
	printf '%s\n' "$2" >"$JOBS_DIR/$1.phase" 2>/dev/null || true
}

# job_outcome СЛУЖБА СТАТУС [СООБЩЕНИЕ] — итог рецепта для агента, который мог перезапуститься, пока служба работала.
job_outcome() {
	[[ -n ${AIRLOK_DETACHED:-} ]] || return 0
	printf '%s\n%s\n' "$2" "${3:-}" >"$JOBS_DIR/$1.outcome" 2>/dev/null || true
	rm -f "$JOBS_DIR/$1.phase"
}

# job_finishing СЛУЖБА — начат шаг, который надо довести до конца.
job_finishing() { [[ $(cat "$JOBS_DIR/$1.phase" 2>/dev/null) == finish ]]; }

# Формат логов nginx для метрик: время, код, длительность, размер ответа, метод, путь и
# время ответа приложения — в $request_time входят ещё приём тела запроса и отдача ответа
# медленному клиенту. Без IP и query-строки, а путь metrics.py отправляет в дашборд только
# шаблоном (/orders/:id) — персональные данные посетителей серверу airlok не нужны. В пути
# бывают пробелы, поэтому время приложения после него — в кавычках: кавычку в значениях
# nginx пишет как \x22. Нужен и server-base.sh, и app-deploy.sh: сайт с access_log … airlok
# без формата nginx не примет.
#
# Второй лог — посещения: только открытия страниц (GET с Accept: text/html или переход
# Next.js с заголовком RSC). В нём есть IP и браузер, но metrics.py раз в минуту превращает
# их в обезличенный хэш с солью суток и сразу стирает прочитанное: в дашборд уходят только
# хэши и счётчики.
#
# Здесь же $airlok_connection для WebSocket: map есть только на уровне http, а сайт без него
# nginx не примет.
ensure_log_format() {
	write_if_changed /etc/nginx/conf.d/airlok-log.conf 0644 <<'EOF'
map $http_upgrade $airlok_connection {
    default upgrade;
    '' close;
}
log_format airlok '$msec $status $request_time $body_bytes_sent $request_method $uri "$upstream_response_time"';
map "$request_method:$http_accept:$http_rsc" $airlok_visit {
    default 0;
    "~^GET:[^:]*text/html" 1;
    "~^GET:.*:1$" 1;
}
log_format airlok_visit escape=json '{"t":$msec,"s":$status,"ip":"$remote_addr","host":"$host","uri":"$request_uri",'
    '"ct":"$sent_http_content_type","dest":"$http_sec_fetch_dest","rsc":"$http_rsc","sp":"$http_sec_purpose",'
    '"pu":"$http_purpose","nrp":"$http_next_router_prefetch","ref":"$http_referer","ua":"$http_user_agent"}';
EOF
}

# load_manifest КАТАЛОГ — настройки приложения из airlok.yml, а без него — по файлам проекта.
load_manifest() {
	local vars
	vars=$(python3 "$RECIPES_DIR/manifest.py" "$1") || exit 1
	eval "$vars"
}

# stop_cron ИМЯ — остановить задачи по расписанию, и ту, что уже идёт: она пишет туда же, куда приложение.
stop_cron() { systemctl stop "airlok-cron@${1}_*.timer" "airlok-cron@${1}_*.service" 2>/dev/null || true; }

# start_cron_timers ИМЯ — снова запустить включённые задачи по расписанию приложения, которые
# остановил перенос данных. Без задач systemctl отвечает ошибкой — это не сбой. Отметку о переезде
# снимаем: с ней задачи не выполняются.
start_cron_timers() {
	local timers
	rm -f "$APPS_ROOT/$1/shared/moved-out"
	timers=$(systemctl list-unit-files "airlok-cron@${1}_*.timer" --state=enabled --no-legend 2>/dev/null | awk '{print $1}') || true
	[[ -z $timers ]] || echo "$timers" | xargs systemctl start
}

# Контейнеры проекта Docker Compose ИМЯ: «id<TAB>имя<TAB>папка проекта». Airlok зовёт compose только
# с --project-directory /srv/apps/ИМЯ, а Compose без name: называет проект по папке, так что проект,
# поднятый руками из ~/ИМЯ, совпадает с приложением по имени. Свои контейнеры отличаем по папке.
project_containers() {
	docker ps -a --no-trunc --filter "label=com.docker.compose.project=$1" \
		--format $'{{.ID}}\t{{.Names}}\t{{.Label "com.docker.compose.project.working_dir"}}'
}

# foreign_containers ИМЯ КАТАЛОГ — чужие контейнеры проекта (те же три поля); без метки папки — чужой.
foreign_containers() {
	local out
	out=$(project_containers "$1") || return 1
	awk -F'\t' -v dir="$2" 'NF && $3 != dir' <<<"$out"
}

# refuse_foreign — отказ, если в проекте Docker Compose с именем приложения есть контейнеры, которые человек поднял сам.
refuse_foreign() {
	local foreign
	foreign=$(foreign_containers "$APP_NAME" "$APP_DIR") || die "Docker не ответил, какие контейнеры уже есть на сервере — причина выше"
	[[ -n $foreign ]] || return 0
	foreign=$(awk -F'\t' '{printf "%s%s (%s)", sep, $2, ($3 == "" ? "папка неизвестна" : "из " $3); sep = ", "}' <<<"$foreign")
	die "на сервере уже есть проект Docker Compose ${APP_NAME}, запущенный не Airlok: ${foreign}. Создайте приложение под другим именем или уберите тот проект сами — его контейнеры Airlok не трогает"
}

# own_containers ИМЯ КАТАЛОГ — id своих контейнеров проекта, в том числе разовых контейнеров задач.
own_containers() {
	local out
	out=$(project_containers "$1") || return 1
	awk -F'\t' -v dir="$2" '$3 == dir {print $1}' <<<"$out"
}

# Совет, если образы с Docker Hub не скачиваются. Зеркала Docker перечитывает по reload, без остановки
# контейнеров, а обновление агента дописывает в daemon.json только свои ключи.
HUB_MIRROR_ADVICE='Настройте зеркало: добавьте в /etc/docker/daemon.json "registry-mirrors": ["https://mirror.gcr.io"] (или зеркало вашего хостера), выполните sudo systemctl reload docker и проверьте, что зеркало видно в docker info (Registry Mirrors): если нет — в файле ошибка, и после перезагрузки сервера Docker не запустится. Обновления агента зеркало сохранят'

# hub_failed ЛОГ — в логе отказ Docker Hub: лимит запросов, запрет или нет связи. «Образ не найден» и
# «нет доступа» сюда не входят: это ошибка в имени или версии образа, зеркало её не исправит. Слои и
# конфиги образов Hub отдаёт с Cloudflare R2, и dockerd пишет об их сбое без имени хоста: «error
# pulling image configuration», «download failed after attempts», а у docker run — строкой «docker: …».
hub_failed() {
	local lines
	lines=$(grep -iE 'toomanyrequests|pull rate limit|Docker is a US company|(registry-1|auth|index)\.docker\.io|production\.cloudflare\.docker\.com|r2\.cloudflarestorage\.com|failed to resolve source metadata for docker\.io/|error pulling image configuration|download failed after attempts|failed to register layer|^docker: (read tcp|unexpected EOF|net/http|dial tcp)' "$1" 2>/dev/null |
		grep -viE 'pull access denied|manifest unknown|not found|repository does not exist|requested access to the resource is denied|\b401\b|unauthorized') || return 1
	grep -qiE 'toomanyrequests|pull rate limit|US company|\b(429|403|50[234])\b|forbidden|timeout|timed out|connection reset|connection refused|no such host|misbehaving|name resolution|deadline exceeded|network is unreachable|failed to do request|EOF' <<<"$lines"
}

# hub_hint ЛОГ — продолжение текста ошибки публикации, если виноват Docker Hub, иначе пусто.
hub_hint() {
	hub_failed "$1" || return 0
	printf '. Причина — Docker Hub: с этого сервера он недоступен или упёрся в лимит запросов, проект тут ни при чём. %s' "$HUB_MIRROR_ADVICE"
}

# Что рецепт не закончил с приложением: файл с шагом (phase=) и тем, что нужно, чтобы вернуть всё как было. Лежит
# на диске: после kill -9 и перезагрузки по нему работает служба airlok-recover@ИМЯ (app-data.sh recover).
UNFINISHED_DIR=/var/lib/airlok/unfinished

# unfinished_save СТРОКА… — записать шаг приложения $NAME, сразу на диск: иначе отключение питания оставило бы
# поменянные папки без записи о них.
unfinished_save() {
	local tmp=$UNFINISHED_DIR/.$NAME.tmp
	install -d -m 700 "$UNFINISHED_DIR"
	printf '%s\n' "$@" >"$tmp" && sync "$tmp" && mv -f "$tmp" "$UNFINISHED_DIR/$NAME" && sync "$UNFINISHED_DIR"
}

unfinished() { conf_value "$UNFINISHED_DIR/$NAME" "$1"; }

# replace_file ОТКУДА КУДА — файл целиком или никак: без sync после отключения питания на его месте остался бы пустой. Права как у исходного.
replace_file() {
	cp -p "$1" "$2.new" && sync "$2.new" && mv -f "$2.new" "$2" && return 0
	rm -f "$2.new"
	return 1
}

# drop_unstarted ИМЯ [СЛУЖБА] — убрать контейнеры, которые не запустились: был занят порт, не поднялась сеть. Со второй попытки Docker запустил бы такой контейнер
# без сети: он «работает», а сайт не отвечает. У обычного приложения контейнер заменяет Compose: он отдаёт новому и безымянный том, который объявил образ, а
# про такой том помнит только сам контейнер. Не заменил — запускать нельзя.
drop_unstarted() {
	local id service ids=() services=() only=()
	[[ -z ${2:-} ]] || only=(--filter "label=com.docker.compose.service=$2")
	while read -r id service; do
		if [[ -z $service ]] || has_parts "$1"; then ids+=("$id"); elif [[ " ${services[*]} " != *" $service "* ]]; then services+=("$service"); fi
	done < <(docker ps -aq --filter "label=com.docker.compose.project=$1" --filter "label=com.docker.compose.project.working_dir=$APPS_ROOT/$1" "${only[@]}" 2>/dev/null |
		xargs -r docker inspect -f '{{if and (not .State.Running) .State.Error}}{{.Id}} {{if ne (index .Config.Labels "com.docker.compose.oneoff") "True"}}{{index .Config.Labels "com.docker.compose.service"}}{{end}}{{end}}' 2>/dev/null | awk NF)
	((${#ids[@]} == 0)) || docker rm -f "${ids[@]}" >/dev/null 2>&1 || true
	((${#services[@]} == 0)) || compose up --no-start --force-recreate --no-deps "${services[@]}"
}

# publish_ready — журнал приложения можно занять. Копия не смогла снять паузу — без её списка контейнеров снять будет некому.
publish_ready() {
	local NAME=$APP_NAME
	unpause_app || die "приложение осталось на паузе после копии, и снять её не вышло: проверьте на сервере Docker. Новая версия не запущена"
	# Приложение не поднималось и до публикации. Не выйдет и у неё — служба airlok-recover продолжит пробовать.
	WAS_DOWN=0
	[[ ! $(unfinished phase) =~ ^(start|publish)$ ]] || WAS_DOWN=1
}

# publish_begin ВЕРСИЯ [КОНТЕЙНЕР] — дальше сайт может лежать. Убьют публикацию — прежнюю версию вернёт служба airlok-recover (settle в app-data.sh). Звать, когда
# прежние настройки запуска уже отложены.
publish_begin() {
	local NAME=$APP_NAME container
	# Остановленный прошлой публикацией контейнер так и не запустился: пока эта не дошла до переноса, вернуть надо его.
	container=$(unfinished container) || return 1
	container=${container:-${2:-}}
	unfinished_save phase=publish "prev=$1" ${container:+"container=$container"} || return 1
	PUBLISHING=1
	recover_later || note "внимание: служба возврата после обрыва не запустилась. Публикацию это не останавливает"
}

# publish_stopped КОНТЕЙНЕР — его остановили ради переноса файлов. Если ни одна версия ещё не заработала, возвращать будет нечего, а запустить его надо.
publish_stopped() {
	local NAME=$APP_NAME prev container
	prev=$(unfinished prev) && container=$(unfinished container) || return 1
	# Там мог остаться контейнер от прошлой публикации, и главный — он.
	unfinished_save phase=publish "prev=$prev" "container=${container:-$1}"
}

# publish_open — смену версии начали и не закончили мы сами. По журналу об этом не судить: он может быть от публикации, которая идёт рядом.
publish_open() { ((${PUBLISHING:-0})); }

publish_end() {
	local NAME=$APP_NAME
	unfinished_done
	PUBLISHING=0
}

# publish_retry — настройки прежней версии на месте, а запустить её не вышло: служба airlok-recover пробует раз в минуту.
publish_retry() {
	local NAME=$APP_NAME
	PUBLISHING=0
	unfinished_save phase=start || true
	recover_later || true
}

# publish_undone — прежняя версия снова запущена.
publish_undone() { if ((${WAS_DOWN:-0})); then publish_retry; else publish_end; fi; }

# publish_back ЛОГ — настройки запуска снова от версии, на которую указывает current. Приложение из compose при этом и запускает.
publish_back() {
	local NAME=$APP_NAME prev shared=$APP_DIR/shared
	# Не прочитали — не значит, что новая версия успела заработать.
	prev=$(unfinished prev) || return 1
	if [[ -L $APP_DIR/current && $(readlink -f "$APP_DIR/current") != "$prev" ]]; then
		# Новая версия успела заработать, и настройки — от неё. Служб никто не останавливал, и ждать нечего: разовая, которая закончила бы за это время,
		# запустилась бы ещё раз.
		CUT=0
		! has_parts || parts_works
		return 0
	fi
	# Первая публикация: возвращаться не к чему. Службы из compose не трогаем: они могли накопить данные, и следующая публикация их подхватит.
	# А если current пропал, приложение уже убрали.
	[[ -n $prev && -L $APP_DIR/current ]] || return 0
	if has_parts; then
		parts_back "$prev" "$1" || return 1
		return 0
	fi
	[[ -s $shared/compose.prev.yml ]] && settings_back
}

# settings_back — настройки запуска, отложенные перед публикацией (save_compose в app-deploy.sh), снова на месте.
settings_back() {
	local shared=$APP_DIR/shared
	[[ ! -s $shared/compose.prev.yml ]] || replace_file "$shared/compose.prev.yml" "$APP_DIR/compose.yml" || return 1
	[[ ! -s $shared/app.prev.env ]] || replace_file "$shared/app.prev.env" "$shared/app.env" || return 1
	[[ ! -s $shared/static.prev.conf ]] || replace_file "$shared/static.prev.conf" "$shared/static.conf"
}

# app_ids [ФИЛЬТР…] — контейнеры приложения по меткам: compose.yml мог остаться от оборванной публикации. Без фильтра — работающие, и задачи тоже.
app_ids() {
	docker ps -q "$@" --filter "label=com.docker.compose.project=${APP_DIR##*/}" --filter "label=com.docker.compose.project.working_dir=$APP_DIR" \
		--filter label=com.docker.compose.service=app
}

# first_back ЛОГ [settings] — ни одна версия ещё не признана рабочей, возвращаться не к чему. Но контейнер, который работал до публикации, снова работает со своими
# настройками, а если его не было — настройки те же, что до публикации: по ним следующая узнаёт, где данные.
# settings — только настройки и папка: запускать ничего не надо, сейчас начнётся новая публикация.
first_back() {
	local NAME=$APP_NAME id other refused="" shared=$APP_DIR/shared
	id=$(unfinished container) || return 1
	# Docker молчит — это не «контейнера нет».
	other=$(app_ids -a --filter label=com.docker.compose.oneoff=False) || return 1
	if [[ -z $id && -n $other ]]; then
		data_undo
		return 0
	elif [[ -z $id ]]; then
		# Не было и compose.yml — приложение убирали, оставив данные. Где они, помнит app.mounts, а этот файл уже указывает на постоянную папку.
		[[ -s $shared/compose.prev.yml || -z $(python3 "$RECIPES_DIR/runset.py" names "$shared/app.mounts") ]] || rm -f "$APP_DIR/compose.yml"
	elif refused=$(docker inspect -f '{{.State.Error}}' "$id" 2>/dev/null); then
		other=$(grep -vxF -- "$id" <<<"$other") || true
	elif [[ -n $(app_ids --filter label=com.docker.compose.oneoff=False) ]]; then
		# Новый контейнер работает: главное — то, куда пишет он.
		data_undo
		return 0
	else
		id=""
	fi
	settings_back || return 1
	# Контейнер новой версии создан, но не заработал: останься он рядом с прежним, следующая публикация приняла бы его за приложение.
	# shellcheck disable=SC2086 # id без пробелов
	[[ -z $id || -z $other ]] || docker rm -f $other >>"$1" 2>&1 || return 1
	data_undo
	[[ -n $(unfinished container) && ${2:-} != settings ]] || return 0
	if [[ -n $id && -z $refused ]]; then
		start_again start_stopped "$id" >>"$1" 2>&1 && refused=$(docker inspect -f '{{.State.Error}}' "$id") && [[ -z $refused ]] || return 1
	else
		# Прежнего уже нет, или Docker отказал ему (занят порт) и со второй попытки запустил бы без сети. Последний контейнер не удаляем: имена
		# безымянных томов знает только он, и Compose отдаёт их новому.
		compose up -d --force-recreate --no-deps app >>"$1" 2>&1 || return 1
	fi
}

# data_home — приложение по своему compose.yml пишет в постоянную папку туда, куда переносили файлы.
data_home() {
	local data=$APP_DIR/shared/data name path
	while read -r name path; do
		if [[ $name == - ]]; then
			grep -qF "$data:/" "$APP_DIR/compose.yml" 2>/dev/null && return 0
		else
			grep -qxF "      - $data:$path" "$APP_DIR/compose.yml" 2>/dev/null && return 0
		fi
	done <"$data.from"
	return 1
}

# volume_gone ТОМ — такого тома на сервере нет. Код 2 — Docker не ответил, и неизвестно.
volume_gone() {
	local names
	names=$(docker volume ls -q) || return 2
	[[ $'\n'$names$'\n' != *$'\n'"$1"$'\n'* ]]
}

# data_orphan — тома, из которого переносили файлы, больше нет: единственные остались в постоянной папке. Код 2 — Docker не ответил, есть ли том.
data_orphan() {
	local name path rc
	while read -r name path; do
		[[ -n $path && $name != - ]] || continue
		volume_gone "$name" && rc=0 || rc=$?
		((rc == 1)) || return "$rc"
	done <"$APP_DIR/shared/data.from"
	return 1
}

# own_mounts — тома Docker, где приложение хранит файлы помимо постоянной папки. Пропавших не называем.
own_mounts() {
	local name
	while IFS= read -r name; do
		[[ -z $name ]] || ! docker volume inspect "$name" >/dev/null 2>&1 || echo "$name"
	done < <(python3 "$RECIPES_DIR/runset.py" names "$APP_DIR/shared/app.mounts")
}

# folder_stale MOUNTS — контейнер остался от версии, которую уже отменили (runset.py stale).
folder_stale() { [[ $(python3 "$RECIPES_DIR/runset.py" stale "${1:-[]}" "$APP_DIR/compose.yml" "$APP_DIR/shared/data") == stale ]]; }

# data_undo — публикация с постоянной папкой не удалась, и приложение вернётся туда, куда писало раньше: освободить папку. Иначе в следующий раз
# копия сошла бы за данные. Отметка data.from есть, только пока в папке нет ничего чужого (data_plan в app-deploy.sh). Звать, когда compose.yml уже
# прежний, а прежняя версия ещё не запущена.
data_undo() {
	local data=$APP_DIR/shared/data ids users orphan=0
	[[ -e $data.from ]] || return 0
	if ! data_home && { data_orphan || orphan=$?; ((orphan)); }; then
		# Новая версия или её команда перед запуском могут ещё писать сюда.
		# shellcheck disable=SC2086 # id без пробелов
		if ((orphan != 1)) || ! ids=$(app_ids) || ! users=$([[ -z $ids ]] || docker inspect -f '{{.Id}} {{range .Mounts}}{{.Source}} {{end}}' $ids |
			awk -v dir="$data" '{ for (i = 2; i <= NF; i++) if ($i == dir) { print $1; break } }') ||
			! { [[ -z $users ]] || docker stop $users >/dev/null; } || ! data_drop; then
			note "внимание: постоянную папку не удалось освободить, это сделает следующая публикация"
			return 0
		fi
	fi
	rm -f "$data.from" "$data.used"
}

# data_unused — стереть копию, с которой ещё никто не работал. До возврата прежней версии: копия могла занять последнее место на диске.
data_unused() {
	local data=$APP_DIR/shared/data orphan=0
	[[ -e $data.from && ! -e $data.used ]] || return 0
	data_orphan || orphan=$?
	if ((orphan == 1)) && data_drop; then rm -f "$data.from"; fi
}

# data_drop — освободить постоянную папку. Нетронутую копию стираем. А если с ней уже работала новая версия (data.used), там могут быть записи
# посетителей или файлы, которые положил сам человек, — откладываем их, за каждую попытку отдельно.
data_drop() {
	local data=$APP_DIR/shared/data old=$APP_DIR/shared/data.undone move='find "$1" -mindepth 1 -maxdepth 1 -exec mv -t "$2" -- {} +' to
	# Команда перед запуском (миграции) прошла на этой копии, и новой копии нужна заново.
	rm -f "$APP_DIR/shared/released"
	[[ -d $data ]] || return 0
	if [[ ! -d $old/new && (! -e $data.used || -z $(find "$data" -mindepth 1 -cnewer "$data.used" -print -quit)) ]]; then
		# Код — числом: зовут и из ловушки выхода, а там голый return отдал бы код команды, на которой всё оборвалось.
		find "$data" -xdev -mindepth 1 -delete || return 1
		return 0
	fi
	# Оборвали на середине — продолжаем в ту же папку.
	mkdir -p "$old/new" && chown --reference="$data" "$old/new" && chmod --reference="$data" "$old/new" || return 1
	if mountpoint -q "$data"; then
		# Папка смонтирована сама на себя (noexec), и mv копировал бы файлы вместо того, чтобы переименовать. Размонтируем её только для этой команды.
		unshare -m bash -c "while mountpoint -q \"\$1\"; do umount -l \"\$1\" || exit 1; done; $move" bash "$data" "$old/new" || return 1
	else
		bash -c "$move" bash "$data" "$old/new" || return 1
	fi
	to=$old/$(date +%Y-%m-%d_%H-%M-%S)
	mv -T "$old/new" "$to" || return 1
	note "новая версия успела поработать с постоянной папкой, и то, что в ней осталось, отложено в ${to}. Если эти файлы не нужны, удалите их"
}

unfinished_done() { rm -f "${UNFINISHED_DIR:?}/$NAME" "$UNFINISHED_DIR/$NAME.xid" "$UNFINISHED_DIR/.$NAME.tmp"; }

# docker_age — когда запущен Docker. Одного docker info мало: пока Docker перезапускается, systemd держит вопрос до ответа нового. Поэтому и сравнивать
# время надо после вопроса.
docker_age() { stat -c %Y /run/docker.pid 2>/dev/null || true; }

# restart_ended ОТКАЗ БЫЛО DOCKER — перезапуск закончен. Отказал — человек это видит, и пробовать раз в минуту незачем. Но если служба возврата пробовала
# и до него (БЫЛО) или Docker уже не тот (DOCKER — docker_age до перезапуска), запись остаётся.
restart_ended() { [[ -n $1 ]] && { [[ -n $2 ]] || ! docker info >/dev/null 2>&1 || [[ $(docker_age) != "$3" ]]; } || unfinished_done; }

# unfinished_then — строки в журнал копии или восстановления: до них приложение ждало запуска или возврата версии, и сделать это надо после них.
unfinished_then() {
	local next container
	next=$(unfinished phase) container=$(unfinished container)
	[[ $next =~ ^(start|publish)$ ]] || next=$(unfinished next)
	[[ -z $next ]] || printf 'next=%s\nprev=%s\n%s' "$next" "$(unfinished prev)" "${container:+container=$container}"
}

# unfinished_resume — копия снята или восстановление не началось: в журнале снова то, что было до них.
unfinished_resume() {
	local next prev container
	next=$(unfinished next) prev=$(unfinished prev) container=$(unfinished container)
	[[ -n $next ]] || { unfinished_done; return 0; }
	unfinished_save "phase=$next" "prev=$prev" ${container:+"container=$container"} || return 1
	recover_later || true
}

# recover_unit — служба, которая ждёт замок приложения и доделывает прерванное: замок упавшего процесса отпускает
# ядро, поэтому следить за процессом и угадывать сроки не нужно. Экземпляр _all — то же при загрузке сервера.
recover_unit() {
	[[ -d /run/systemd/system ]] || return 0
	if write_if_changed /etc/systemd/system/airlok-recover@.service 0644 <<EOF; then
[Unit]
Description=Вернуть приложение в работу после прерванной публикации, копии или восстановления (%i)
After=docker.service
# Docker или база могут лежать дольше любого предела попыток, а приложение ждёт только эту службу.
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=${RECIPES_DIR}/app-data.sh recover %i
Restart=on-failure
RestartSec=60

[Install]
WantedBy=multi-user.target
EOF
		systemctl daemon-reload
	fi
	systemctl is-enabled --quiet airlok-recover@_all.service 2>/dev/null ||
		systemctl enable --quiet airlok-recover@_all.service
}

# recover_later — поставить эту службу на ожидание. Звать, записав шаг, но до того, как трогать приложение.
recover_later() {
	[[ -d /run/systemd/system ]] || return 0
	recover_unit
	systemctl reset-failed "airlok-recover@${NAME}.service" 2>/dev/null || true
	systemctl start --no-block "airlok-recover@${NAME}.service"
}

# running_among КОНТЕЙНЕРЫ… — какие из них есть: строками «id true|false», работает ли.
running_among() { docker inspect -f '{{.Id}} {{.State.Running}}' "$@" 2>/dev/null || true; }

# start_stopped КОНТЕЙНЕРЫ… — поднять остановленные нами. Кому Docker уже отказал, того не трогаем: со второй попытки он запустил бы его без сети.
start_stopped() {
	local ids=()
	mapfile -t ids < <(docker inspect -f '{{if not .State.Error}}{{.Id}}{{end}}' "$@" 2>/dev/null | awk NF)
	((${#ids[@]} == 0)) || docker start "${ids[@]}"
}

# start_clean КОМАНДА… — запустить приложение без остатков прошлой попытки. start_stopped поднимает готовые контейнеры, и убирать их нельзя.
start_clean() {
	[[ $1 == start_stopped ]] || drop_unstarted "${APP_DIR##*/}" || return 1
	"$@"
}

# start_again КОМАНДА… — запустить приложение, если работу с ним оборвали (CUT=1). Docker доводит начатую остановку до конца и без того, кто о ней
# попросил: ждёт, пока приложение выйдет само, потом гасит его. До тех пор контейнер числится работающим, и просьбу запустить его Docker пропускает.
# Поэтому ждём, пока этот срок выйдет, и что остановилось, запускаем снова.
start_again() {
	local old=() said until rc=0
	if ((!${CUT:-0})); then
		# Код — числом: зовут и из ловушки выхода, а там голый return отдал бы код команды, на которой всё оборвалось.
		"$@" || return 1
		return 0
	fi
	said=$(own_containers "${APP_DIR##*/}" "$APP_DIR") || return 1
	# shellcheck disable=SC2086 # id контейнеров без пробелов
	mapfile -t old < <(running_among $said | awk '$2 == "true" {print $1}')
	until=$((SECONDS + $(docker inspect -f '{{.Config.StopTimeout}}' "${old[@]}" 2>/dev/null | awk '{t = /^[0-9]+$/ ? $1 : 10; if (t > m) m = t} END {print m + 3}')))
	# Отказ ещё не итог: сайт ждёт базу, а она в этот миг гаснет.
	start_clean "$@" || rc=1
	while ((${#old[@]})); do
		# Те, что пересоздал сам запуск, из ответа пропадают. Но так же молчит и Docker, который сейчас перезапускают.
		said=$(running_among "${old[@]}")
		[[ -n $said ]] || { docker info >/dev/null 2>&1 && said=$(running_among "${old[@]}"); } || return 1
		if [[ $said == *false* ]]; then
			note "приложение ещё останавливалось после обрыва: запускаем снова"
			rc=0
			start_clean "$@" || rc=1
		fi
		mapfile -t old < <(awk '$2 == "true" {print $1}' <<<"$said")
		((SECONDS < until)) || break
		sleep 1
	done
	# Оборванный docker compose оставляет два контейнера, прежний и новый, и запуск бывает занят только ими. А когда отказ пришёл не сразу, дело не в них:
	# служба не поднимается, и второе такое же ожидание только держало бы замок.
	((rc == 0)) || { ((SECONDS < until + 60)) && start_clean "$@"; } || return 1
	CUT=0
}

# running_app — работающие контейнеры приложения: само и разовые, в которых идут задачи. Нужны NAME и APP_DIR.
running_app() {
	docker ps -q --no-trunc --filter status=running --filter "label=com.docker.compose.project=$NAME" \
		--filter "label=com.docker.compose.project.working_dir=$APP_DIR" --filter label=com.docker.compose.service=app
}

# pause_app — приложение замирает на время архива /data: иначе файл SQLite попал бы в копию посреди записи.
pause_app() {
	local ids
	mapfile -t ids < <(running_app)
	((${#ids[@]})) || return 0
	unfinished_save phase=paused "containers=${ids[*]}" "$(unfinished_then)"
	recover_later
	docker pause "${ids[@]}" >/dev/null 2>&1 || true
}

# unpause_app — снять с паузы то, что поставил pause_app или freeze (volumes.sh), и запустить остановленное; контейнер, который приостановил человек,
# не трогаем.
unpause_app() {
	local ids stopped try state
	[[ $(unfinished phase) == paused ]] || return 0
	read -ra ids <<<"$(unfinished containers)"
	read -ra stopped <<<"$(unfinished stopped)"
	for try in 1 2 3; do
		((${#ids[@]} == 0)) || docker unpause "${ids[@]}" >/dev/null 2>&1 || true
		((${#stopped[@]} == 0)) || start_again start_stopped "${stopped[@]}" >/dev/null 2>&1 || true
		state=$( ((${#ids[@]} == 0)) || docker inspect -f '{{.State.Paused}}' "${ids[@]}" 2>/dev/null) || true
		if [[ $state != *true* ]] && docker info >/dev/null 2>&1; then
			unfinished_resume || return 1
			return 0
		fi
		sleep "$try"
	done
	return 1
}

# Столько остаётся на диске свободным после любой копии: два сегмента журнала Postgres. Не поместится следующий —
# база упадёт, и не только у этого приложения.
COPY_RESERVE_BYTES=$((32 * 1024 * 1024))

# disk_room ПАПКА — сколько байт на её диске можно занять. Свободно совсем мало — половину: из-за запаса не должна
# вставать публикация, копия которой занимает килобайты.
disk_room() {
	local free
	free=$(df -B1 --output=avail "$1" | tail -1)
	echo $((free > 2 * COPY_RESERVE_BYTES ? free - COPY_RESERVE_BYTES : free / 2))
}

mb() { echo "$((($1 + 1048575) / 1048576)) МБ"; }

# write_gz ФАЙЛ ПРЕДЕЛ КОМАНДА… — сжать вывод команды в ФАЙЛ. Больше ПРЕДЕЛА байт он не станет: ulimit остановит
# gzip раньше, чем кончится диск. Упёрлись в предел — 2 и пустой ФАЙЛ, другая неудача — 1. GZIP_FAST=1 — вдвое быстрее, архив больше на 2–8%.
write_gz() {
	local out=$1 limit=$(($2 / 1024))
	shift 2
	(ulimit -f "$limit" && "$@" | gzip "-$((${GZIP_FAST:-0} ? 1 : 6))" >"$out") && return 0
	(($(stat -c %s "$out" 2>/dev/null || echo 0) >= limit * 1024)) || return 1
	: >"$out"
	return 2
}

# pack_dir КАТАЛОГ [links] — tar папки в stdout. Без links — только файлы и каталоги: ссылку, которую оставило
# приложение, при распаковке на новом месте можно было бы направить за пределы папки. -S: дыры в файлах не
# превращаются в нули. Формат posix и --hard-dereference — ради хостинга: дырявые файлы старого формата GNU и
# жёсткие ссылки его распаковка молча пропускает.
pack_dir() {
	local types=(-type f -o -type d)
	[[ ${2:-} == links ]] && types+=(-o -type l)
	(cd "$1" && find . \( "${types[@]}" \) -print0 | tar --null --no-recursion -S --hard-dereference --format=posix \
		--pax-option=delete=atime,delete=ctime -cf - -T -)
}

# Итоги копий на этом сервере, о которых дашборд ещё не знает, — последний на приложение: первая строка — вид и время,
# дальше состав. Их забирает отметка раз в минуту (healthcheck.sh). На tmpfs: о том, что на диске не хватило места,
# на сам диск уже не записать.
COPIES_DIR=/run/airlok-copies
# С точки: приложения с таким именем не бывает.
COPIES_SENDING=$COPIES_DIR/.sending

# Состав копии: по строке JSON на часть (db, uploads, data) в $PARTS_FILE; нет файла — отметки никуда не пишутся. Причину
# читает человек в дашборде, поэтому в ней только слова рецепта: ни вывода программ, ни путей.
COPY_PART="" LOST=""
part_mark() {
	[[ -z ${PARTS_FILE:-} ]] || printf '{"part":"%s","status":"%s","bytes":%s,"reason":"%s"}\n' "$1" "$2" "${3:-0}" "${4:-}" >>"$PARTS_FILE" || true
}

# part_lost СТАТУС ПРИЧИНА СООБЩЕНИЕ — часть $COPY_PART в копию не попала. Копия закончится ошибкой LOST, но сперва в состав
# попадут остальные части.
part_lost() {
	part_mark "$COPY_PART" "$1" 0 "$2"
	LOST=$3
}

part_done() { part_mark "$COPY_PART" "done" "$(stat -c %s "$1")"; }

NOT_TRIED="не снимали: база не скопировалась"

# part_cut — работа закончилась, а о базе или папке в составе ни слова: до неё не дошли. Промолчать нельзя — копия
# без папки сошла бы за полную.
part_cut() {
	local part
	[[ -n ${PARTS_FILE:-} ]] || return 0
	for part in db data; do
		grep -qs "\"part\":\"$part\"" "$PARTS_FILE" || part_mark "$part" failed 0 "копия оборвалась"
	done
}

# part_uploads — загрузки пока не копируются: нет строки о них — они есть, а в копию не попали.
part_uploads() { grep -q '/shared/uploads:' "$APP_DIR/compose.yml" || part_mark uploads absent; }

# app_rm ПУТЬ — удалить рекурсивно папку приложения $NAME или то, что в ней. Сверяем с настоящим путём: ни пустое
# имя, ни «..», ни ссылка по дороге не выведут удаление наружу. Чужие диски не задеваются.
app_rm() {
	local path=$1 last=${1##*/} parent root
	[[ ${NAME:-} =~ ^[a-z][a-z0-9-]{1,30}$ ]] || die "некорректное имя приложения: ${NAME:-}"
	[[ -e $path || -L $path ]] || return 0
	root=$(realpath -e -- "$APPS_ROOT")/$NAME
	parent=$(realpath -e -- "$(dirname -- "$path")")
	[[ -n $last && $last != . && $last != .. && ($parent/$last == "$root" || $parent/$last == "$root"/*) ]] ||
		die "удаление вне папки приложения ${NAME}: ${path}"
	rm -rf --one-file-system -- "$path"
}

#!/usr/bin/env bash
# Установка airlok одной командой: рецепты в /opt/airlok, подготовка сервера и, если
# передан адрес дашборда, подключение к нему. Повторный запуск обновляет и досоздаёт.
#
#   sudo bash -c "$(curl -fsSL https://airlok.ru/install.sh)" install https://app.airlok.ru [опции]
#   sudo bash -c "$(curl -fsSL https://airlok.ru/install.sh)" install [опции]   # без дашборда
#
# Опции:
#   --letsencrypt [EMAIL]  выпускать для сайтов сертификаты Let's Encrypt; email — для писем о продлении
#   --ssh-keys-only        в конце закрыть вход по паролю (только если на сервере уже есть SSH-ключ)
#   --no-firewall          не включать ufw. Без опции он включается только при первой установке, и в нём
#                          открыты SSH, 80, 443 и все порты, которые уже слушают снаружи
#   --strict               строгий режим: дашборд не получит доступа к серверу (recipes/strict.py)
#   --allow-repo РЕПОЗИТОРИЙ  что можно публиковать в строгом режиме: владелец/имя или https://хост/путь.git
#   --ai claude,codex,gemini  подготовить сервер под ИИ-агента: пользователь ai и эти инструменты (recipes/ai-agent.sh)
#   --ai-sudo              дать пользователю ai sudo без пароля
#   --ai-bypass            Remote Control запускает сессии Claude без подтверждений
#
# Для строгого режима лучше не запускать скрипт из сети, а прочитать код и поставить именно его:
#   git clone https://github.com/airlok-sh/airlok /opt/airlok && git -C /opt/airlok checkout КОММИТ
#   sudo /opt/airlok/install.sh https://app.airlok.ru --strict --allow-repo владелец/имя
#
# Токен агента скрипт спрашивает сам, не показывая ввод: аргументы видны в ps, а строка команды
# с токеном осталась бы в истории shell. Без терминала (cloud-init, CLI по SSH) токен читается
# из stdin. Сам скрипт поэтому передаётся через bash -c, а не через конвейер в bash.
# AIRLOK_REPO — откуда брать рецепты (зеркало или локальный путь) вместо GitHub.
# AIRLOK_SSH_CONFIRM=cli — установку запустил airlok CLI: вход по ключу он подтвердит сам,
# просить человека открыть второе окно не нужно. Переменная, а не опция: старый install.sh её
# просто не заметит, а неизвестную опцию отверг бы.

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a

REPO=${AIRLOK_REPO:-https://github.com/airlok-sh/airlok}
DIR=/opt/airlok
SIGNERS_CONF=/etc/airlok/allowed_signers

# Открытые ключи подписи версий Airlok — те же, что в recipes/allowed_signers. Встроены в скрипт,
# который отдаёт airlok.ru, а не берутся из клона: иначе новая версия из GitHub назначала бы
# ключ себе сама.
release_signers() {
	cat <<'EOF'
release@airlok.ru namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFGAhkr+98tbe46uG6U2pnhbW8Becfd4UKPiZK+BG3Hl airlok release
release@airlok.ru namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIElRX3o4/WMNxDEEBm3Cdci2wacdC8DFTWW71KHFyK7G airlok release backup
EOF
}

die() {
	printf 'Ошибка: %s\n' "$*" >&2
	exit 1
}

# check_os — та ли система. Эта функция и четыре следующие слово в слово повторены в recipes/server-base.sh: рецептов
# ещё нет, а отказать надо сразу, до вопроса о токене. Совпадение проверяет тест.
check_os() {
	local id name
	id=$(. /etc/os-release 2>/dev/null && echo "${ID:-}-${VERSION_ID:-}") || id=""
	case $id in
	ubuntu-22.04 | ubuntu-24.04 | ubuntu-26.04) OS_VERSION=${id#ubuntu-} ;;
	*)
		name=$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-}") || name=""
		die "Airlok ставится на Ubuntu 22.04, 24.04 и 26.04, а здесь ${name:-другая система}: переустановите сервер с Ubuntu 24.04 в панели хостера (данные на нём сотрутся) или возьмите другой"
		;;
	esac
}

# check_resources — хватит ли памяти и места и свободны ли порты для первой установки.
check_resources() {
	local mem disk busy
	mem=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
	disk=$(df -Pm / | awk 'NR==2{print $4}')
	((mem >= 700)) || die "нужно хотя бы 1 ГБ памяти, а здесь ${mem} МБ: увеличьте память в панели хостера и запустите команду ещё раз"
	# Оборванная установка уже заняла место пакетами и swap: повторный запуск из-за этого не отказывает.
	((disk >= 5000)) || [[ -e /var/lib/airlok/setup-started ]] ||
		die "нужно хотя бы 5 ГБ свободного места, а здесь ${disk} МБ: освободите место или увеличьте диск в панели хостера и запустите команду ещё раз"
	busy=$(ss -H -tlnp '( sport = :80 or sport = :443 )' 2>/dev/null | grep -v '"nginx"' || true)
	[[ -z $busy ]] || die "$(port_busy "$busy")"
	SERVER_FACTS="Ubuntu ${OS_VERSION}, ${mem} МБ памяти, ${disk} МБ на диске"
}

# port_busy СТРОКИ_SS — кто занял порт сайтов и что с этим делать.
port_busy() {
	local port prog who
	port=$(awk 'NR==1{n=split($4, a, ":"); print a[n]}' <<<"$1")
	prog=$(sed -n '1s/.*users:(("\([^"]*\)".*/\1/p' <<<"$1")
	case $prog in
	apache2) who="веб-сервер Apache. Если он не нужен, выключите его: sudo systemctl disable --now apache2" ;;
	caddy) who="веб-сервер Caddy. Если он не нужен, выключите его: sudo systemctl disable --now caddy" ;;
	docker-proxy) who="контейнер Docker. Посмотрите какой: sudo docker ps --filter publish=${port}, и, если он не нужен, остановите: sudo docker stop ИМЯ" ;;
	x-ui | 3x-ui | xray* | v2ray* | sing-box) who="VPN (${prog}). Переведите его на другой порт, например 8443, в настройках VPN" ;;
	"") who="другая программа. Узнайте какая: sudo ss -tlnp 'sport = :${port}', и остановите её, если она не нужна" ;;
	*) who="программа ${prog}. Остановите её, если она не нужна, или переведите на другой порт" ;;
	esac
	echo "порт ${port} нужен сайтам Airlok, но его занимает ${who}. Потом запустите команду ещё раз. Если там работает нужный сайт, возьмите для Airlok отдельный сервер"
}

# apt_reason ВЫВОД_APT — причина сбоя простыми словами и что делать.
apt_reason() {
	case $1 in
	*"No space left"* | *"not enough free space"* | *"You don't have enough free space"*) echo "на диске кончилось место: освободите его и запустите команду ещё раз" ;;
	*"Cannot allocate memory"* | *"Out of memory"*) echo "не хватило памяти: остановите лишние программы или увеличьте память в панели хостера и запустите команду ещё раз" ;;
	*"Temporary failure resolving"* | *"Failed to fetch"* | *"Could not connect"* | *"Connection timed out"*) echo "пакеты не скачались, зеркало Ubuntu недоступно или на сервере нет интернета: проверьте сеть (sudo apt-get update) и запустите команду ещё раз" ;;
	*"Unable to locate package"* | *"has no installation candidate"*) echo "в источниках apt нет нужных пакетов: включите раздел universe (sudo add-apt-repository universe) и запустите команду ещё раз" ;;
	*"unmet dependencies"* | *"Unmet dependencies"* | *"held broken packages"*) echo "пакеты на сервере конфликтуют: выполните sudo apt-get --fix-broken install и запустите команду ещё раз" ;;
	*) echo "ошибка apt — в строках выше: исправьте её и запустите команду ещё раз" ;;
	esac
}

# apt_repair — довести установку пакетов, которую оборвали: до этого apt ничего не поставит. Чего не
# хватает недоставленным пакетам, докачивает --fix-broken, но удалять ради этого чужие пакеты нельзя.
apt_repair() {
	local broken
	# reinstreq — обрыв посреди распаковки: настроить такой пакет нельзя, только поставить заново.
	broken=$(dpkg-query -W -f='${db:Status-Eflag} ${Package}\n' 2>/dev/null | sed -n 's/^reinstreq //p') || broken=""
	# shellcheck disable=SC2086
	[[ -z $broken ]] || apt-get install -y -qq --no-remove --reinstall $broken
	dpkg --force-confdef --force-confold --configure -a || apt-get install -y -qq --no-remove --fix-broken
}

# Сервер уже готовили раньше — тот же признак, что в server-base.sh: занятые порты и нехватка места
# обновлению не мешают.
installed_before() {
	[[ -e /etc/nginx/snippets/airlok-security-headers.conf || -e /etc/airlok/dashboard.env || -e /etc/airlok/server.env ]]
}

# token_ok — годится ли токен из $token; нет — причина в $token_problem. Проверяем до установки, чтобы
# опечатка не всплыла через десять минут. Дашборд без этой ручки отвечает 404: отказ — только 401, а
# окончательно токен проверит notify.sh.
token_ok() {
	local out code attempt
	if [[ -z $token ]]; then
		token_problem="нет токена агента: вставьте токен из дашборда, когда установщик спросит"
		return 1
	fi
	if [[ ! $token =~ ^airlok_srv_[A-Za-z0-9_-]{20,}$ ]]; then
		token_problem="это не похоже на токен агента: он начинается с airlok_srv_ и показан в дашборде под командой установки. Скопируйте его целиком"
		return 1
	fi
	command -v curl >/dev/null || return 0
	for attempt in 1 2 3; do
		# Токен — через -K из stdin: аргументы видны в ps.
		out=$(curl -sS --max-time 10 -o /dev/null -w '\n%{http_code}\n' -d '' -K - 2>&1 <<<"url = \"${dashboard}/install/v1/token\"
header = \"Authorization: Bearer ${token}\"") || true
		code=$(grep -xE '[0-9]{3}' <<<"$out" | tail -1) || code=000
		[[ $code == 000 && $attempt != 3 ]] || break
		sleep 2
	done
	case $code in
	000) die "сервер не может связаться с дашбордом ${dashboard} ($(grep -m1 '^curl:' <<<"$out" || echo "нет ответа")): проверьте на сервере интернет и DNS и запустите команду ещё раз" ;;
	401)
		token_problem="дашборд не принял токен: сервер удалён или ему уже выпустили новый токен. Возьмите новый в дашборде: «Серверы» → «Что делать» → «Выпустить новую команду»"
		return 1
		;;
	204) echo "  ✓ токен принят" ;;
	esac
}

# Рецептов ещё нет, поэтому ждать как server-base.sh нечем: занят ли apt, узнаём по его ошибке.
# На только что арендованном сервере он часто занят автообновлениями.
install_git() {
	local out deadline=$((SECONDS + 600)) told=0
	while ! out=$(export LC_ALL=C.UTF-8; { apt-get update -qq && { apt_repair || true; } && apt-get install -y -qq git; } 2>&1); do
		if ! grep -qE 'Could not get lock|dpkg frontend lock|locked by another process' <<<"$out"; then
			tail -20 <<<"$out" >&2
			die "не удалось поставить git: $(apt_reason "$out")"
		fi
		((SECONDS < deadline)) || die "система занята другой установкой уже 10 мин (часто это автообновления). Ничего не сломалось: подождите несколько минут и запустите команду ещё раз"
		((told)) || echo "  система занята другой установкой (часто это автообновления), ждём…"
		told=1
		sleep 5
	done
	# Списки пакетов только что скачаны: server-base.sh не будет скачивать их ещё раз.
	{ mkdir -p /var/lib/airlok && touch /var/lib/airlok/apt-lists.stamp; } 2>/dev/null || true
}

has_signers() { [[ -r $1 ]] && grep -Eqv '^[[:space:]]*(#|$)' "$1"; }

# signed КЛОН КОММИТ и latest_signed КЛОН АРГУМЕНТЫ_REV_LIST… — как в recipes/lib.sh: его ещё нельзя
# подключить, пока не проверена версия, из которой он взят.
signed() {
	git -C "$1" -c gpg.ssh.allowedSignersFile="$SIGNERS_CONF" -c gpg.program=false -c gpg.x509.program=false \
		verify-commit "$2" >/dev/null 2>&1
}

latest_signed() {
	local rev
	while read -r rev; do
		signed "$1" "$rev" && echo "$rev" && return 0
	done < <(git -C "$1" rev-list --first-parent "${@:2}" 2>/dev/null)
	return 1
}

repo_failed() { die "не удалось скачать Airlok из ${REPO} (${1%%$'\n'*}): проверьте, что GitHub открывается с сервера (curl -I https://github.com), и запустите команду ещё раз"; }

# Ключи на сервере не трогаем: их могла сменить подписанная версия, вышедшая после этого скрипта.
install_signers() {
	has_signers "$SIGNERS_CONF" && return 0
	grep -Eqv '^[[:space:]]*(#|$)' < <(release_signers) || return 0
	mkdir -p "$(dirname "$SIGNERS_CONF")"
	release_signers >"$SIGNERS_CONF.tmp"
	chmod 644 "$SIGNERS_CONF.tmp"
	mv "$SIGNERS_CONF.tmp" "$SIGNERS_CONF"
}

# Первая установка: клон во временную папку, и в /opt/airlok он попадает только проверенным —
# иначе повторный запуск принял бы непроверенный клон за стоящую версию.
fresh_clone() {
	local tmp=$DIR.new rev out
	rmdir "$DIR" 2>/dev/null || true
	[[ ! -e $DIR ]] || die "${DIR} уже есть, но это не git-клон: уберите его (sudo mv ${DIR} ${DIR}.old) и запустите команду ещё раз"
	rm -rf "$tmp"
	if ! has_signers "$SIGNERS_CONF"; then
		out=$(git clone -q --depth 1 "$REPO" "$tmp" 2>&1) || { rm -rf "$tmp"; repo_failed "$out"; }
	else
		out=$(git clone -q --depth 50 --no-checkout "$REPO" "$tmp" 2>&1) || { rm -rf "$tmp"; repo_failed "$out"; }
		if ! rev=$(latest_signed "$tmp" HEAD); then
			rm -rf "$tmp"
			die "в ${REPO} нет версии, подписанной ключом Airlok, и ставить её нельзя. Напишите в поддержку: https://app.airlok.ru/support"
		fi
		git -C "$tmp" reset -q --hard "$rev"
	fi
	mv "$tmp" "$DIR"
}

# Повторный запуск обновляет так же, как update.sh: при ключах — только до подписанной версии.
update_clone() {
	local rev=FETCH_HEAD out
	out=$(git -C "$DIR" fetch -q origin main 2>&1) || repo_failed "$out"
	if has_signers "$SIGNERS_CONF"; then
		rev=$(latest_signed "$DIR" --ancestry-path HEAD..FETCH_HEAD) || rev=HEAD
		[[ $(git -C "$DIR" rev-parse "$rev") == $(git -C "$DIR" rev-parse FETCH_HEAD) ]] ||
			echo "  в main есть версия $(git -C "$DIR" rev-parse --short FETCH_HEAD) без подписи Airlok: она ещё не выпущена, ставим последнюю подписанную"
	fi
	git -C "$DIR" merge -q --ff-only "$rev" || die "не удалось обновить ${DIR}: есть локальные правки? git -C ${DIR} status"
}

[[ $EUID -eq 0 ]] || die "запустите через sudo"
check_os

dashboard=""
if [[ -n ${1:-} && ${1:-} != --* ]]; then
	dashboard=${1%/}
	shift
	[[ $dashboard =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || die "адрес дашборда — без пути, например https://app.airlok.ru, а здесь ${dashboard}"
fi
letsencrypt=0 le_email="" keys_only=0 strict=0 allow=() ai="" ai_opts=()
grep -qx 'AIRLOK_MODE=strict' /etc/airlok/policy.env 2>/dev/null && strict=1
while (($#)); do
	case $1 in
	--letsencrypt)
		letsencrypt=1
		if [[ -n ${2:-} && ${2:-} != --* ]]; then
			le_email=$2
			shift
		fi
		;;
	--ssh-keys-only) keys_only=1 ;;
	--no-firewall) export AIRLOK_FIREWALL=off ;;
	--strict) strict=1 ;;
	--allow-repo)
		[[ -n ${2:-} ]] || die "после --allow-repo нужен репозиторий"
		allow+=(--allow-repo "$2")
		shift
		;;
	--ai)
		[[ ${2:-} =~ ^(claude|codex|gemini)(,(claude|codex|gemini))*$ ]] || die "после --ai — список через запятую: claude, codex, gemini"
		ai=$2
		shift
		;;
	--ai-sudo) ai_opts+=(--sudo) ;;
	--ai-bypass) ai_opts+=(--bypass) ;;
	*) die "неизвестная опция: $1" ;;
	esac
	shift
done
((strict || !${#allow[@]})) || die "--allow-repo работает только вместе с --strict"
[[ -n $ai || ${#ai_opts[@]} -eq 0 ]] || die "--ai-sudo и --ai-bypass работают только вместе с --ai"
# Проверяем до установки: опечатка в email не должна обнаружиться через десять минут.
if [[ -n $le_email && ! $le_email =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then
	die "это не похоже на email: ${le_email}"
fi

if ! installed_before; then
	echo "→ Проверяем сервер"
	check_resources
	echo "  ✓ ${SERVER_FACTS}"
fi

token="" token_problem=""
if [[ -n $dashboard ]]; then
	# Токен читаем до apt: дальше stdin может понадобиться другим программам.
	if [[ -t 0 ]]; then
		for attempt in 1 2 3; do
			read -rsp "Токен агента из дашборда (при вставке он не виден): " token </dev/tty || true
			echo
			token=${token//[[:space:]]/}
			token_ok && break
			((attempt < 3)) || die "$token_problem"
			echo "  ${token_problem}"
		done
	else
		read -r token || true
		token=${token//[[:space:]]/}
		token_ok || die "$token_problem"
	fi
fi

if ! command -v git >/dev/null; then
	echo "→ Ставим git"
	install_git
fi

install_signers
if [[ -d $DIR/.git ]] && ((strict)); then
	echo "→ Рецепты остаются на коммите $(git -C "$DIR" rev-parse --short HEAD): строгий режим обновляется только вручную"
elif [[ -d $DIR/.git ]]; then
	echo "→ Обновляем рецепты в ${DIR}"
	update_clone
else
	echo "→ Скачиваем рецепты в ${DIR}"
	fresh_clone
fi

"$DIR/recipes/server-base.sh" --skip-ssh

# До подключения к дашборду: агент не должен успеть выполнить ни одной лишней команды.
if ((strict)); then
	python3 "$DIR/recipes/strict.py" enable "${allow[@]}"
fi

if ((letsencrypt)); then
	"$DIR/recipes/server-base.sh" letsencrypt ${le_email:+"$le_email"}
fi

if [[ -n $dashboard ]]; then
	printf '%s\n' "$token" | "$DIR/recipes/notify.sh" dashboard "$dashboard"
fi

# После подключения к дашборду: ИИ-агент ставится несколько минут и может не встать (Anthropic и
# OpenAI не пускают серверы из России), а сервер к этому времени уже должен быть на связи.
ai_ok=0
if [[ -n $ai ]]; then
	if "$DIR/recipes/ai-agent.sh" setup --tools "$ai" "${ai_opts[@]}"; then
		ai_ok=1
		[[ -n $dashboard ]] && systemctl start --no-block airlok-healthcheck.service
	else
		echo "ИИ-агент не настроился, остальное готово. Повторить: sudo ${DIR}/recipes/ai-agent.sh setup --tools ${ai}" >&2
	fi
fi

cat <<EOF

Сервер готов. Дальше:
  опубликовать проект:       sudo ${DIR}/recipes/app-deploy.sh /путь/к/проекту
  или из GitHub:         sudo ${DIR}/recipes/github-deploy.sh setup владелец/репозиторий
EOF
if [[ -n $dashboard ]]; then
	echo "  или кнопкой «Опубликовать» в дашборде: ${dashboard}"
fi
if ((strict)); then
	echo "  строгий режим: настройки — sudo ${DIR}/recipes/strict.py show, журнал команд — /var/log/airlok-commands.log"
fi
if ((!letsencrypt)) && ! grep -qx 'LETSENCRYPT=1' /etc/airlok/server.env 2>/dev/null; then
	echo "  настоящий сертификат вместо самоподписанного: sudo ${DIR}/recipes/server-base.sh letsencrypt"
fi
if ((ai_ok)) && [[ ,$ai, == *,claude,* ]]; then
	echo "  войти в Claude и включить Remote Control: sudo ${DIR}/recipes/ai-agent.sh connect"
elif ((ai_ok)); then
	echo "  ИИ-агент: sudo -iu ai, затем ${ai//,/ или }"
fi

if ((!keys_only)); then
	echo "  закрыть вход по паролю (если входите по ключу): sudo ${DIR}/recipes/server-base.sh ssh"
	exit 0
fi

# Закрываем пароль последним шагом: дальше настройки SSH откатятся через 3 минуты, если
# вход по ключу не подтвердить, и долгая установка не должна съесть это время.
echo
"$DIR/recipes/server-base.sh" ssh
if systemctl is-active --quiet airlok-ssh-rollback.timer; then
	# Для CLI server-base.sh уже сказал, что вход подтвердит CLI.
	[[ ${AIRLOK_SSH_CONFIRM:-} == cli ]] || cat <<EOF

  ══════════════════════════════════════════════════════════════════════
   ВАЖНО: вход по паролю выключен. Не закрывайте это окно.
   1. Откройте НОВОЕ окно терминала и зайдите на сервер по ключу.
   2. Получилось — выполните: sudo ${DIR}/recipes/server-base.sh confirm-ssh
   Если не подтвердить за 3 минуты, вход по паролю вернётся сам.
  ══════════════════════════════════════════════════════════════════════
EOF
elif grep -qx 'passwordauthentication no' <<<"$(sshd -T 2>/dev/null)"; then
	echo "  Вход по паролю уже был выключен раньше — ничего подтверждать не нужно."
else
	cat <<EOF

  Вход по паролю оставлен: на сервере нет SSH-ключа, и без пароля вы бы потеряли доступ.
  Создайте ключ на своём компьютере (ssh-keygen -t ed25519) и добавьте его на сервер
  (ssh-copy-id root@IP-сервера), затем: sudo ${DIR}/recipes/server-base.sh ssh
EOF
fi

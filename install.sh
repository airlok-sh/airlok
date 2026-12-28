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
#   --no-firewall          не ставить и не включать ufw. Без опции он включается только при первой установке, и в нём
#                          открыты SSH, 80, 443 и все порты, которые уже слушают снаружи
#   --strict               строгий режим: дашборд не получит доступа к серверу (recipes/strict.py)
#   --profile closed|confirm  правила строгого режима: «Закрытый» (без опции — он) или «С подтверждением». Если строгий режим
#                          на сервере уже включён, опция его правил не меняет: для этого есть sudo airlokctl policy
#   --allow-repo РЕПОЗИТОРИЙ  что можно публиковать в строгом режиме: владелец/имя или https://хост/путь.git
#   --ai claude,codex,gemini  подготовить сервер под ИИ-агента: пользователь ai и эти инструменты (recipes/ai-agent.sh)
#   --ai-sudo              дать пользователю ai sudo без пароля
#   --ai-bypass            Remote Control запускает сессии Claude без подтверждений
#   --panel                поставить панель, в которой сервером управляют из браузера (recipes/panel.sh); дашборд ей не нужен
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
# AIRLOK_INSTALL_ID — номер попытки из команды дашборда: с ним в дашборд уходит ход установки (report_start), без него
# ничего не отправляется. По нему же дашборд узнаёт токен другого сервера. AIRLOK_TELEMETRY=off — не отправлять и с ним.

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
# После su без дефиса в Debian программ для root в PATH нет.
[[ :$PATH: == *:/usr/sbin:* ]] || export PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin

DASHBOARD_RE='^https?://[A-Za-z0-9.-]+(:[0-9]+)?$'
REPO=${AIRLOK_REPO:-https://github.com/airlok-sh/airlok}
DIR=/opt/airlok
SIGNERS_CONF=/etc/airlok/allowed_signers
POLICY_CONF=/etc/airlok/policy.env
# Единственный список систем: server-base.sh читает эту строку отсюда, а с осмотром (checkup.py) её сверяет тест.
SUPPORTED_OS="ubuntu-22.04 ubuntu-24.04 ubuntu-26.04 debian-13"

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
	local text=$*
	# В Debian sudo ставит уже сам Airlok, а до этого совет с ним не сработал бы: root обходится без него.
	command -v sudo >/dev/null || text=$(sed -E 's/(^|[ (])sudo ([a-z/-])/\1\2/g' <<<"$text")
	printf 'Ошибка: %s\n' "$text" >&2
	exit 1
}

# Ход установки для дашборда: на каком она шаге и по какой причине встала. install.sh и рецепты пишут отметки в канал
# AIRLOK_INSTALL_FD, а отправляет их один фоновый процесс, поэтому установка сети не ждёт, а номер попытки не
# достаётся ни рецептам, ни apt. install_mark и die_as слово в слово как в recipes/lib.sh, совпадение проверяет тест.
install_mark() {
	[[ -n ${AIRLOK_INSTALL_FD:-} ]] || return 0
	{ printf '%s\n' "$*" >&"$AIRLOK_INSTALL_FD"; } 2>/dev/null || true
}

# die_as [ШАГ/]КОД СООБЩЕНИЕ — остановка, причину которой дашборд узнает по коду (docs/agent-api.md бэкенда).
die_as() {
	install_mark fail "$1"
	die "${@:2}"
}

# report_start АРГУМЕНТЫ_УСТАНОВЩИКА… — начать отправку, если команду с номером попытки дал дашборд. Проверенный номер
# остаётся в install_id: в окружение он не попадает.
install_id=""
report_start() {
	local id=${AIRLOK_INSTALL_ID:-} dashboard=${1:-} strict=0 facts="" what tmp
	unset AIRLOK_INSTALL_ID AIRLOK_INSTALL_FD
	[[ ${AIRLOK_TELEMETRY:-on} == on && $id =~ ^[A-Z2-7]{26}$ && ${dashboard%/} =~ $DASHBOARD_RE ]] || return 0
	install_id=$id
	command -v curl >/dev/null || return 0
	# До разбора опций: в строгом режиме лишнее не должно уйти и тогда, когда сама команда с ошибкой. Какой режим
	# записан, не разбираем: файл мог быть испорчен.
	if [[ -e $POLICY_CONF || -L $POLICY_CONF || " $* " == *" --strict"* || " $* " == *" --allow-repo"* || " $* " == *" --profile"* ]]; then
		strict=1 what="только шаг и код ошибки"
	else
		facts=$(report_facts) || facts=""
		what="шаг, его длительность, код ошибки, систему, объём памяти и диска и какая программа заняла порт"
	fi
	# /run — в памяти: канал создаётся и на переполненном диске.
	tmp=$(mktemp -d /run/airlok-install.XXXXXX 2>/dev/null || mktemp -d 2>/dev/null) || return 0
	if ! { mkfifo -m 600 "$tmp/marks" && exec 7<>"$tmp/marks"; } 2>/dev/null; then
		rm -rf "$tmp"
		return 0
	fi
	rm -rf "$tmp"
	echo "Сообщаем Airlok ход установки, чтобы было видно, где она останавливается: ${what}. Не отправлять: выполните export AIRLOK_TELEMETRY=off и запустите ту же команду"
	export AIRLOK_INSTALL_FD=7
	(report_loop "$id" "${dashboard%/}/install/v1/events" "$(date +%s)" "$strict" "$facts") </dev/null >/dev/null 2>&1 &
	REPORT_PID=$!
	trap report_finish EXIT
	# Коды — как у bash, убитого этим сигналом. Без своих trap код в EXIT остаётся от предыдущей команды, а при
	# закрытом терминале bash 5.2 и новее обрывает и сам EXIT. На TERM trap нет: он ждал бы конца текущей команды.
	trap 'exit 130' INT
	trap 'exit 129' HUP
}

# report_facts — система, память и диск полями JSON; непонятное значение не отправляем.
report_facts() {
	local id version mem disk out=""
	id=$(. /etc/os-release 2>/dev/null && echo "${ID:-}") || id=""
	version=$(. /etc/os-release 2>/dev/null && echo "${VERSION_ID:-}") || version=""
	mem=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo 2>/dev/null) || mem=""
	disk=$(df -Pm / 2>/dev/null | awk 'NR==2{print $4}') || disk=""
	if [[ $id =~ ^[a-z0-9._-]{1,32}$ ]]; then
		out+=",\"os\":\"${id}\""
		[[ ! $version =~ ^[0-9]{1,4}(\.[0-9]{1,4}){0,2}$ ]] || out+=",\"os_version\":\"${version}\""
	fi
	[[ ! $mem =~ ^[0-9]{1,9}$ ]] || out+=",\"mem_mb\":${mem}"
	[[ ! $disk =~ ^[0-9]{1,9}$ ]] || out+=",\"disk_mb\":${disk}"
	echo "$out"
}

# report_loop НОМЕР АДРЕС ЗАПУСК СТРОГИЙ СВЕДЕНИЯ — читать отметки «step ШАГ», «fail [ШАГ/]КОД [ПРОГРАММА]», «connected»
# и «end КОД_ВЫХОДА» и отправлять события. Работает, пока жива установка.
report_loop() {
	local id=$1 url=$2 run=$3 strict=$4 facts=$5 what value extra step="" reason="" owner="" connected=0 began=0 sent=0 i
	set +e
	trap '' HUP INT TERM
	while :; do
		if ! read -r -t 5 what value extra <&7; then
			if kill -0 $$ 2>/dev/null; then
				# Долгая установка подаёт признаки жизни, но не зависшая навсегда и не та, что ждёт токен от человека.
				((connected || SECONDS - sent < 45 || SECONDS - began > 1800)) || [[ -z $step || $step == token ]] || report_send started
				continue
			fi
			# Установщик пропал, не простившись, — его убили.
			what=end value=143
		fi
		case $what in
		step)
			[[ $value =~ ^[a-z]+$ && $value != "$step" ]] || continue
			[[ -z $step ]] || report_send "done"
			step=$value began=$SECONDS reason="" owner=""
			report_send started
			;;
		fail) reason=$value owner=$extra ;;
		connected)
			report_send "done"
			connected=1
			;;
		end) break ;;
		esac
	done
	if ((!connected)); then
		case $reason in
		*/*) step=${reason%%/*} reason=${reason#*/} ;;
		"")
			# 0 до подключения — установку оборвал TERM; 141 — пропал терминал, в который она писала.
			case $value in 0 | 129 | 130 | 141 | 143) reason=interrupted ;; *) reason=unknown ;; esac
			;;
		esac
		# Своего кода у занятого apt на этом шаге нет.
		[[ $step/$reason != certbot/apt_busy ]] || reason=apt_failed
		report_send failed "$reason"
	fi
	for ((i = 0; i < 28; i++)); do
		[[ -n $(jobs -rp) ]] || return 0
		sleep 0.1
	done
	# shellcheck disable=SC2046
	kill -KILL $(jobs -rp) 2>/dev/null
}

# report_send СТАТУС [КОД] — отправить событие и не ждать ответа. Тело — через stdin: в нём номер попытки, а аргументы
# видны в ps.
report_send() {
	local body="{\"install_id\":\"${id}\",\"run\":${run},\"step\":\"${step}\",\"status\":\"$1\""
	[[ -z ${2:-} ]] || body+=",\"reason\":\"$2\""
	if ((!strict)); then
		# Отрицательной длительность бывает на новом сервере, где часы только что перевели.
		[[ $1 == started ]] || ((SECONDS < began)) || body+=",\"duration_sec\":$((SECONDS - began))"
		[[ ${2:-} != ports_busy || -z $owner ]] || body+=",\"port_owner\":\"${owner}\""
		body+=$facts
	fi
	curl -s -o /dev/null --max-time 3 -H 'Content-Type: application/json' --data-binary @- "$url" <<<"${body}}" &
	sent=$SECONDS
}

report_finish() {
	local code=$? i
	# sudo при обрыве связи шлёт HUP и сразу TERM, а человек жмёт Ctrl+C дважды: второй сигнал не должен оборвать итог.
	trap '' INT HUP TERM
	install_mark end "$code"
	# Отправитель выходит сам не позже чем через 3 с; предел — на случай, если он завис.
	for ((i = 0; i < 35; i++)); do
		kill -0 "$REPORT_PID" 2>/dev/null || return 0
		sleep 0.1
	done
	kill -KILL "$REPORT_PID" 2>/dev/null || true
}

# check_os — та ли система. Проверки сервера слово в слово повторены в recipes/server-base.sh: рецептов ещё нет, а отказать
# надо сразу, до вопроса о токене. Совпадение проверяет тест.
check_os() {
	local id name code=start/os_unsupported why=""
	id=$(. /etc/os-release 2>/dev/null && echo "${ID:-}-${VERSION_ID:-}") || id=""
	if [[ -n $id && " $SUPPORTED_OS " == *" $id "* ]]; then
		SERVER_OS=$id
		return
	fi
	name=$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-}") || name=""
	case $id in
	debian-[0-9] | debian-1[0-2]) code=preflight/os_version why=" — в ней слишком старый Docker Compose" ;;
	ubuntu-* | debian-*) code=preflight/os_version ;;
	esac
	die_as "$code" "Airlok ставится на $(os_names), а здесь ${name:-другая система}${why}: переустановите сервер с Ubuntu 24.04 или Debian 13 в панели хостера (данные на нём сотрутся) или возьмите другой"
}

# os_title СИСТЕМА — название словами: ubuntu-24.04 → Ubuntu 24.04.
os_title() {
	case $1 in
	ubuntu-*) echo "Ubuntu ${1#*-}" ;;
	debian-*) echo "Debian ${1#*-}" ;;
	esac
}

# os_names — все подходящие системы словами.
os_names() {
	local os out="" last=""
	for os in $SUPPORTED_OS; do
		out+=${last:+${out:+, }$last}
		last=$(os_title "$os")
	done
	echo "${out:+$out и }$last"
}

# check_resources — хватит ли памяти и места и свободны ли порты для первой установки.
check_resources() {
	local mem disk busy
	mem=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
	disk=$(df -Pm / | awk 'NR==2{print $4}')
	((mem >= 700)) || die_as preflight/low_memory "нужно хотя бы 1 ГБ памяти, а здесь ${mem} МБ: увеличьте память в панели хостера и запустите команду ещё раз"
	# Оборванная установка уже заняла место пакетами и swap: повторный запуск из-за этого не отказывает.
	((disk >= 5000)) || [[ -e /var/lib/airlok/setup-started ]] ||
		die_as preflight/low_disk "нужно хотя бы 5 ГБ свободного места, а здесь ${disk} МБ: освободите место или увеличьте диск в панели хостера и запустите команду ещё раз"
	busy=$(ss -H -tlnp '( sport = :80 or sport = :443 )' 2>/dev/null | grep -v '"nginx"' || true)
	[[ -z $busy ]] || die_as "preflight/ports_busy $(port_owner "$busy")" "$(port_busy "$busy")"
	SERVER_FACTS="$(os_title "$SERVER_OS"), ${mem} МБ памяти, ${disk} МБ на диске"
}

# port_program СТРОКИ_SS — имя программы, которая заняла порт.
port_program() { sed -n '1s/.*users:(("\([^"]*\)".*/\1/p' <<<"$1"; }

# port_owner СТРОКИ_SS — она же для дашборда: только из короткого списка, чужих имён он не получает.
port_owner() {
	case $(port_program "$1") in
	apache2) echo apache2 ;;
	caddy) echo caddy ;;
	traefik) echo traefik ;;
	docker-proxy | dockerd) echo docker-proxy ;;
	x-ui | 3x-ui) echo x-ui ;;
	xray*) echo xray ;;
	*) echo other ;;
	esac
}

# port_busy СТРОКИ_SS — кто занял порт сайтов и что с этим делать.
port_busy() {
	local port prog who
	port=$(awk 'NR==1{n=split($4, a, ":"); print a[n]}' <<<"$1")
	prog=$(port_program "$1")
	case $prog in
	apache2) who="веб-сервер Apache. Если он не нужен, выключите его: sudo systemctl disable --now apache2" ;;
	caddy) who="веб-сервер Caddy. Если он не нужен, выключите его: sudo systemctl disable --now caddy" ;;
	docker-proxy | dockerd) who=$(docker_holder "$port") ;;
	x-ui | 3x-ui | xray* | v2ray* | sing-box) who="VPN (${prog}). Переведите его на другой порт, например 8443, в настройках VPN" ;;
	"") who="другая программа. Узнайте какая: sudo ss -tlnp 'sport = :${port}', и остановите её, если она не нужна" ;;
	*) who="программа ${prog}. Остановите её, если она не нужна, или переведите на другой порт" ;;
	esac
	echo "порт ${port} нужен сайтам Airlok, но его занимает ${who}. Потом запустите команду ещё раз. Если там работает нужный сайт, возьмите для Airlok отдельный сервер"
}

# docker_holder ПОРТ — кто держит порт через Docker. Контейнер с автозапуском Docker поднял бы снова, поэтому одного
# docker stop мало, а остановленную задачу Swarm через несколько секунд запускает заново.
docker_holder() {
	local service stop
	service=$(swarm_service "$1")
	stop="sudo docker service scale ${service:-ИМЯ}=0, а если команда ответит ошибкой, удалите службу: sudo docker service rm ${service:-ИМЯ}. Порт освободится через полминуты"
	if swarm_worker && [[ -n $service || -z $(docker ps -q --filter "publish=$1" 2>/dev/null) ]]; then
		echo "служба Docker Swarm${service:+ ${service}}. Остановить её можно только на управляющем сервере Swarm: найдите её там командой sudo docker service ls и, если она не нужна, остановите: ${stop}"
	elif [[ -n $service ]]; then
		echo "служба Docker Swarm ${service}. Если она не нужна, остановите её: ${stop}"
	else
		echo "контейнер Docker. Посмотрите какой: sudo docker ps --filter publish=$1, и, если он не нужен, выключите, чтобы сам не поднялся: sudo docker update --restart no ИМЯ, затем sudo docker stop ИМЯ"
	fi
}

# swarm_worker — сервер в Swarm, но не управляющий: командовать службами с него нельзя, а о порте, который Swarm открыл
# на всех серверах сразу, Docker здесь молчит.
swarm_worker() { [[ $(docker info --format '{{.Swarm.LocalNodeState}} {{.Swarm.ControlAvailable}}' 2>/dev/null) == "active false" ]]; }

# swarm_service ПОРТ — служба Swarm, которая его публикует. Метка контейнера выручает на рабочем узле, если служба
# открывает порт только там, где запущена.
swarm_service() {
	{
		docker service ls -q | xargs -r docker service inspect \
			--format "{{\$name := .Spec.Name}}{{range .Endpoint.Ports}}{{if and (eq .PublishedPort $1) (eq .Protocol \"tcp\")}}{{println \$name}}{{end}}{{end}}"
		docker ps --filter "publish=$1" --format '{{.Label "com.docker.swarm.service.name"}}'
	} 2>/dev/null | awk 'NF && !found {print; found = 1}' || true
}

# apt_reason ВЫВОД_APT — причина сбоя простыми словами и что делать.
apt_reason() {
	case $1 in
	*"No space left"* | *"not enough free space"* | *"You don't have enough free space"*) echo "на диске кончилось место: освободите его и запустите команду ещё раз" ;;
	*"Cannot allocate memory"* | *"Out of memory"*) echo "не хватило памяти: остановите лишние программы или увеличьте память в панели хостера и запустите команду ещё раз" ;;
	*"Temporary failure resolving"* | *"Failed to fetch"* | *"Could not connect"* | *"Connection timed out"*) echo "пакеты не скачались, зеркало с ними недоступно или на сервере нет интернета: проверьте сеть (sudo apt-get update) и запустите команду ещё раз" ;;
	*"Unable to locate package"* | *"has no installation candidate"*) echo "в источниках apt нет нужных пакетов: в Ubuntu включите раздел universe (sudo add-apt-repository universe), в Debian проверьте, что в /etc/apt подключён раздел main, и запустите команду ещё раз" ;;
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

pkg_installed() { [[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null) == [hi]i* ]]; }

# iptables_package — пакет, который возвращает правила человека после перезагрузки. В Debian и с Ubuntu 24.04 apt удаляет его,
# когда ставит ufw.
iptables_package() {
	local p
	[[ $SERVER_OS != ubuntu-22.04 ]] || return 1
	for p in iptables-persistent netfilter-persistent; do
		pkg_installed "$p" || continue
		echo "$p"
		return 0
	done
	return 1
}

# check_firewall — не пропадут ли правила человека. Что делать с ними, решает он сам.
check_firewall() {
	local kept
	[[ ${AIRLOK_FIREWALL:-} != off ]] && ! grep -qsx 'FIREWALL=off' /etc/airlok/server.env && kept=$(iptables_package) || return 0
	die_as preflight/iptables_rules "ваши правила файрвола хранит ${kept}, а Airlok ставит ufw: вместе они не работают, и после перезагрузки ваши правила пропали бы. Оставить свои правила: выполните sudo mkdir -p /etc/airlok && echo FIREWALL=off | sudo tee -a /etc/airlok/server.env, проверьте, что порты 80 и 443 открыты, и запустите команду ещё раз. Перейти на ufw: сохраните копию /etc/iptables, выполните sudo apt-get remove iptables-persistent netfilter-persistent, перезагрузите сервер и запустите команду ещё раз. Установщик откроет в ufw все порты, которые слушают не только на localhost, поэтому базы и панели заранее привяжите к 127.0.0.1"
}

# Сервер уже готовили раньше — тот же признак, что в server-base.sh: занятые порты и нехватка места
# обновлению не мешают.
installed_before() {
	# Одна строка FIREWALL=off — ещё не установка: её человек пишет сам, когда отказывается от ufw.
	[[ -e /etc/nginx/snippets/airlok-security-headers.conf || -e /etc/airlok/dashboard.env ]] || grep -qsvx 'FIREWALL=off' /etc/airlok/server.env
}

# token_ok — годится ли токен из $token; нет — причина в $token_problem и её код в $token_code. Проверяем до установки, чтобы
# опечатка не всплыла через десять минут. Дашборд без этой ручки отвечает 404: отказ — только 401 и 409, а
# окончательно токен проверит notify.sh.
token_ok() {
	local out code attempt
	if [[ -z $token ]]; then
		token_code=token_empty
		token_problem="нет токена агента: вставьте токен из дашборда, когда установщик спросит"
		return 1
	fi
	if [[ ! $token =~ ^airlok_srv_[A-Za-z0-9_-]{20,}$ ]]; then
		token_code=token_format
		token_problem="это не похоже на токен агента: он начинается с airlok_srv_ и показан в дашборде под командой установки. Скопируйте его целиком"
		return 1
	fi
	command -v curl >/dev/null || return 0
	for attempt in 1 2 3; do
		# Токен — через -K из stdin: аргументы видны в ps.
		out=$(curl -sS --max-time 10 -o /dev/null -w '\n%{http_code}\n' -d '' -K - 2>&1 <<<"url = \"${dashboard}/install/v1/token\"
header = \"Authorization: Bearer ${token}\"
${install_id:+header = \"X-Airlok-Install: ${install_id}\"}") || true
		code=$(grep -xE '[0-9]{3}' <<<"$out" | tail -1) || code=000
		[[ $code == 000 && $attempt != 3 ]] || break
		sleep 2
	done
	case $code in
	000) die_as dashboard_unreachable "сервер не может связаться с дашбордом ${dashboard} ($(grep -m1 '^curl:' <<<"$out" || echo "нет ответа")): проверьте на сервере интернет и DNS и запустите команду ещё раз" ;;
	401)
		token_code=token_rejected
		token_problem="дашборд не принял токен: сервер удалён или ему уже выпустили новый токен. Возьмите новый в дашборде: «Серверы» → «Что делать» → «Выпустить новую команду»"
		return 1
		;;
	409)
		token_code=token_other_server
		token_problem="это токен другого сервера: у каждого сервера он свой. Вставьте токен, который показан вместе с этой командой, а если не сохранили его, возьмите новую команду в дашборде: «Серверы» → «Что делать» → «Выпустить новую команду»"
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
			die_as apt_failed "не удалось поставить git: $(apt_reason "$out")"
		fi
		((SECONDS < deadline)) || die_as apt_busy "система занята другой установкой уже 10 мин (часто это автообновления). Ничего не сломалось: подождите несколько минут и запустите команду ещё раз"
		((told)) || echo "  система занята другой установкой (часто это автообновления), ждём…"
		told=1
		sleep 5
	done
	# Списки пакетов только что скачаны: server-base.sh не будет скачивать их ещё раз.
	{ mkdir -p /var/lib/airlok && touch /var/lib/airlok/apt-lists.stamp; } 2>/dev/null || true
}

# Слово в слово как в recipes/lib.sh, совпадение проверяет тест: непонятно записанный режим считается строгим.
strict_mode() {
	[[ -e $POLICY_CONF || -L $POLICY_CONF ]] || return 1
	[[ $(LC_ALL=C grep -av '^[[:space:]]*#' "$POLICY_CONF" 2>/dev/null | LC_ALL=C grep -ac AIRLOK_MODE) != 1 ]] ||
		! LC_ALL=C grep -aqx 'AIRLOK_MODE=normal' "$POLICY_CONF" 2>/dev/null ||
		! iconv -f UTF-8 -t UTF-8 "$POLICY_CONF" >/dev/null 2>&1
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

repo_failed() { die_as github_unreachable "не удалось скачать Airlok из ${REPO} (${1%%$'\n'*}): проверьте, что GitHub открывается с сервера (curl -I https://github.com), и запустите команду ещё раз"; }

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
	[[ ! -e $DIR ]] || die_as dir_not_git "${DIR} уже есть, но это не git-клон: уберите его (sudo mv ${DIR} ${DIR}.old) и запустите команду ещё раз"
	rm -rf "$tmp"
	if has_signers "$SIGNERS_CONF"; then
		out=$(git clone -q --depth 50 --no-checkout "$REPO" "$tmp" 2>&1) || { rm -rf "$tmp"; repo_failed "$out"; }
		if ! rev=$(latest_signed "$tmp" HEAD); then
			rm -rf "$tmp"
			die_as bad_signature "в ${REPO} нет версии, подписанной ключом Airlok, и ставить её нельзя. Напишите в поддержку: https://app.airlok.ru/support"
		fi
		git -C "$tmp" reset -q --hard "$rev"
	else
		out=$(git clone -q --depth 1 "$REPO" "$tmp" 2>&1) || { rm -rf "$tmp"; repo_failed "$out"; }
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

# strict_summary — чем кончилось включение строгого режима: вывод strict.py к этому времени уже далеко вверху.
strict_summary() {
	local ctl="sudo airlokctl"
	[[ -z $kept_profile ]] || echo "  строгий режим здесь уже был включён: его правила остались прежними, --profile ${kept_profile} их не меняет"
	if [[ ! -e /usr/local/bin/airlokctl ]]; then
		echo "  строгий режим: настройки — sudo ${DIR}/recipes/strict.py show, журнал команд — /var/log/airlok-commands.log"
		return
	fi
	echo "  строгий режим: что можно дашборду — ${ctl} policy, сменить правила — ${ctl} policy enable closed или confirm"
	grep -q '^ALLOW_REPO=.' "$POLICY_CONF" 2>/dev/null ||
		echo "  разрешить дашборду публиковать репозиторий: ${ctl} repo allow владелец/имя"
	echo "  переменные приложений задают здесь же: ${ctl} env set ИМЯ ПЕРЕМЕННАЯ"
}

report_start "$@" || true
install_mark step start
[[ $EUID -eq 0 ]] || die_as not_root "запустите через sudo, а если его на сервере нет, войдите как root: su -"
check_os

dashboard=""
if [[ -n ${1:-} && ${1:-} != --* ]]; then
	dashboard=${1%/}
	shift
	[[ $dashboard =~ $DASHBOARD_RE ]] || die_as bad_option "адрес дашборда — без пути, например https://app.airlok.ru, а здесь ${dashboard}"
fi
letsencrypt=0 le_email="" keys_only=0 strict=0 allow=() ai="" ai_opts=() panel=0
profile="" was_strict=0
strict_mode && strict=1 was_strict=1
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
	--profile)
		[[ ${2:-} =~ ^(closed|confirm)$ ]] || die_as bad_option "после --profile — closed или confirm"
		profile=$2
		shift
		;;
	--allow-repo)
		[[ -n ${2:-} ]] || die_as bad_option "после --allow-repo нужен репозиторий"
		allow+=(--allow-repo "$2")
		shift
		;;
	--ai)
		[[ ${2:-} =~ ^(claude|codex|gemini)(,(claude|codex|gemini))*$ ]] || die_as bad_option "после --ai — список через запятую: claude, codex, gemini"
		ai=$2
		shift
		;;
	--ai-sudo) ai_opts+=(--sudo) ;;
	--ai-bypass) ai_opts+=(--bypass) ;;
	--panel) panel=1 ;;
	*) die_as bad_option "неизвестная опция: $1" ;;
	esac
	shift
done
((strict || !${#allow[@]})) || die_as bad_option "--allow-repo работает только вместе с --strict"
((strict)) || [[ -z $profile ]] || die_as bad_option "--profile работает только вместе с --strict"
[[ -n $ai || ${#ai_opts[@]} -eq 0 ]] || die_as bad_option "--ai-sudo и --ai-bypass работают только вместе с --ai"
# Проверяем до установки: опечатка в email не должна обнаружиться через десять минут.
if [[ -n $le_email && ! $le_email =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then
	die_as bad_option "это не похоже на email: ${le_email}"
fi

install_mark step preflight
if ! installed_before; then
	echo "→ Проверяем сервер"
	check_resources
	check_firewall
	echo "  ✓ ${SERVER_FACTS}"
fi

token="" token_problem="" token_code=""
if [[ -n $dashboard ]]; then
	install_mark step token
	# Токен читаем до apt: дальше stdin может понадобиться другим программам.
	if [[ -t 0 ]]; then
		for attempt in 1 2 3; do
			read -rsp "Токен агента из дашборда (при вставке он не виден): " token </dev/tty || true
			echo
			token=${token//[[:space:]]/}
			token_ok && break
			((attempt < 3)) || die_as "$token_code" "$token_problem"
			echo "  ${token_problem}"
		done
	else
		read -r token || true
		token=${token//[[:space:]]/}
		token_ok || die_as "$token_code" "$token_problem"
	fi
fi

install_mark step fetch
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

# Повторный запуск не ослабляет правила, которые человек уже поменял на сервере.
kept_profile=""
if ((was_strict)) && [[ -n $profile ]]; then
	kept_profile=$profile profile=""
fi
# Рецепты в строгом режиме остаются на своём коммите, а прежний strict.py о профилях не знает.
[[ -z $profile ]] || grep -q -- '--profile' "$DIR/recipes/strict.py" ||
	die_as start/bad_option "на сервере старая версия Airlok, она не знает --profile: обновите её (sudo ${DIR}/recipes/update.sh) и запустите команду ещё раз"

install_mark step packages
"$DIR/recipes/server-base.sh" --skip-ssh

# До подключения к дашборду: агент не должен успеть выполнить ни одной лишней команды.
if ((strict)); then
	python3 "$DIR/recipes/strict.py" enable ${profile:+--profile "$profile"} "${allow[@]}" || {
		code=$?
		# Разбирает --allow-repo он, поэтому опечатка в репозитории всплывает только здесь.
		install_mark fail start/bad_option
		exit "$code"
	}
fi

if ((letsencrypt)); then
	install_mark step certbot
	"$DIR/recipes/server-base.sh" letsencrypt ${le_email:+"$le_email"}
fi

if [[ -n $dashboard ]]; then
	install_mark step connect
	printf '%s\n' "$token" | "$DIR/recipes/notify.sh" dashboard "$dashboard"
	install_mark connected
fi
# Сервер подключён: сбой ИИ-агента или SSH ниже — уже не сбой установки.
export -n AIRLOK_INSTALL_FD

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

if [[ -s /run/airlok-network-warning ]]; then
	printf '\nВнимание, сеть сервера помешает публикациям:\n'
	sed 's/^/  /' /run/airlok-network-warning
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
	strict_summary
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
fi

# После всех подсказок: ссылка для входа должна остаться на экране последней.
if ((panel)); then
	echo
	"$DIR/recipes/airlokctl.py" panel install ||
		echo "Панель настроена не до конца, остальное готово. Что с ней и как продолжить: sudo ${DIR}/recipes/airlokctl.py panel" >&2
fi
((keys_only)) || exit 0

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

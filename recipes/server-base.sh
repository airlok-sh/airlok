#!/usr/bin/env bash
# База сервера: обновления, Docker, файрвол, nginx, SSH по ключу.
# Повторный запуск безопасен: каждый шаг сначала смотрит, не сделан ли он уже. Его делают
# install.sh и каждое обновление агента, поэтому настройки человека шаги дополняют, а не
# переписывают: свой Docker, daemon.json, выключенный ufw и свой сайт nginx остаются как есть.
#
#   server-base.sh             — настроить сервер
#   server-base.sh --skip-ssh  — всё, кроме SSH (так запускает install.sh)
#   server-base.sh ssh         — только закрыть вход по паролю, если есть ключ
#   server-base.sh confirm-ssh — подтвердить, что вход по ключу работает, и отменить откат
#   server-base.sh ssh-open    — вернуть вход по паролю, который закрыл airlok
#   server-base.sh letsencrypt [EMAIL] — выпускать для сайтов сертификаты Let's Encrypt
#   server-base.sh apt-install ЧТО ПАКЕТ… — поставить пакеты, дождавшись занятого apt
#
# AIRLOK_FIREWALL=off — при первой установке не включать ufw (опция --no-firewall установщика).

source "$(dirname "$0")/lib.sh"

SSH_DROPIN=/etc/ssh/sshd_config.d/00-airlok.conf
SSH_ROLLBACK_UNIT=airlok-ssh-rollback
SSH_PENDING=/var/lib/airlok/ssh-pending
SSH_GUARD_UNIT=airlok-ssh-guard.service
# Агенту нужно окно дольше: человек идёт в терминал по подсказке из дашборда.
SSH_ROLLBACK_SECONDS=${AIRLOK_SSH_ROLLBACK_SECONDS:-180}
[[ $SSH_ROLLBACK_SECONDS =~ ^[1-9][0-9]{1,3}$ ]] || die "AIRLOK_SSH_ROLLBACK_SECONDS — число секунд от 10 до 9999"
F2B_SSHD_CONF=/etc/fail2ban/jail.d/airlok-sshd.conf
AUTH_LOG=/var/log/auth.log
APT_LOG=/var/log/airlok-apt.log
APT_LOCK_WAIT=${AIRLOK_APT_LOCK_WAIT:-600}
# Установка зовёт apt два-три раза подряд: списки пакетов моложе этого заново не скачиваем. Отметку
# ставит и install.sh, когда ставит git, и ежедневное обновление списков самой Ubuntu.
APT_STAMPS=(/var/lib/airlok/apt-lists.stamp /var/lib/apt/periodic/update-success-stamp)
APT_FRESH_MINUTES=10
NGINX_PENDING=/var/lib/airlok/nginx-pending
NGINX_DOWN="nginx не запускается: посмотрите причину (sudo journalctl -u nginx -n 20), исправьте и запустите команду ещё раз"

# Сервер уже готовили раньше: так повторный запуск узнаётся без новых флагов, ведь update.sh
# прежней версии вызывает server-base.sh по-старому.
installed_before() {
	# Одна строка FIREWALL=off — ещё не установка: её человек пишет сам, когда отказывается от ufw.
	[[ -e /etc/nginx/snippets/airlok-security-headers.conf || -e $DASHBOARD_CONF ]] || grep -qsvx 'FIREWALL=off' "$SERVER_CONF"
}

# check_os — та ли система. Эта функция и восемь следующих слово в слово повторены в install.sh: там
# рецептов ещё нет, а отказать надо сразу, до вопроса о токене. Совпадение проверяет тест.
check_os() {
	local id name code=start/os_unsupported
	id=$(. /etc/os-release 2>/dev/null && echo "${ID:-}-${VERSION_ID:-}") || id=""
	case $id in
	ubuntu-22.04 | ubuntu-24.04 | ubuntu-26.04) OS_VERSION=${id#ubuntu-} ;;
	*)
		name=$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-}") || name=""
		[[ $id != ubuntu-* ]] || code=preflight/os_version
		die_as "$code" "Airlok ставится на Ubuntu 22.04, 24.04 и 26.04, а здесь ${name:-другая система}: переустановите сервер с Ubuntu 24.04 в панели хостера (данные на нём сотрутся) или возьмите другой"
		;;
	esac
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
	SERVER_FACTS="Ubuntu ${OS_VERSION}, ${mem} МБ памяти, ${disk} МБ на диске"
}

# port_program СТРОКИ_SS — имя программы, которая заняла порт.
port_program() { sed -n '1s/.*users:(("\([^"]*\)".*/\1/p' <<<"$1"; }

# port_owner СТРОКИ_SS — она же для дашборда: только из короткого списка, чужих имён он не получает.
port_owner() {
	case $(port_program "$1") in
	apache2) echo apache2 ;;
	caddy) echo caddy ;;
	traefik) echo traefik ;;
	docker-proxy) echo docker-proxy ;;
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
	docker-proxy) who="контейнер Docker. Посмотрите какой: sudo docker ps --filter publish=${port}, и, если он не нужен, выключите, чтобы сам не поднялся: sudo docker update --restart no ИМЯ, затем sudo docker stop ИМЯ" ;;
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

# iptables_package — пакет, который возвращает правила человека после перезагрузки. С Ubuntu 24.04 apt удаляет его,
# когда ставит ufw.
iptables_package() {
	local p
	[[ $OS_VERSION != 22.04 ]] || return 1
	for p in iptables-persistent netfilter-persistent; do
		[[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null) == ii* ]] || continue
		echo "$p"
		return 0
	done
	return 1
}

# check_firewall — не пропадут ли правила человека. Что делать с ними, решает он сам.
check_firewall() {
	local kept
	[[ ${AIRLOK_FIREWALL:-} != off ]] && ! grep -qsx 'FIREWALL=off' /etc/airlok/server.env && kept=$(iptables_package) || return 0
	die_as preflight/iptables_rules "ваши правила файрвола хранит ${kept}, а Airlok ставит ufw: вместе они не работают, и после перезагрузки ваши правила пропали бы. Оставить свои правила: выполните sudo mkdir -p /etc/airlok && echo FIREWALL=off | sudo tee -a /etc/airlok/server.env, проверьте, что порты 80 и 443 открыты, и запустите команду ещё раз. Перейти на ufw: сохраните копию /etc/iptables, выполните sudo apt-get remove iptables-persistent netfilter-persistent, перезагрузите сервер и запустите команду ещё раз"
}

preflight() {
	step "Предварительная проверка"
	local disk
	check_os
	# Обновление агента не должно падать оттого, что сервер с тех пор обжили: место кончается,
	# а на 443 встал VPN.
	if [[ $FIRST_RUN == no ]]; then
		disk=$(df -Pm / | awk 'NR==2{print $4}')
		((disk >= 5000)) || note "на диске свободно ${disk} МБ: сборкам и копиям базы может не хватить места"
		ok "Ubuntu ${OS_VERSION}, ${disk} МБ на диске"
		return
	fi
	check_resources
	check_firewall
	{ mkdir -p /var/lib/airlok && touch /var/lib/airlok/setup-started; } 2>/dev/null || true
	ok "$SERVER_FACTS"
}

# apt_install ЧТО ПАКЕТ… — на только что арендованном сервере apt часто занят автообновлениями.
# Проверка не исключает гонку: apt могут занять сразу после неё, а его DPkg::Lock::Timeout на
# блокировку списков пакетов не действует. Поэтому на занятый apt отвечаем новой попыткой.
apt_install() {
	local what=$1 deadline=$((SECONDS + APT_LOCK_WAIT)) busy fresh=0
	shift
	busy="система занята другой установкой уже $((APT_LOCK_WAIT / 60)) мин (часто это автообновления). Ничего не сломалось: подождите несколько минут и запустите команду ещё раз"
	apt_lists_fresh && fresh=1
	while :; do
		python3 "$RECIPES_DIR/osupdates.py" wait-lock "$((deadline - SECONDS))" || [[ $? != 3 ]] || die_as apt_busy "$busy"
		{ { ((fresh)) || apt_update; } && { apt_repair || true; } && apt-get install -y -qq "$@"; } >"$APT_LOG" 2>&1 && return 0
		if ! grep -qE 'Could not get lock|dpkg frontend lock|locked by another process' "$APT_LOG"; then
			# Пакета могло не оказаться в недавних, но уже устаревших списках: один раз — с их обновлением.
			if ((fresh)); then
				fresh=0
				continue
			fi
			tail -20 "$APT_LOG" >&2
			die_as apt_failed "не удалось установить ${what}: $(apt_reason "$(tail -40 "$APT_LOG")"). Полный лог: ${APT_LOG}"
		fi
		((SECONDS < deadline)) || die_as apt_busy "$busy"
		sleep 5
	done
}

apt_update() {
	apt-get update -qq || return
	{ mkdir -p "${APT_STAMPS[0]%/*}" && touch "${APT_STAMPS[0]}"; } 2>/dev/null || true
}

apt_lists_fresh() {
	local f
	for f in "${APT_STAMPS[@]}"; do
		[[ -n $(find "$f" -maxdepth 0 -mmin "-${APT_FRESH_MINUTES}" 2>/dev/null) ]] && return 0
	done
	return 1
}

pkg_installed() { [[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null) == ii* ]]; }
apt_candidate() { [[ $(apt-cache policy "$1" 2>/dev/null) =~ Candidate:\ [^\(] ]]; }

# docker_packages — какие пакеты Docker ставить (DOCKER_PKGS) и что о нём сказать (DOCKER_NOTE).
# Второй Docker рядом с уже стоящим не ставим: docker.io из Ubuntu удалил бы docker-ce и
# containerd.io с download.docker.com.
docker_packages() {
	DOCKER_PKGS=() DOCKER_NOTE=docker
	if pkg_installed docker-ce; then
		DOCKER_NOTE="Docker CE оставлен как был"
		if ! docker compose version >/dev/null 2>&1; then
			apt_candidate docker-compose-plugin || die_as docker_no_compose "у Docker CE нет docker compose, а пакета docker-compose-plugin в источниках apt не нашлось: поставьте его и запустите команду ещё раз"
			DOCKER_PKGS+=(docker-compose-plugin)
		fi
		# Без buildx сборка по Dockerfile идёт старым сборщиком, поэтому его отсутствие не ошибка.
		if ! docker buildx version >/dev/null 2>&1 && apt_candidate docker-buildx-plugin; then
			DOCKER_PKGS+=(docker-buildx-plugin)
		fi
		return
	fi
	# snap смотрим до command -v docker: под sudo /snap/bin есть в PATH, и snap-версию нашло бы как «свой» Docker.
	if [[ -e /snap/bin/docker ]] && ! pkg_installed docker.io; then
		die_as docker_snap "Docker стоит из snap, а Airlok работает с Docker из apt. Второй Docker рядом ставить не будем: перенесите контейнеры и уберите snap-версию (sudo snap remove docker) или возьмите чистый сервер"
	fi
	if pkg_installed docker.io || ! command -v docker >/dev/null; then
		# Рядом с уже стоящим docker.io snap-версия ничего нового не добавляет, и ночное обновление
		# агента на таком сервере останавливать незачем.
		if [[ -e /snap/bin/docker ]]; then
			note "Рядом с Docker из apt стоит Docker из snap: Airlok работает с первым, snap-версию лучше убрать (sudo snap remove docker)"
		fi
		DOCKER_PKGS=(docker.io docker-compose-v2 docker-buildx)
		return
	fi
	docker compose version >/dev/null 2>&1 || die_as docker_no_compose "Docker на сервере поставлен не из пакетов docker.io или docker-ce и без docker compose. Второй Docker рядом ставить не будем: добавьте к нему docker compose или возьмите чистый сервер"
	DOCKER_NOTE="Docker оставлен как был"
}

# needs_ufw — ставить ли ufw. Не ставим, если от него отказались или если на уже настроенном сервере правила с тех
# пор хранит другой пакет: ufw его удалил бы.
needs_ufw() {
	[[ ${AIRLOK_FIREWALL:-} != off && $(conf_value "$SERVER_CONF" FIREWALL) != off ]] && ! iptables_package >/dev/null
}

packages() {
	step "Пакеты и обновления"
	docker_packages
	local pkgs=("${DOCKER_PKGS[@]}" nginx fail2ban unattended-upgrades python3-yaml openssl rsync) p missing=0 names="nginx, fail2ban"
	if needs_ufw; then
		pkgs+=(ufw)
		names="nginx, ufw, fail2ban"
	fi
	for p in "${pkgs[@]}"; do
		pkg_installed "$p" || missing=1
	done
	# Всё уже стоит — apt не трогаем: обновление агента не должно каждый раз скачивать списки пакетов.
	# Новые версии этих пакетов ставят автообновления безопасности и обновление системы из дашборда.
	if ((missing)); then
		apt_install пакеты "${pkgs[@]}"
		ok "${DOCKER_NOTE}, ${names} установлены"
	else
		ok "${DOCKER_NOTE}, ${names} уже установлены"
	fi

	if write_if_changed /etc/apt/apt.conf.d/20auto-upgrades 0644 <<'EOF'; then
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
		ok "автообновления безопасности включены"
	else
		ok "автообновления безопасности уже включены"
	fi
}

swap() {
	step "Swap"
	local mem swap out existed=0
	mem=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
	swap=$(awk '/^SwapTotal:/{print int($2/1024)}' /proc/meminfo)
	if ((swap > 0 || mem >= 4096)); then
		ok "не нужен или уже есть (${swap} МБ)"
		return
	fi
	[[ -e /swapfile ]] && existed=1
	if ! out=$(make_swap 2>&1); then
		((existed)) || rm -f /swapfile
		note "swap не создался (${out##*$'\n'}): так бывает на OpenVZ и LXC. Сервер работает и без него, но если сборкам не хватит памяти, увеличьте её в панели хостера"
		return
	fi
	grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >>/etc/fstab
	ok "создан swap 2 ГБ"
}

make_swap() { fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap -q /swapfile && swapon /swapfile; }

# docker_daemon дописывает в daemon.json ротацию логов и live-restore, только если их не задали
# сами: data-root, зеркала и прочие ключи человека остаются. Битый файл не трогаем.
docker_daemon() {
	step "Docker"
	install_mark step docker
	local conf=/etc/docker/daemon.json backup="" added="" rc=0 containers args=()
	docker_socket
	args+=("--dockerd-flags=$(systemctl show docker.service -p ExecStart --value 2>/dev/null || true)")
	[[ $(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null) == active ]] && args+=(--swarm)
	containers=$(docker ps -aq 2>/dev/null) || containers=unknown
	# Запрет повышать права для всех контейнеров — только на чистом сервере: он закрывает и шаги RUN
	# при сборке по Dockerfile, но сломал бы чужие контейнеры с sudo или setuid. Свои контейнеры
	# Airlok и так запускает с no-new-privileges.
	if [[ $FIRST_RUN == yes && ! -s $conf && -z $containers ]]; then
		args+=(--no-new-privileges)
	fi
	if [[ -e $conf ]]; then
		backup=$(mktemp)
		cp -p "$conf" "$backup"
	fi
	added=$(python3 "$RECIPES_DIR/serverbase.py" daemon-json "$conf" "${args[@]}") || rc=$?
	case $rc in
	0)
		if ! docker_apply; then
			if [[ -n $backup ]]; then cp -p "$backup" "$conf"; else rm -f "$conf"; fi
			rm -f "$backup"
			systemctl reset-failed docker.service docker.socket 2>/dev/null || true
			systemctl restart docker ||
				die_as docker_start "Docker не запускается, и дело не в ${conf} (вернули прежний): посмотрите причину (sudo journalctl -u docker -n 30), исправьте и запустите команду ещё раз"
			die_as docker_start "Docker не запустился с дополненным ${conf}, вернули прежний; подробности: journalctl -u docker"
		fi
		ok "в ${conf} дописано: ${added}; остальные настройки не тронуты"
		;;
	10) ok "настройки демона уже на месте" ;;
	11) note "${conf} не разобрать как JSON — оставили как есть, ротацию логов не добавили" ;;
	*)
		rm -f "$backup"
		die "не удалось дополнить ${conf}"
		;;
	esac
	rm -f "$backup"
	systemctl enable --now docker >/dev/null 2>&1 ||
		die_as docker_start "Docker не запускается: посмотрите причину (sudo journalctl -u docker -n 30), исправьте и запустите команду ещё раз"
}

# docker_socket оживляет сокет, с которым Docker не запустится до перезагрузки: пакет Ubuntu при
# удалении не останавливает docker.socket, и после повторной установки systemd держит его закрытым.
docker_socket() {
	systemctl is-active -q docker && return 0
	systemctl reset-failed docker.service docker.socket 2>/dev/null || true
	systemctl restart docker.socket 2>/dev/null || true
}

# docker_apply — применить новый daemon.json. Перезапуск Docker без live-restore останавливает
# контейнеры, поэтому при запущенных сначала включаем live-restore перечитыванием настроек: оно
# обходится без остановки, и после него контейнеры переживут перезапуск.
docker_apply() {
	if [[ -n $(docker ps -q 2>/dev/null) ]] && ! live_restore_on; then
		systemctl reload docker || return 1
		local tries=10
		while ((tries--)) && ! live_restore_on; do sleep 1; done
		if ! live_restore_on; then
			note "ротация логов заработает после перезапуска Docker (sudo systemctl restart docker): сейчас его не перезапускали, чтобы не остановить контейнеры"
			return 0
		fi
	fi
	systemctl restart docker
}

live_restore_on() { [[ $(docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null) == true ]]; }

# hub_check — предупредить заранее, если Docker Hub с сервера не отвечает: с него публикации берут
# образы сборки, nginx и Postgres. Установку и обновление это не останавливает.
hub_check() {
	local mirrors code
	mirrors=$(docker info --format '{{range .RegistryConfig.Mirrors}}{{.}} {{end}}' 2>/dev/null) || mirrors=""
	if [[ -n ${mirrors// /} ]]; then
		ok "образы Docker Hub — через зеркало ${mirrors% }"
		return 0
	fi
	command -v curl >/dev/null || return 0
	# Без входа реестр отвечает 401 — значит, он доступен. Слои образов Hub отдаёт с Cloudflare по
	# адресам, которые меняются, поэтому их скачивание проверит уже первая публикация.
	code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 https://registry-1.docker.io/v2/ 2>/dev/null) || true
	if [[ $code == 401 ]]; then
		ok "реестр Docker Hub отвечает"
		return 0
	fi
	if [[ $code =~ ^[1-9] ]]; then code="код ${code}"; else code="нет ответа"; fi
	note "внимание: Docker Hub с сервера не отвечает (${code}), публикации могут не скачать образы. ${HUB_MIRROR_ADVICE}"
}

# firewall включает ufw только при первой установке и открывает в нём всё, что уже слушает снаружи:
# VPN и чужие сервисы на сервере должны работать и дальше. Потом во включённый ufw только добавляются
# SSH, 80 и 443, а выключенный человеком больше не включается. FIREWALL в server.env: airlok — ufw
# включён, off — выключен.
firewall() {
	step "Файрвол"
	install_mark step firewall
	local state ports port
	state=$(conf_value "$SERVER_CONF" FIREWALL)
	if [[ $(ufw status 2>/dev/null) == "Status: active"* ]]; then
		ports=$(python3 "$RECIPES_DIR/serverbase.py" firewall-ports)
		for port in $ports; do ufw_run allow "$port"; done
		[[ -n $state ]] || conf_set "$SERVER_CONF" FIREWALL airlok
		ok "ufw включён, открыты ${ports//$'\n'/, }; остальные правила не тронуты"
		note "контейнеры публикуют порты только на 127.0.0.1, поэтому Docker не обходит ufw"
		return
	fi
	if [[ -n $state || $FIRST_RUN == no || ${AIRLOK_FIREWALL:-} == off ]]; then
		conf_set "$SERVER_CONF" FIREWALL off
		if ! command -v ufw >/dev/null; then
			ok "ufw не ставили, ваш файрвол не тронут"
			note "сайтам нужны открытые порты 80 и 443: проверьте, что ваши правила их пропускают"
			return
		fi
		ok "ufw выключен, Airlok его не включает"
		note "включить: сначала разрешите нужные порты (sudo ufw allow ПОРТ/tcp), затем sudo ufw enable"
		return
	fi
	ports=$(python3 "$RECIPES_DIR/serverbase.py" firewall-ports --listening)
	# Разрешаем до включения: иначе ufw enable оборвёт текущее подключение по SSH.
	for port in $ports; do ufw_run allow "$port"; done
	ufw_run default deny incoming
	ufw_run default allow outgoing
	ufw_run --force enable
	conf_set "$SERVER_CONF" FIREWALL airlok
	ok "ufw включён, открыты ${ports//$'\n'/, }; остальное закрыто"
	note "открыть ещё порт: sudo ufw allow ПОРТ/tcp"
	note "контейнеры публикуют порты только на 127.0.0.1, поэтому Docker не обходит ufw"
}

# ufw_run АРГУМЕНТЫ… — без файрвола молча не продолжаем: человек должен решить это сам. Выбор «без ufw»
# он записывает в server.env, потому что опцию --no-firewall нельзя передать через CLI.
ufw_run() {
	local out
	out=$(ufw "$@" 2>&1) && return 0
	die_as ufw_failed "файрвол ufw не настроился (ufw $*: ${out##*$'\n'}), так бывает на OpenVZ и LXC. Возьмите сервер с KVM или продолжите без ufw: выполните echo FIREWALL=off | sudo tee -a ${SERVER_CONF} и запустите команду ещё раз"
}

bruteforce() {
	step "Защита от перебора"
	# fail2ban 0.11 (Ubuntu 22.04) ищет вход по SSH в auth.log, а без rsyslog его нет,
	# и fail2ban не стартует. Тогда пусть читает журнал systemd, как fail2ban 1.x.
	if [[ ! -e $AUTH_LOG && ! -e $F2B_SSHD_CONF ]] && dpkg --compare-versions "$(fail2ban-client --version 2>/dev/null | sed -n 's/^Fail2Ban v//p')" lt 1.0; then
		printf '[sshd]\nbackend = systemd\n' >"$F2B_SSHD_CONF"
		systemctl restart fail2ban >/dev/null 2>&1 || true
	fi
	systemctl enable --now fail2ban >/dev/null 2>&1 || true
	# Неверный jail роняет fail2ban уже после старта службы.
	sleep 2
	if systemctl is-active --quiet fail2ban; then
		ok "fail2ban включён"
	else
		note "fail2ban не запустился, сервер работает без него: journalctl -u fail2ban"
	fi
}

# Файлы nginx, которые правит web. Сайты приложений дописывает nginx-uploads.
nginx_files() {
	printf '/etc/nginx/%s\n' conf.d/00-airlok.conf conf.d/airlok-log.conf conf.d/airlok-no-site.conf conf.d/zz-airlok-sites.conf \
		snippets/airlok-security-headers.conf sites-enabled/default
	compgen -G '/etc/nginx/sites-available/airlok-*.conf' || true
}

nginx_save() {
	local f
	NGINX_SAVED=$(mktemp -d)
	while read -r f; do
		[[ -e $f || -L $f ]] || continue
		mkdir -p "$NGINX_SAVED${f%/*}"
		cp -a "$f" "$NGINX_SAVED$f"
	done < <(nginx_files)
}

nginx_put_back() {
	local f
	while read -r f; do
		rm -f "$f"
		[[ ! -e $NGINX_SAVED$f && ! -L $NGINX_SAVED$f ]] || cp -a "$NGINX_SAVED$f" "$f"
	done < <(nginx_files)
}

nginx_restore() {
	nginx_put_back
	rm -rf "${NGINX_SAVED:?}"
}

# nginx_heal — не наш ли файл мешает nginx: прежние версии ставили server_tokens рядом с такой же строкой человека, а
# default_server человек мог добавить позже нас. Помогло — эти файлы уже не вернутся, нужный web создаст заново.
nginx_heal() {
	local f own
	for own in /etc/nginx/conf.d/00-airlok.conf /etc/nginx/conf.d/airlok-no-site.conf; do
		[[ -e $own ]] || continue
		rm -f "$own"
		NGINX_HEALED+=" $own"
		nginx -t -q 2>/dev/null || continue
		for f in $NGINX_HEALED; do rm -f "$NGINX_SAVED$f"; done
		return 0
	done
	nginx_put_back
	return 1
}

# web не ломает nginx, который работал до неё: если он не принял наши правки, файлы возвращаются как были.
web() {
	step "nginx"
	install_mark step nginx
	local changed=no sound=no default="" tokens=/etc/nginx/conf.d/00-airlok.conf
	nginx_lock
	NGINX_HEALED=""
	nginx_save
	if nginx -t -q 2>/dev/null || nginx_heal; then sound=yes; fi
	# Лечение тоже правка: nginx должен её перечитать.
	[[ $sound == no || -z $NGINX_HEALED ]] || changed=yes
	if [[ -e /etc/nginx/sites-enabled/default ]]; then
		if default_site_pristine; then
			rm -f /etc/nginx/sites-enabled/default
			changed=yes
			default=", стандартная страница убрана"
		else
			note "сайт nginx по умолчанию (/etc/nginx/sites-enabled/default) изменён или отдаёт ваши файлы — оставили его: запросы по IP сервера и к доменам без своего сайта пойдут в него"
		fi
	fi
	ensure_log_format && changed=yes
	write_if_changed /etc/nginx/snippets/airlok-security-headers.conf 0644 <<'EOF' && changed=yes
server_tokens off;
add_header X-Content-Type-Options nosniff always;
add_header X-Frame-Options SAMEORIGIN always;
add_header Referrer-Policy strict-origin-when-cross-origin always;
EOF
	# Обновление агента не должно падать оттого, что человек как раз правит свои настройки.
	if [[ $sound == no && $changed == no ]]; then
		rm -rf "${NGINX_SAVED:?}"
		systemctl enable --now nginx >/dev/null 2>&1 || die_as nginx_config "$NGINX_DOWN"
		nginx_unlock
		note "в настройках nginx ошибка, поэтому их не трогали. Сайты пока работают на прежних, но после перезапуска не откроются: найдите её командой sudo nginx -t и исправьте"
		return
	fi
	# Прошлый запуск записал настройки, но nginx не успел их перечитать.
	[[ -e $NGINX_PENDING ]] && changed=yes
	# Непринятые настройки nginx -T не покажет, а дальше решаем по ним.
	nginx_test "$sound"
	# Вторую server_tokens на уровне http nginx не примет, а в nginx.conf из Ubuntu 26.04 она уже есть.
	# Чужую строку не трогаем: версию тогда прячет сниппет в каждом server.
	if [[ ! -e $tokens ]] && ! nginx -T 2>/dev/null | python3 "$RECIPES_DIR/serverbase.py" nginx-has server_tokens; then
		write_if_changed "$tokens" 0644 <<<"server_tokens off;" || true
		# Из-за одной этой строки установку не останавливаем.
		if nginx -t -q 2>/dev/null; then changed=yes; else rm -f "$tokens"; fi
	fi
	# Сайты, опубликованные раньше, получают запрет ссылок в загрузках без новой публикации.
	local sites="" rc=0
	sites=$(python3 "$RECIPES_DIR/serverbase.py" nginx-uploads) || rc=$?
	case $rc in
	0)
		changed=yes
		ok "загрузки сайтов ${sites} больше не отдаются по ссылкам на чужие файлы"
		;;
	10) ;;
	*) note "запрет ссылок в загрузках заработает после следующей публикации сайтов" ;;
	esac
	nginx_sites && changed=yes
	no_site && changed=yes
	if [[ $changed == yes ]]; then
		nginx_test yes
		rm -rf "${NGINX_SAVED:?}"
		mkdir -p "${NGINX_PENDING%/*}" && touch "$NGINX_PENDING"
		systemctl reload-or-restart nginx >/dev/null 2>&1 || die_as nginx_config "$NGINX_DOWN"
		rm -f "$NGINX_PENDING"
	fi
	rm -rf "${NGINX_SAVED:?}"
	systemctl enable --now nginx >/dev/null 2>&1 || die_as nginx_config "$NGINX_DOWN"
	nginx_unlock
	ok "версия скрыта, общие заголовки безопасности готовы${default}"
}

# nginx_sites — читает ли nginx сайты из sites-enabled. У nginx с nginx.org такой папки нет: заводим её и подключаем
# своим файлом только сайты Airlok, а nginx.conf не трогаем. Файл читается последним, чтобы запросы без своего сайта,
# как и раньше, получал сайт человека. Возвращает 0, если настройки изменились.
nginx_sites() {
	local conf=/etc/nginx/conf.d/zz-airlok-sites.conf dump user changed=1
	nginx_test yes
	dump=$(nginx -T 2>/dev/null)
	if [[ $dump != *"# configuration file /etc/nginx/conf.d/airlok-log.conf:"* ]]; then
		local missing="nginx не читает папку /etc/nginx/conf.d, а в ней общие настройки сайтов Airlok. Добавьте в /etc/nginx/nginx.conf внутри блока http строку include /etc/nginx/conf.d/*.conf;"
		# На сервере, который уже настроен, могут работать одни боты: обновлению агента это не мешает.
		if [[ -e $NGINX_SAVED/etc/nginx/snippets/airlok-security-headers.conf ]]; then
			note "$missing"
			return 1
		fi
		nginx_restore
		die_as nginx_conflict "${missing} и запустите команду ещё раз"
	fi
	# Эту папку тоже заводит пакет Ubuntu, а в ней Let's Encrypt проверяет домен.
	mkdir -p /var/www/html
	# Загрузки приложений открыты группе www-data, а nginx с nginx.org работает под своим пользователем.
	user=$(awk '$1 == "user" { sub(/;.*/, "", $2); print $2; exit }' <<<"$dump")
	if [[ $user == nginx && " $(id -nG nginx 2>/dev/null) " != *" www-data "* ]]; then
		if usermod -aG www-data nginx; then
			changed=0
		else
			note "nginx не сможет отдавать загруженные файлы: добавьте его в группу (sudo usermod -aG www-data nginx) и перезапустите"
		fi
	fi
	if python3 "$RECIPES_DIR/serverbase.py" nginx-has include /etc/nginx/sites-enabled/airlok-app.conf <<<"$dump"; then
		[[ -e $conf ]] || return "$changed"
		rm -f "$conf"
		return 0
	fi
	mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
	write_if_changed "$conf" 0644 <<<"include /etc/nginx/sites-enabled/airlok-*.conf;" || return "$changed"
	ok "сайты Airlok подключены отдельным файлом ${conf}, nginx.conf не тронут"
}

# nginx_test ГОДНЫЕ — принимает ли nginx настройки. Нет — вернуть файлы и остановиться. ГОДНЫЕ=yes — до наших
# правок он их принимал, значит, мешают они.
nginx_test() {
	local out
	out=$(nginx -t -q 2>&1) && return 0
	local re='\[emerg\] ([0-9]+#[0-9]+: )?(.*)'
	[[ $out =~ $re ]] && out=${BASH_REMATCH[2]}
	out=${out%%$'\n'*}
	nginx_restore
	[[ $1 != yes ]] ||
		die_as nginx_conflict "настройки Airlok не сочетаются с вашими настройками nginx (${out}). Мы вернули всё как было, ваших сайтов это не затронуло. Исправьте названное место и запустите команду ещё раз, а если не получится, пришлите эту строку в поддержку: https://app.airlok.ru/support"
	die_as nginx_config "nginx не принимает настройки (${out}): исправьте названный файл, проверьте командой sudo nginx -t и запустите команду ещё раз"
}

# default_site_pristine — сайт по умолчанию такой, каким его поставил пакет nginx, и отдаёт только
# его приветственную страницу: убрать его ничего не сломает.
default_site_pristine() {
	local link=/etc/nginx/sites-enabled/default site=/etc/nginx/sites-available/default www=/var/www/html
	local pkg sum f
	[[ -L $link && $(readlink -f "$link") == "$site" && -f $site ]] || return 1
	pkg=$(dpkg -S "$site" 2>/dev/null) || return 1
	pkg=${pkg%%:*}
	sum=$(dpkg-query -W -f='${Conffiles}\n' "$pkg" 2>/dev/null | awk -v f="$site" '$1 == f {print $2}')
	[[ -n $sum && $(md5sum <"$site" | cut -d' ' -f1) == "$sum" ]] || return 1
	for f in "$www"/* "$www"/.[!.]*; do
		[[ -e $f ]] || continue
		[[ ${f##*/} == index.nginx-debian.html ]] || return 1
	done
}

# letsencrypt [EMAIL] — включить выпуск сертификатов: дальше их выпускает app-deploy.sh
# при выкатке, потому что сертификат привязан к домену приложения.
letsencrypt() {
	local email=${1:-}
	if [[ -n $email ]]; then
		[[ $email =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die "это не похоже на email: ${email}"
		conf_set "$SERVER_CONF" LETSENCRYPT_EMAIL "$email"
	fi
	conf_set "$SERVER_CONF" LETSENCRYPT 1
	install_certbot
	note "сертификат выпускается при публикации; A-запись домена приложения должна указывать на этот сервер"
}

install_certbot() {
	step "Let's Encrypt"
	if ! command -v certbot >/dev/null; then
		apt_install certbot certbot
	fi
	systemctl enable --now certbot.timer >/dev/null 2>&1 || true
	ok "certbot установлен, сертификаты продлеваются сами"
}

# Ключи root и того, кто вызвал sudo: под Ubuntu часто входят не root'ом, а ubuntu. Агент
# называет пользователя сам (AIRLOK_SSH_USER) — тот, кому дашборд кладёт ключи устройств.
authorized_keys_present() {
	local keys=(/root/.ssh/authorized_keys) home user
	for user in "${SUDO_USER:-}" "${AIRLOK_SSH_USER:-}"; do
		[[ -n $user && $user != root ]] || continue
		home=$(getent passwd "$user" | cut -d: -f6)
		[[ -n $home ]] && keys+=("$home/.ssh/authorized_keys")
	done
	local f
	for f in "${keys[@]}"; do
		# Перед ключом бывают опции (from=…, command=…), поэтому тип ищем не только в начале строки.
		[[ -s $f ]] && grep -qE '(^|[[:space:]])(ssh-(ed25519|rsa|dss)|ecdsa-sha2-|sk-)' "$f" && return 0
	done
	return 1
}

# Таймер отката systemd-run живёт в /run и пропадает при перезагрузке. Пока закрытие пароля
# не подтверждено, лежит отметка, и этот юнит при загрузке, ещё до sshd, убирает настройки airlok.
ssh_guard() {
	if write_if_changed "/etc/systemd/system/$SSH_GUARD_UNIT" 0644 <<EOF; then
[Unit]
Description=airlok: вернуть вход по паролю, если его закрытие не подтвердили до перезагрузки
ConditionPathExists=$SSH_PENDING
DefaultDependencies=no
After=local-fs.target
Before=ssh.service ssh.socket

[Service]
Type=oneshot
ExecStart=/bin/rm -f $SSH_DROPIN $SSH_PENDING

[Install]
WantedBy=multi-user.target
EOF
		systemctl daemon-reload || return 1
	fi
	systemctl is-enabled --quiet "$SSH_GUARD_UNIT" 2>/dev/null || systemctl enable --quiet "$SSH_GUARD_UNIT"
}

ssh_hardening() {
	step "SSH"
	if ! authorized_keys_present; then
		note "на сервере нет SSH-ключей (authorized_keys у root${SUDO_USER:+, ${SUDO_USER}}${AIRLOK_SSH_USER:+, ${AIRLOK_SSH_USER}}) — вход по паролю оставлен, иначе доступ к серверу пропадёт"
		return
	fi
	local conf
	conf=$(sshd -T)
	# OpenSSH до 10-й версии (Ubuntu 24.04) печатает prohibit-password старым именем without-password.
	if grep -qx 'passwordauthentication no' <<<"$conf" && grep -qxE 'permitrootlogin (prohibit|without)-password' <<<"$conf"; then
		ok "вход только по ключу уже настроен"
		return
	fi
	ssh_guard || die "не удалось поставить откат SSH на случай перезагрузки, вход по паролю не трогали"
	mkdir -p "${SSH_PENDING%/*}"
	echo $(($(date +%s) + SSH_ROLLBACK_SECONDS)) >"$SSH_PENDING"
	# Имя с 00-: sshd берёт первое найденное значение, а хостер кладёт свои
	# PasswordAuthentication yes в 50-cloud-init.conf и подобные файлы.
	cat >"$SSH_DROPIN" <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
	chmod 644 "$SSH_DROPIN"
	if ! sshd -t; then
		rm -f "$SSH_DROPIN" "$SSH_PENDING"
		die "sshd не принял настройки, вернули как было"
	fi
	systemctl reset-failed "$SSH_ROLLBACK_UNIT" 2>/dev/null || true
	# AccuracySec: без него systemd вправе сдвинуть срабатывание на минуту.
	systemd-run --quiet --unit="$SSH_ROLLBACK_UNIT" --on-active="$SSH_ROLLBACK_SECONDS" \
		--timer-property=AccuracySec=1s \
		/bin/sh -c "rm -f '$SSH_DROPIN' '$SSH_PENDING' && systemctl reload ssh"
	systemctl reload ssh
	ok "вход по паролю выключен, root входит только по ключу"
	# CLI проверяет вход по ключу сам, новым SSH-соединением, а агент ждёт такой вход в журнале sshd.
	if [[ ${AIRLOK_SSH_CONFIRM:-} == cli || ${AIRLOK_SSH_CONFIRM:-} == agent ]]; then
		printf '  вход по ключу проверит и подтвердит airlok; без подтверждения за %d секунд настройки SSH вернутся сами\n' "$SSH_ROLLBACK_SECONDS"
		return
	fi
	printf '\n  %sПроверьте вход по ключу в НОВОМ окне терминала, не закрывая это.%s\n' "$C_B" "$C_0"
	printf '  Если вход работает, выполните: %s confirm-ssh\n' "$0"
	printf '  Если не подтвердить за %d секунд, настройки SSH вернутся сами.\n' "$SSH_ROLLBACK_SECONDS"
}

confirm_ssh() {
	need_root
	if systemctl stop "${SSH_ROLLBACK_UNIT}.timer" 2>/dev/null; then
		rm -f "$SSH_PENDING"
		ok "откат SSH отменён, вход только по ключу закреплён"
	else
		note "таймер отката не найден: либо уже подтверждено, либо настройки уже откатились"
	fi
}

# ssh_open убирает настройки airlok: в силе снова то, что задал хостер. Если и у него вход по
# паролю выключен, сообщаем об этом — чужие настройки sshd не трогаем.
ssh_open() {
	step "SSH"
	systemctl stop "${SSH_ROLLBACK_UNIT}.timer" 2>/dev/null || true
	rm -f "$SSH_PENDING"
	if [[ -e $SSH_DROPIN ]]; then
		rm -f "$SSH_DROPIN"
		sshd -t || die "sshd не принимает свои настройки без файла airlok: проверьте /etc/ssh/sshd_config"
		systemctl reload ssh
	fi
	# Сначала весь вывод, потом grep: grep -q выходит на первом совпадении, sshd получает SIGPIPE, и
	# под pipefail проверка открытого входа проваливалась бы как «закрыт».
	if grep -qxE '(passwordauthentication|kbdinteractiveauthentication) yes' <<<"$(sshd -T)"; then
		ok "вход по паролю открыт"
		return
	fi
	die "вход по паролю выключен в настройках sshd хостера, airlok их не меняет"
}

# command_link — airlokctl: меню и команды для человека на сервере. Чужой файл с таким именем не трогаем.
command_link() {
	ctl_installed && return 0
	if [[ -e $CTL_LINK || -L $CTL_LINK ]]; then
		note "${CTL_LINK} уже занят другой программой: запускайте ${CTL}"
		return 0
	fi
	ln -s "$CTL" "$CTL_LINK"
	ok "настройка сервера одной командой: sudo airlokctl"
}

# close_logs — журналы публикаций, созданные до private_log, читал любой пользователь сервера.
close_logs() {
	[[ -d $APPS_ROOT ]] || return 0
	# Со слэшем: папка приложений бывает ссылкой на другой диск. Публикация рядом убирает старые релизы, и исчезнувший
	# файл не должен обрывать обновление.
	find "$APPS_ROOT/" -mindepth 3 -maxdepth 3 -type f \( -path '*/shared/deploy.log' -o -path '*/releases/*.build.log' \) \
		-exec chmod 600 {} + 2>/dev/null || note "не у всех прежних журналов публикации закрылись права, повторим при следующем обновлении"
}

main() {
	need_root
	watch_exit
	FIRST_RUN=yes
	installed_before && FIRST_RUN=no
	preflight
	command_link
	close_logs
	packages
	swap
	docker_daemon
	hub_check
	firewall
	bruteforce
	web
	# Приложения с данными уже есть: их копии должны делать скрипты этой версии, не дожидаясь публикации.
	if [[ -e /usr/local/sbin/airlok-backup ]]; then
		"$RECIPES_DIR/app-backup.sh" --install || note "команда копий не обновилась: копии делает прежняя"
	fi
	if [[ -e /usr/local/sbin/airlok-deploy-queue ]]; then
		"$RECIPES_DIR/github-deploy.sh" queue-script || note "разбор очереди публикаций не обновился: работает прежний"
	fi
	if [[ ${1:-} == skip-ssh ]]; then
		# Закрытие пароля требует проверки входа в новом окне, поэтому в автоматической
		# установке это отдельный осознанный шаг, а не часть одной команды.
		step "SSH"
		note "не трогали; закрыть вход по паролю: sudo $0 ssh"
		return
	fi
	ssh_hardening
}

case ${1:-} in
confirm-ssh) confirm_ssh ;;
ssh-open)
	need_root
	ssh_open
	;;
ssh)
	need_root
	ssh_hardening
	;;
letsencrypt)
	need_root
	letsencrypt "${2:-}"
	;;
apt-install)
	need_root
	(($# >= 3)) || die "использование: $0 apt-install ЧТО ПАКЕТ…"
	apt_install "$2" "${@:3}"
	;;
--skip-ssh) main skip-ssh ;;
"") main ;;
*) die "неизвестная команда: $1" ;;
esac

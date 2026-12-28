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
# AIRLOK_FIREWALL=off — не ставить и не включать ufw (опция --no-firewall установщика).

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
NGINX_WHY="посмотрите причину (sudo journalctl -u nginx -n 20), исправьте"
# Что ставит на сервер более новая версия агента: эту сервер мог получить, вернувшись с неё (after_newer).
NEWER_CTL=/usr/local/bin/airlokctl
NEWER_RECOVER_UNIT=/etc/systemd/system/airlok-recover@.service
NEWER_UNFINISHED_DIR=/var/lib/airlok/unfinished
NEWER_LOGS_UNIT=/etc/systemd/system/airlok-logs-off
NEWER_LOGS_WINDOW=/var/lib/airlok/approvals/logs.json

# Сервер уже готовили раньше: так повторный запуск узнаётся без новых флагов, ведь update.sh
# прежней версии вызывает server-base.sh по-старому.
installed_before() {
	# Одна строка FIREWALL=off — ещё не установка: её человек пишет сам, когда отказывается от ufw.
	[[ -e /etc/nginx/snippets/airlok-security-headers.conf || -e $DASHBOARD_CONF ]] || grep -qsvx 'FIREWALL=off' "$SERVER_CONF"
}

# iptables_package — пакет, который возвращает правила человека после перезагрузки. С Ubuntu 24.04 apt удаляет его,
# когда ставит ufw.
iptables_package() {
	local p
	[[ $OS_VERSION != 22.04 ]] || return 1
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
	die "ваши правила файрвола хранит ${kept}, а Airlok ставит ufw: вместе они не работают, и после перезагрузки ваши правила пропали бы. Оставить свои правила: выполните sudo mkdir -p /etc/airlok && echo FIREWALL=off | sudo tee -a /etc/airlok/server.env, проверьте, что порты 80 и 443 открыты, и запустите команду ещё раз. Перейти на ufw: сохраните копию /etc/iptables, выполните sudo apt-get remove iptables-persistent netfilter-persistent, перезагрузите сервер и запустите команду ещё раз. Установщик откроет в ufw все порты, которые слушают не только на localhost, поэтому базы и панели заранее привяжите к 127.0.0.1"
}

# docker_ports — порты, которые контейнеры открыли не только на localhost: Docker пускает к ним мимо ufw.
docker_ports() {
	ss -H -tulnp | awk '/"docker(-proxy|d)"/ && $5 !~ /^(127\.|\[::1\])/ { n = split($5, a, ":"); print a[n] "/" $1 }' | sort -un
}

# web_ports_busy — кто, кроме nginx, слушает 80 и 443: строки ss.
web_ports_busy() { ss -H -tlnp '( sport = :80 or sport = :443 )' | grep -v nginx || true; }

# port_busy СТРОКИ_SS — чем занят порт. Контейнер с автозапуском Docker поднял бы снова, поэтому одного docker stop мало.
# Без docker-proxy порт держит сам dockerd, а остановленную задачу Swarm через несколько секунд запускает заново.
port_busy() {
	local port service
	port=$(awk '/"docker(-proxy|d)"/{n=split($4, a, ":"); print a[n]; exit}' <<<"$1")
	if [[ -z $port ]]; then
		echo "порты 80/443 заняты не nginx: $1"
		return
	fi
	service=$(swarm_service "$port")
	if swarm_worker && [[ -n $service || -z $(docker ps -q --filter "publish=$port" 2>/dev/null) ]]; then
		echo "порт ${port} нужен сайтам Airlok, но его занимает служба Docker Swarm${service:+ ${service}}. Остановить её можно только на управляющем сервере Swarm: найдите её там командой sudo docker service ls и, если она не нужна, остановите: sudo docker service scale ${service:-ИМЯ}=0, а если команда ответит ошибкой, удалите службу: sudo docker service rm ${service:-ИМЯ}. Через полминуты, когда порт освободится, запустите команду ещё раз. Если там работает нужный сайт, возьмите для Airlok отдельный сервер"
		return
	fi
	if [[ -n $service ]]; then
		echo "порт ${port} нужен сайтам Airlok, но его занимает служба Docker Swarm ${service}. Если она не нужна, остановите её: sudo docker service scale ${service}=0, а если команда ответит ошибкой, удалите службу: sudo docker service rm ${service}. Через полминуты, когда порт освободится, запустите команду ещё раз. Если там работает нужный сайт, возьмите для Airlok отдельный сервер"
		return
	fi
	echo "порт ${port} нужен сайтам Airlok, но его занимает контейнер Docker. Посмотрите какой: sudo docker ps --filter publish=${port}, и, если он не нужен, выключите, чтобы сам не поднялся: sudo docker update --restart no ИМЯ, затем sudo docker stop ИМЯ. Потом запустите команду ещё раз. Если там работает нужный сайт, возьмите для Airlok отдельный сервер"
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

preflight() {
	step "Предварительная проверка"
	local os mem disk
	os=$(. /etc/os-release && echo "${ID}-${VERSION_ID}")
	# На Debian 13 ставит только более новая версия, а вернувшийся с неё сервер должен обновляться дальше.
	[[ $os == ubuntu-22.04 || $os == ubuntu-24.04 || $os == ubuntu-26.04 || $os == debian-13 && $FIRST_RUN == no ]] || die "рецепт проверен только на Ubuntu 22.04, 24.04 и 26.04, здесь ${os}"
	SERVER_OS=${os%-*} OS_VERSION=${os##*-}
	disk=$(df -Pm / | awk 'NR==2{print $4}')
	# Обновление агента не должно падать оттого, что сервер с тех пор обжили: место кончается,
	# а на 443 встал VPN.
	if [[ $FIRST_RUN == no ]]; then
		((disk >= 5000)) || note "на диске свободно ${disk} МБ: сборкам и копиям базы может не хватить места"
		ok "${SERVER_OS^} ${OS_VERSION}, ${disk} МБ на диске"
		return
	fi
	mem=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
	((mem >= 700)) || die "нужно хотя бы 1 ГБ памяти, здесь ${mem} МБ"
	((disk >= 5000)) || die "нужно хотя бы 5 ГБ свободного места, здесь ${disk} МБ"
	local busy
	busy=$(web_ports_busy)
	[[ -z $busy ]] || die "$(port_busy "$busy")"
	check_firewall
	ok "Ubuntu ${OS_VERSION}, ${mem} МБ памяти, ${disk} МБ на диске"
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
		python3 "$RECIPES_DIR/osupdates.py" wait-lock "$((deadline - SECONDS))" || [[ $? != 3 ]] || die "$busy"
		{ { ((fresh)) || apt_update; } && apt-get install -y -qq "$@"; } >"$APT_LOG" 2>&1 && return 0
		if ! grep -qE 'Could not get lock|Unable to acquire the dpkg frontend lock' "$APT_LOG"; then
			# Пакета могло не оказаться в недавних, но уже устаревших списках: один раз — с их обновлением.
			if ((fresh)); then
				fresh=0
				continue
			fi
			tail -20 "$APT_LOG" >&2
			die "не удалось установить ${what}, полный лог: ${APT_LOG}"
		fi
		((SECONDS < deadline)) || die "$busy"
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

# Установленный пакет, который человек заморозил через apt-mark hold, помечен hi.
pkg_installed() { [[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null) == [hi]i* ]]; }
apt_candidate() { [[ $(apt-cache policy "$1" 2>/dev/null) =~ Candidate:\ [^\(] ]]; }

# docker_packages — какие пакеты Docker ставить (DOCKER_PKGS) и что о нём сказать (DOCKER_NOTE).
# Второй Docker рядом с уже стоящим не ставим: docker.io из Ubuntu удалил бы docker-ce и
# containerd.io с download.docker.com.
docker_packages() {
	DOCKER_PKGS=() DOCKER_NOTE=docker
	if pkg_installed docker-ce; then
		DOCKER_NOTE="Docker CE оставлен как был"
		if ! docker compose version >/dev/null 2>&1; then
			apt_candidate docker-compose-plugin || die "у Docker CE нет docker compose, а пакета docker-compose-plugin в источниках apt не нашлось: поставьте его и запустите команду ещё раз"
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
		die "Docker стоит из snap, а Airlok работает с Docker из apt. Второй Docker рядом ставить не будем: перенесите контейнеры и уберите snap-версию (sudo snap remove docker) или возьмите чистый сервер"
	fi
	if pkg_installed docker.io || ! command -v docker >/dev/null; then
		# Рядом с уже стоящим docker.io snap-версия ничего нового не добавляет, и ночное обновление
		# агента на таком сервере останавливать незачем.
		if [[ -e /snap/bin/docker ]]; then
			note "Рядом с Docker из apt стоит Docker из snap: Airlok работает с первым, snap-версию лучше убрать (sudo snap remove docker)"
		fi
		DOCKER_PKGS=(docker.io docker-compose-v2 docker-buildx)
		[[ $SERVER_OS != debian ]] || DOCKER_PKGS=(docker.io docker-cli docker-compose docker-buildx)
		return
	fi
	docker compose version >/dev/null 2>&1 || die "Docker на сервере поставлен не из пакетов docker.io или docker-ce и без docker compose. Второй Docker рядом ставить не будем: добавьте к нему docker compose или возьмите чистый сервер"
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
	local pkgs=("${DOCKER_PKGS[@]}" nginx fail2ban unattended-upgrades python3-yaml openssl rsync) p absent=() names="nginx, fail2ban"
	if needs_ufw; then
		pkgs+=(ufw)
		names="nginx, ufw, fail2ban"
	fi
	for p in "${pkgs[@]}"; do
		pkg_installed "$p" || absent+=("$p")
	done
	# Всё уже стоит — apt не трогаем: обновление агента не должно каждый раз скачивать списки пакетов.
	# Новые версии этих пакетов ставят автообновления безопасности и обновление системы из дашборда.
	# Просим только недостающие: замороженный через apt-mark hold рядом с ними apt принял бы за попытку его обновить.
	if ((${#absent[@]})); then
		apt_install пакеты "${absent[@]}"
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

make_swap() { fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile; }

# docker_daemon дописывает в daemon.json ротацию логов и live-restore, только если их не задали
# сами: data-root, зеркала и прочие ключи человека остаются. Битый файл не трогаем.
docker_daemon() {
	step "Docker"
	local conf=/etc/docker/daemon.json backup="" added="" rc=0 containers args=()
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
			systemctl restart docker || true
			die "Docker не запустился с дополненным ${conf}, вернули прежний; подробности: journalctl -u docker"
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
	systemctl enable --now docker >/dev/null 2>&1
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
	local state ports port enable theirs containers
	state=$(conf_value "$SERVER_CONF" FIREWALL)
	if [[ $(ufw status 2>/dev/null) == "Status: active"* ]]; then
		ports=$(python3 "$RECIPES_DIR/serverbase.py" firewall-ports)
		for port in $ports; do ufw allow "$port" >/dev/null; done
		[[ -n $state ]] || conf_set "$SERVER_CONF" FIREWALL airlok
		ok "ufw включён, открыты ${ports//$'\n'/, }; остальные правила не тронуты"
		note "контейнеры публикуют порты только на 127.0.0.1, поэтому Docker не обходит ufw"
		return
	fi
	if [[ -n $state || $FIRST_RUN == no || ${AIRLOK_FIREWALL:-} == off ]]; then
		conf_set "$SERVER_CONF" FIREWALL off
		# Порт SSH — первым и настоящий: включённый ufw закрывает всё, что не разрешили до него. Остальные порты только
		# называем: базу, которую закрывают правила человека, готовая команда открыла бы всему интернету.
		ports=$(python3 "$RECIPES_DIR/serverbase.py" firewall-ports)
		enable=$(sed 's/.*/sudo ufw allow & \&\&/' <<<"$ports" | tr '\n' ' ')"sudo ufw enable"
		containers=$(docker_ports | grep -vxF "$ports" || true)
		theirs=$(python3 "$RECIPES_DIR/serverbase.py" firewall-ports --listening | grep -vxF "${ports}"$'\n'"${containers:-нет}" | paste -sd ' ' || true)
		[[ -z $theirs ]] || theirs=". Остальное ufw закроет, а сейчас слушают ещё ${theirs// /, }: те, что нужны снаружи, откройте до включения (sudo ufw allow ПОРТ)"
		[[ -z $containers ]] || theirs+=". Порты контейнеров (${containers//$'\n'/, }) ufw не закрывает: если снаружи они не нужны, привяжите их к 127.0.0.1"
		if ! command -v ufw >/dev/null; then
			ok "ufw на сервере нет, Airlok его не ставит"
			note "сайтам нужны открытые порты 80 и 443: если у вас другой файрвол, проверьте, что он их пропускает"
			# Совет поставить ufw удалил бы пакет, который хранит правила человека.
			iptables_package >/dev/null || note "если файрвола нет совсем, включите ufw: sudo apt-get install -y ufw && ${enable}${theirs}"
			return
		fi
		ok "ufw выключен, Airlok его не включает"
		note "включить: ${enable}${theirs}"
		return
	fi
	ports=$(python3 "$RECIPES_DIR/serverbase.py" firewall-ports --listening)
	# Разрешаем до включения: иначе ufw enable оборвёт текущее подключение по SSH.
	for port in $ports; do ufw allow "$port" >/dev/null; done
	ufw default deny incoming >/dev/null
	ufw default allow outgoing >/dev/null
	ufw --force enable >/dev/null
	conf_set "$SERVER_CONF" FIREWALL airlok
	ok "ufw включён, открыты ${ports//$'\n'/, }; остальное закрыто"
	note "открыть ещё порт: sudo ufw allow ПОРТ/tcp"
	note "контейнеры публикуют порты только на 127.0.0.1, поэтому Docker не обходит ufw"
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
	printf '/etc/nginx/%s\n' conf.d/00-airlok.conf conf.d/airlok-log.conf conf.d/zz-airlok-sites.conf \
		snippets/airlok-security-headers.conf sites-enabled/default
	compgen -G '/etc/nginx/sites-available/airlok-*.conf' || true
}

# nginx_save — запомнить файлы. Отсюда и до nginx_keep их возвращает любой выход, в том числе по сигналу: иначе
# повторный запуск принял бы недоделанное за настройки человека. Без своего перехвата bash не дождался бы запущенной
# команды, и она правила бы файлы уже после возврата.
nginx_save() {
	local f
	NGINX_SAVED=$(mktemp -d)
	while read -r f; do
		[[ -e $f || -L $f ]] || continue
		mkdir -p "$NGINX_SAVED${f%/*}"
		cp -a "$f" "$NGINX_SAVED$f"
	done < <(nginx_files)
	trap nginx_restore EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 141' PIPE
	trap 'exit 143' TERM
}

# nginx_keep сначала снимает перехваты: сигнал посреди удаления копии вызвал бы возврат по пустой копии, и он стёр бы
# сайты как «появившиеся».
nginx_keep() {
	trap - EXIT HUP INT PIPE TERM
	rm -rf "${NGINX_SAVED:?}"
}

# nginx_restore трогает только изменившееся и подменяет файл целиком: оборвись она, сайт не останется без файла.
nginx_restore() {
	trap '' HUP INT PIPE TERM
	local f saved tmp lost=no
	while read -r f; do
		saved=$NGINX_SAVED$f tmp=${f%/*}/.airlok-restore
		if [[ ! -e $saved && ! -L $saved ]]; then
			rm -f "$f"
		elif ! same_file "$saved" "$f"; then
			rm -f "$tmp"
			{ cp -a "$saved" "$tmp" && mv -f "$tmp" "$f"; } || lost=yes
		fi
	done < <(nginx_files)
	if [[ $lost == yes ]]; then
		echo "не удалось вернуть прежние файлы nginx, их копия: ${NGINX_SAVED}/etc/nginx" >&2
		trap - EXIT HUP INT PIPE TERM
		return
	fi
	nginx_keep
}

same_file() {
	if [[ -L $1 || -L $2 ]]; then
		[[ -L $1 && -L $2 && $(readlink "$1") == "$(readlink "$2")" ]]
	else
		cmp -s "$1" "$2"
	fi
}

# nginx_before — сервер настраивали и раньше: обновление агента из-за nginx не останавливаем, на сервере могут
# работать одни боты.
nginx_before() { [[ -e $NGINX_SAVED/etc/nginx/snippets/airlok-security-headers.conf ]]; }

# nginx_up — запустить nginx, если он не работает. По коду enable --now не судим: в Ubuntu 24.04 он нулевой и тогда,
# когда служба не поднялась.
nginx_up() {
	systemctl enable --now nginx >/dev/null 2>&1 || true
	systemctl is-active --quiet nginx
}

# nginx_heal — не наша ли строка мешает nginx: прежние версии ставили server_tokens рядом с такой же
# строкой человека. Помогло — файл уже не вернётся.
nginx_heal() {
	local own=/etc/nginx/conf.d/00-airlok.conf
	[[ -e $own ]] || return 1
	rm -f "$own"
	if nginx -t -q 2>/dev/null; then
		rm -f "$NGINX_SAVED$own"
		return 0
	fi
	cp -a "$NGINX_SAVED$own" "$own"
	return 1
}

# web не ломает nginx, который работал до неё: если он не принял наши правки, файлы возвращаются как были.
web() {
	step "nginx"
	local changed=no sound=no default="" tokens=/etc/nginx/conf.d/00-airlok.conf
	nginx_lock
	nginx_save
	if nginx -t -q 2>/dev/null; then
		sound=yes
	elif nginx_heal; then
		sound=yes changed=yes
	fi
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
	if [[ $sound == no ]] && nginx_before && ! nginx -t -q 2>/dev/null; then
		nginx_restore
		if nginx_up; then
			note "в настройках nginx ошибка, поэтому их не трогали. Сайты пока работают на прежних, но после перезапуска не откроются: найдите её командой sudo nginx -t и исправьте"
		else
			note "в настройках nginx ошибка, поэтому их не трогали. nginx не работает, и сайты не открываются: найдите ошибку командой sudo nginx -t, исправьте и запустите его: sudo systemctl start nginx"
		fi
		nginx_unlock
		return
	fi
	# Непринятые настройки nginx -T не покажет, а дальше решаем по ним.
	[[ $changed == no ]] || nginx_test "$sound"
	# Вторую server_tokens на уровне http nginx не примет, а в nginx.conf из Ubuntu 26.04 она уже есть.
	# Чужую строку не трогаем: версию тогда прячет сниппет в каждом server. Сам nginx.conf не правим:
	# изменённый пакетный конфиг останавливает автообновления nginx.
	if [[ ! -e $tokens ]] && ! nginx -T 2>/dev/null | python3 "$RECIPES_DIR/serverbase.py" nginx-has server_tokens; then
		write_if_changed "$tokens" 0644 <<<"server_tokens off;" || true
		# Из-за одной этой строки установку не останавливаем.
		if nginx -t -q 2>/dev/null; then changed=yes; else rm -f "$tokens"; fi
	fi
	# Сайты, опубликованные раньше, получают запрет ссылок в загрузках без новой публикации.
	# Вывод — в файл: команды внутри $(…) bash при сигнале не ждёт, и она правила бы сайты уже после возврата файлов.
	local rc=0
	python3 "$RECIPES_DIR/serverbase.py" nginx-uploads >"$NGINX_SAVED/uploads" || rc=$?
	case $rc in
	0)
		changed=yes
		ok "загрузки сайтов $(<"$NGINX_SAVED/uploads") больше не отдаются по ссылкам на чужие файлы"
		;;
	10) ;;
	*) note "запрет ссылок в загрузках заработает после следующей публикации сайтов" ;;
	esac
	nginx_sites && changed=yes
	[[ $changed == no ]] || nginx_test yes
	if { [[ $changed == yes ]] && ! systemctl reload-or-restart nginx >/dev/null 2>&1; } || ! nginx_up; then
		nginx_before || die "nginx не запускается: ${NGINX_WHY} и запустите команду ещё раз"
		nginx_keep
		nginx_unlock
		note "nginx не запустился или не перечитал настройки, сайты могут не открываться: ${NGINX_WHY} и выполните sudo systemctl restart nginx"
		return
	fi
	nginx_keep
	nginx_unlock
	ok "версия скрыта, общие заголовки безопасности готовы${default}"
}

# nginx_sites — читает ли nginx сайты из sites-enabled. У nginx с nginx.org такой папки нет: заводим её и подключаем
# своим файлом только сайты Airlok, а nginx.conf не трогаем. Файл читается последним, чтобы запросы без своего сайта,
# как и раньше, получал сайт человека. Возвращает 0, если настройки изменились.
nginx_sites() {
	local conf=/etc/nginx/conf.d/zz-airlok-sites.conf helper=$RECIPES_DIR/serverbase.py dump user changed=1
	dump=$(nginx -T 2>/dev/null) || nginx_test yes
	if ! python3 "$helper" nginx-reads /etc/nginx/conf.d/airlok-log.conf <<<"$dump"; then
		local missing="nginx не читает папку /etc/nginx/conf.d, а в ней общие настройки сайтов Airlok. Добавьте в /etc/nginx/nginx.conf внутри блока http строку include /etc/nginx/conf.d/*.conf;"
		if nginx_before; then
			note "$missing"
			return 1
		fi
		die "${missing} и запустите команду ещё раз"
	fi
	# Эту папку тоже заводит пакет Ubuntu, а в ней Let's Encrypt проверяет домен. По одной: родительскую install -d из
	# Ubuntu 26.04 создал бы по umask.
	local dir
	for dir in /var/www /var/www/html; do [[ -d $dir ]] || install -d -m 755 "$dir"; done
	# Нужны публикации, даже если папку в nginx.conf подключил сам человек.
	mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
	# Загрузки приложений открыты группе www-data, а nginx с nginx.org работает под своим пользователем.
	user=$(awk '$1 == "user" { sub(/;.*/, "", $2); print $2; exit }' <<<"$dump")
	if [[ $user == nginx && " $(id -nG nginx 2>/dev/null) " != *" www-data "* ]]; then
		if usermod -aG www-data nginx; then
			changed=0
		else
			note "nginx не сможет отдавать загруженные файлы: добавьте его в группу (sudo usermod -aG www-data nginx) и перезапустите"
		fi
	fi
	# Подключил ли папку сам человек: наш файл прочёл бы те же сайты раньше его сайта. Без нашего файла это видно по
	# опубликованным сайтам, а если их ещё нет или он уже стоит — по строкам include. С цифры имя приложения не
	# начинается: строка одного сайта за всю папку не сойдёт.
	if { [[ ! -e $conf ]] && python3 "$helper" nginx-reads /etc/nginx/sites-enabled/airlok-*.conf <<<"$dump"; } ||
		python3 "$helper" nginx-includes /etc/nginx/sites-{enabled,available}/airlok-0.conf <<<"$dump"; then
		[[ -e $conf ]] || return "$changed"
		rm -f "$conf"
		return 0
	fi
	if [[ ! -e $conf ]]; then
		nginx_old_sites || return "$changed"
		local late
		late=$(python3 "$helper" nginx-late "$conf" <<<"$dump")
		[[ -z $late ]] ||
			note "запросы по IP сервера и по доменам без своего сайта будет получать сайт Airlok: ваши сайты в ${late} nginx читает позже. Чтобы их получал ваш сайт, добавьте в его строку listen слово default_server"
	fi
	write_if_changed "$conf" 0644 <<<"include /etc/nginx/sites-enabled/airlok-*.conf;" || return "$changed"
	# В папке могли остаться сайты, которые nginx до сих пор не читал, в том числе негодные.
	if nginx_before && ! nginx -t -q 2>/dev/null; then
		rm -f "$conf"
		note "сайты Airlok не подключены: nginx не принял один из файлов /etc/nginx/sites-enabled/airlok-*.conf. Уберите лишний и обновите агента ещё раз"
		return "$changed"
	fi
	ok "сайты Airlok подключены отдельным файлом ${conf}, nginx.conf не тронут"
}

# nginx_old_sites — можно ли подключить сайты Airlok, которые nginx до сих пор не читал: человек мог за это время
# устроиться без них. Берёт dump и helper из nginx_sites.
nginx_old_sites() {
	compgen -G '/etc/nginx/sites-enabled/airlok-*.conf' >/dev/null || return 0
	# Занятый порт nginx -t ошибкой не считает, а при следующем запуске nginx не поднялся бы вовсе, вместе с сайтами
	# человека.
	local busy site domain other
	busy=$(web_ports_busy)
	if [[ -n $busy ]]; then
		note "сайты Airlok не подключены к nginx: порт 80 или 443 занимает другая программа (${busy%%$'\n'*}). Освободите его и обновите агента ещё раз"
		return 1
	fi
	while IFS=$'\t' read -r site domain other; do
		rm -f "$site"
		note "домен ${domain} обслуживает ваш сайт nginx ${other}, поэтому сайт Airlok на нём не подключён. Чтобы открывалось приложение, отключите свой сайт и выполните: sudo ln -s /etc/nginx/sites-available/${site##*/} ${site} && sudo systemctl reload nginx"
	done < <(python3 "$helper" nginx-taken /etc/nginx/sites-enabled/airlok-*.conf <<<"$dump")
}

# nginx_test ГОДНЫЕ — принимает ли nginx настройки. Нет — остановиться, файлы вернёт nginx_restore. ГОДНЫЕ=yes — до
# наших правок он их принимал, значит, мешают они.
nginx_test() {
	local out
	out=$(nginx -t -q 2>&1) && return 0
	local re='\[emerg\] ([0-9]+#[0-9]+: )?(.*)'
	[[ $out =~ $re ]] && out=${BASH_REMATCH[2]}
	out=${out%%$'\n'*}
	[[ $1 != yes ]] ||
		die "настройки Airlok не сочетаются с вашими настройками nginx (${out}). Мы вернули всё как было, ваших сайтов это не затронуло. Исправьте названное место и запустите команду ещё раз, а если не получится, пришлите эту строку в поддержку: https://app.airlok.ru/support"
	die "nginx не принимает настройки (${out}): исправьте названный файл, проверьте командой sudo nginx -t и запустите команду ещё раз"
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

# after_newer — прибрать за более новой версией агента, с которой сервер вернули на эту. Где её не было, ничего не делает.
after_newer() {
	local file
	if dead_link "$BACKUP_COMMAND"; then
		# Запись сквозь ссылку положила бы файл в клон, и следующее обновление на нём бы споткнулось.
		rm -f "$BACKUP_COMMAND"
		backup_command
		ok "ночные копии снова делает эта версия"
	fi
	if dead_link "$NEWER_CTL"; then
		rm -f "$NEWER_CTL"
		ok "команды airlokctl в этой версии нет, ссылка убрана: сервер настраивают скрипты из ${RECIPES_DIR}"
	fi
	for file in "$NEWER_UNFINISHED_DIR"/*; do
		[[ ! ${file##*/} =~ ^[a-z][a-z0-9-]{1,30}$ ]] || unfinished_data "$file"
	done
	if [[ -e $NEWER_RECOVER_UNIT ]]; then
		systemctl disable --quiet airlok-recover@_all.service || true
		systemctl stop 'airlok-recover@*.service' || true
		rm -f "$NEWER_RECOVER_UNIT"
		systemctl daemon-reload
		systemctl reset-failed 'airlok-recover@*.service' 2>/dev/null || true
		ok "служба airlok-recover убрана: в этой версии её нет"
	fi
	[[ ! -e $NEWER_LOGS_UNIT.timer ]] || close_newer_logs
	newer_apps
	lost_rules
}

# newer_apps — приложения из compose.yml целиком: они работают дальше, но о том, что копий больше нет, иначе никто бы не узнал.
newer_apps() {
	local dir names=""
	for dir in "$APPS_ROOT"/*/; do
		dir=${dir%/}
		[[ ! -f $dir/compose.yml ]] || ! newer_parts "${dir##*/}" || names+=", ${dir##*/}"
	done
	[[ -n $names ]] || return 0
	note "внимание: приложения из compose.yml (${names#, }) работают дальше, но эта версия агента так не умеет. До следующего обновления их не опубликовать и не перезапустить из дашборда, о сбое отдельной службы он не узнает, а новых копий их данных не будет"
}

# close_newer_logs — человек мог открыть дашборду логи на час, а закрывает их программа, которой в этой версии нет. Здесь служба
# логов о строгом режиме не знает: оставшись включённой, она после перезагрузки отправляла бы вывод всех приложений.
close_newer_logs() {
	if strict_mode; then
		if systemctl disable --quiet --now airlok-logs.service; then
			ok "строгий режим: вывод приложений в дашборд не уходит"
		else
			note "строгий режим: служба логов не выключилась, и вывод приложений может уходить в дашборд. Выключите её: sudo systemctl disable --now airlok-logs"
			return
		fi
	fi
	systemctl disable --quiet --now airlok-logs-off.timer || true
	rm -f "$NEWER_LOGS_UNIT.timer" "$NEWER_LOGS_UNIT.service" "$NEWER_LOGS_WINDOW"
	systemctl daemon-reload
	systemctl reset-failed airlok-logs-off.service 2>/dev/null || true
}

# dead_link ПУТЬ — ссылка на рецепт, которого в этой версии нет.
dead_link() { [[ $(readlink "$1") == "$RECIPES_DIR/"* && ! -e $1 ]]; }

# unfinished_data ФАЙЛ — копия или восстановление приложения оборвались, а закончить их умеет только более новая
# версия. Её запись откладываем: вернувшись, та версия поменяла бы местами папки, в которые приложение уже пишет.
unfinished_data() {
	local app=${1##*/} phase next prev
	exec 8>"/run/airlok-deploy-${app}.lock"
	if ! flock -w 300 8; then
		note "${app}: с данными приложения кто-то работает уже 5 минут. Когда закончит, запустите ещё раз: sudo ${RECIPES_DIR}/server-base.sh --skip-ssh"
		return
	fi
	phase=$(conf_value "$1" phase)
	if [[ -e $1 ]] && newer_parts "$app"; then
		unfinished_parts "$1" "$app" "$phase"
	elif [[ -e $1 ]]; then
		# До копии и восстановления приложение само могло ждать конца публикации.
		next=$(conf_value "$1" next) prev=$(conf_value "$1" prev)
		mv "$1" "$1.left"
		[[ $phase != publish && $next != publish ]] || publish_undone "$app" "$prev"
		case $phase in
		publish) ;;
		unpacking) note "${app}: восстановление прервалось до замены данных, они прежние. Запустите его ещё раз" ;;
		paused) note "${app}: копия прервалась, приложение могло остаться на паузе. Снять её: sudo docker compose -f ${APPS_ROOT}/${app}/compose.yml unpause" ;;
		replacing) note "${app}: восстановление прервалось посреди замены, база и папки могли остаться от разных копий, а приложение — остановленным. Восстановите копию ещё раз; прежние папки могли остаться в ${APPS_ROOT}/${app}/shared/.restore" ;;
		replaced) note "${app}: данные уже восстановлены из копии, но приложение могло остаться остановленным. Запустить: sudo ${RECIPES_DIR}/app-restart.sh ${app}" ;;
		*) note "${app}: данные целы, но приложение могло остаться остановленным. Запустить: sudo ${RECIPES_DIR}/app-restart.sh ${app}" ;;
		esac
		[[ $next != start || $phase == replac* ]] || note "${app}: приложение могло остаться остановленным и до этого. Запустить: sudo ${RECIPES_DIR}/app-restart.sh ${app}"
	fi
	exec 8>&-
}

# publish_undone ИМЯ ПРЕЖНИЙ_РЕЛИЗ — публикация оборвалась на смене версии. compose.yml и app.env уже от новой, current — ещё от прежней:
# перезапуск поднял бы непроверенную версию, а следующая публикация приняла бы её настройки за рабочие.
publish_undone() {
	local dir=$APPS_ROOT/$1 start="Запустить: sudo ${RECIPES_DIR}/app-restart.sh $1" from to
	if [[ -z $2 ]]; then
		note "$1: первая публикация прервалась. Опубликуйте приложение ещё раз"
		return
	fi
	if [[ $(readlink -f "$dir/current") != "$2" || ! -s $dir/shared/compose.prev.yml ]]; then
		note "$1: публикация прервалась, приложение могло остаться остановленным. ${start}"
		return
	fi
	for from in compose.prev.yml app.prev.env static.prev.conf; do
		to=$dir/shared/${from/.prev/}
		[[ $from != compose.prev.yml ]] || to=$dir/compose.yml
		if [[ -s $dir/shared/$from ]] && ! { cp -p "$dir/shared/$from" "$to.new" && mv -f "$to.new" "$to"; }; then
			note "$1: публикация прервалась, а настройки прежней версии не вернулись на место. Проверьте, есть ли место на диске, и скопируйте их сами: sudo cp ${dir}/shared/${from} ${to}"
			return
		fi
	done
	note "$1: публикация прервалась, настройки прежней версии вернули на место, но приложение могло остаться остановленным. ${start}"
}

# unfinished_parts ФАЙЛ ИМЯ ФАЗА — эта версия приложение из compose.yml не трогает, поэтому запись остаётся: вернувшись, более новая
# закончит сама.
unfinished_parts() {
	local compose="sudo docker compose -f ${APPS_ROOT}/$2/compose.yml" ids
	case $3 in
	unpacking) note "$2: восстановление прервалось до замены данных, они прежние" ;;
	paused)
		ids=$(conf_value "$1" stopped)
		note "$2: копия прервалась, службы могли остаться на паузе. Снять её: ${compose} unpause${ids:+, запустить остановленные: sudo docker start ${ids}}"
		;;
	replacing) note "$2: восстановление прервалось посреди замены, у служб могут быть данные от разных копий. Не запускайте их: замену закончит или отменит следующее обновление агента" ;;
	*) note "$2: прервалась публикация, перезапуск или восстановление, часть служб могла не запуститься. Посмотреть: ${compose} ps -a, запустить одну: ${compose} start СЛУЖБА" ;;
	esac
}

# lost_rules — более новая версия хранит в политике ещё и ответы по действиям, эта читает только режим и репозитории.
# Называем то, что из-за этого снова можно; остальное из запрещённого строгий режим и здесь не выполняет.
lost_rules() {
	if ! strict_mode; then
		# Новая версия при непонятной записи запрещает дашборду всё, а эта считает режим обычным.
		[[ ! -e $POLICY_CONF || $(grep -v '^[[:space:]]*#' "$POLICY_CONF" | grep AIRLOK_MODE) == AIRLOK_MODE=normal ]] ||
			note "внимание: режим в ${POLICY_CONF} записан непонятно, и эта версия считает его обычным: дашборду можно всё. Включить строгий: sudo ${RECIPES_DIR}/strict.py enable"
		return 0
	fi
	local profile rule answer lost="" bound
	profile=$(conf_value "$POLICY_CONF" PROFILE)
	for rule in "deploy публиковать разрешённые репозитории" "domain менять домены приложений" \
		"restart перезапускать приложения" "remove удалять приложения без данных"; do
		case $profile/${rule%% *} in
		custom/*) answer=$(conf_value "$POLICY_CONF" "ACTION_${rule%% *}") ;;
		confirm/domain | confirm/remove) answer=ask ;;
		*) answer=allow ;;
		esac
		[[ $answer == allow ]] || lost+="${lost:+, }${rule#* }"
	done
	if [[ -n $lost ]]; then
		note "строгий режим: ваши правила для дашборда эта версия не читает, и он снова может без вопросов: ${lost}"
		note "сами правила остались в ${POLICY_CONF}; strict.py этой версии их сотрёт, поэтому перед ним сохраните файл"
	fi
	# Из какого репозитория приложение, помнит тоже только новая версия. Подменить код есть чем, если здесь разрешён хотя бы один
	# репозиторий (правило с веткой эта версия не понимает и отклоняет), а всего их больше одного.
	bound=$(cat "$APPS_ROOT"/*/shared/git.repo 2>/dev/null) || true
	[[ -n $profile$bound ]] && grep -q '^ALLOW_REPO=[^#]*$' "$POLICY_CONF" || return 0
	if (($({ sed -n 's/^ALLOW_REPO=\([^#]*\).*/\1/p' "$POLICY_CONF"; echo "$bound"; } | sort -u | grep -c .) > 1)); then
		note "строгий режим: эта версия не проверяет, из какого репозитория приложение. Дашборд снова может опубликовать код одного разрешённого репозитория под именем приложения из другого, и тот получит его базу, файлы и переменные"
	fi
}

main() {
	need_root
	FIRST_RUN=yes
	installed_before && FIRST_RUN=no
	preflight
	after_newer
	packages
	swap
	docker_daemon
	hub_check
	firewall
	bruteforce
	web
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

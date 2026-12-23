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
# Что ставит на сервер более новая версия агента: эту сервер мог получить, вернувшись с неё (after_newer).
NEWER_CTL=/usr/local/bin/airlokctl
NEWER_RECOVER_UNIT=/etc/systemd/system/airlok-recover@.service
NEWER_UNFINISHED_DIR=/var/lib/airlok/unfinished
NEWER_LOGS_UNIT=/etc/systemd/system/airlok-logs-off
NEWER_LOGS_WINDOW=/var/lib/airlok/approvals/logs.json

# Сервер уже готовили раньше: так повторный запуск узнаётся без новых флагов, ведь update.sh
# прежней версии вызывает server-base.sh по-старому.
installed_before() {
	[[ -e /etc/nginx/snippets/airlok-security-headers.conf || -e $DASHBOARD_CONF || -e $SERVER_CONF ]]
}

preflight() {
	step "Предварительная проверка"
	local os mem disk
	os=$(. /etc/os-release && echo "${ID}-${VERSION_ID}")
	[[ $os == ubuntu-22.04 || $os == ubuntu-24.04 || $os == ubuntu-26.04 ]] || die "рецепт проверен только на Ubuntu 22.04, 24.04 и 26.04, здесь ${os}"
	disk=$(df -Pm / | awk 'NR==2{print $4}')
	# Обновление агента не должно падать оттого, что сервер с тех пор обжили: место кончается,
	# а на 443 встал VPN.
	if [[ $FIRST_RUN == no ]]; then
		((disk >= 5000)) || note "на диске свободно ${disk} МБ: сборкам и копиям базы может не хватить места"
		ok "Ubuntu ${os#ubuntu-}, ${disk} МБ на диске"
		return
	fi
	mem=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
	((mem >= 700)) || die "нужно хотя бы 1 ГБ памяти, здесь ${mem} МБ"
	((disk >= 5000)) || die "нужно хотя бы 5 ГБ свободного места, здесь ${disk} МБ"
	local busy
	busy=$(ss -H -tlnp '( sport = :80 or sport = :443 )' | grep -v nginx || true)
	[[ -z $busy ]] || die "порты 80/443 заняты не nginx: ${busy}"
	ok "Ubuntu ${os#ubuntu-}, ${mem} МБ памяти, ${disk} МБ на диске"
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
		return
	fi
	docker compose version >/dev/null 2>&1 || die "Docker на сервере поставлен не из пакетов docker.io или docker-ce и без docker compose. Второй Docker рядом ставить не будем: добавьте к нему docker compose или возьмите чистый сервер"
	DOCKER_NOTE="Docker оставлен как был"
}

packages() {
	step "Пакеты и обновления"
	docker_packages
	local pkgs=("${DOCKER_PKGS[@]}" nginx ufw fail2ban unattended-upgrades python3-yaml openssl rsync) p missing=0
	for p in "${pkgs[@]}"; do
		pkg_installed "$p" || missing=1
	done
	# Всё уже стоит — apt не трогаем: обновление агента не должно каждый раз скачивать списки пакетов.
	# Новые версии этих пакетов ставят автообновления безопасности и обновление системы из дашборда.
	if ((missing)); then
		apt_install пакеты "${pkgs[@]}"
		ok "${DOCKER_NOTE}, nginx, ufw, fail2ban установлены"
	else
		ok "${DOCKER_NOTE}, nginx, ufw, fail2ban уже установлены"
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
	local mem swap
	mem=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
	swap=$(awk '/^SwapTotal:/{print int($2/1024)}' /proc/meminfo)
	if ((swap > 0 || mem >= 4096)); then
		ok "не нужен или уже есть (${swap} МБ)"
		return
	fi
	fallocate -l 2G /swapfile
	chmod 600 /swapfile
	mkswap -q /swapfile
	swapon /swapfile
	grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >>/etc/fstab
	ok "создан swap 2 ГБ"
}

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
	local state ports port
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
		ok "ufw выключен, Airlok его не включает"
		note "включить: сначала разрешите нужные порты (sudo ufw allow ПОРТ/tcp), затем sudo ufw enable"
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

web() {
	step "nginx"
	local changed=no
	nginx_lock
	# В nginx.conf из Ubuntu 26.04 уже стоит server_tokens build, и вторую такую директиву
	# на уровне http nginx не примет. Сам nginx.conf не правим: изменённый пакетный конфиг
	# останавливает автообновления nginx. Версию тогда прячет сниппет в каждом server.
	if grep -qE '^[[:space:]]*server_tokens[[:space:]]' /etc/nginx/nginx.conf; then
		if [[ -e /etc/nginx/conf.d/00-airlok.conf ]]; then
			rm -f /etc/nginx/conf.d/00-airlok.conf
			changed=yes
		fi
	else
		write_if_changed /etc/nginx/conf.d/00-airlok.conf 0644 <<'EOF' && changed=yes
server_tokens off;
EOF
	fi
	ensure_log_format && changed=yes
	write_if_changed /etc/nginx/snippets/airlok-security-headers.conf 0644 <<'EOF' && changed=yes
server_tokens off;
add_header X-Content-Type-Options nosniff always;
add_header X-Frame-Options SAMEORIGIN always;
add_header Referrer-Policy strict-origin-when-cross-origin always;
EOF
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
	local default=""
	if [[ -e /etc/nginx/sites-enabled/default ]]; then
		if default_site_pristine; then
			rm -f /etc/nginx/sites-enabled/default
			changed=yes
			default=", стандартная страница убрана"
		else
			note "сайт nginx по умолчанию (/etc/nginx/sites-enabled/default) изменён или отдаёт ваши файлы — оставили его: запросы по IP сервера и к доменам без своего сайта пойдут в него"
		fi
	fi
	if [[ $changed == yes ]]; then
		nginx -t -q
		systemctl reload nginx
	fi
	systemctl enable --now nginx >/dev/null 2>&1
	nginx_unlock
	ok "версия скрыта, общие заголовки безопасности готовы${default}"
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
	lost_rules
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
	local app=${1##*/} phase
	exec 8>"/run/airlok-deploy-${app}.lock"
	if ! flock -w 300 8; then
		note "${app}: с данными приложения кто-то работает уже 5 минут. Когда закончит, запустите ещё раз: sudo ${RECIPES_DIR}/server-base.sh --skip-ssh"
		return
	fi
	phase=$(conf_value "$1" phase)
	if [[ -e $1 ]]; then
		mv "$1" "$1.left"
		case $phase in
		unpacking) note "${app}: восстановление прервалось до замены данных, они прежние. Запустите его ещё раз" ;;
		paused) note "${app}: копия прервалась, приложение могло остаться на паузе. Снять её: sudo docker compose -f ${APPS_ROOT}/${app}/compose.yml unpause" ;;
		replacing) note "${app}: восстановление прервалось посреди замены, база и папки могли остаться от разных копий, а приложение — остановленным. Восстановите копию ещё раз; прежние папки могли остаться в ${APPS_ROOT}/${app}/shared/.restore" ;;
		*) note "${app}: данные целы, но приложение могло остаться остановленным. Запустить: sudo ${RECIPES_DIR}/app-restart.sh ${app}" ;;
		esac
	fi
	exec 8>&-
}

# lost_rules — более новая версия хранит в политике ещё и ответы по действиям, эта читает только режим и репозитории.
# Называем то, что из-за этого снова можно; остальное из запрещённого строгий режим и здесь не выполняет.
lost_rules() {
	strict_mode || return 0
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

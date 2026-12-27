#!/usr/bin/env bash
# Убирает приложение с сервера: останавливает его контейнеры, снимает сайт nginx, выключает
# задачи по расписанию и бэкапы, удаляет код и кэш сборки. Данные остаются: том базы ИМЯ_pgdata и
# /srv/apps/ИМЯ/shared с бэкапами, загрузками и секретами — выкатка под тем же именем их подхватит.
#
#   app-remove.sh ИМЯ [--with-data]
#
# --with-data удаляет и данные, без возврата. Сбор логов останавливается сам: контейнеров
# больше нет, а дашборд перестаёт называть приложение. Приложения на сервере нет — не ошибка:
# агент повторяет команду, если не дождался ответа дашборда.

source "$(dirname "$0")/lib.sh"

DOMAIN_RE='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$'

compose() { docker compose -f "$APP_DIR/compose.yml" --project-directory "$APP_DIR" "$@" </dev/null; }

# stop_jobs — таймеры задач по расписанию и бэкапа: без приложения они только падали бы.
stop_jobs() {
	rm -f "$APP_DIR/shared/cron.json"
	python3 "$RECIPES_DIR/cron.py" sync "$NAME" >/dev/null || die "задачи по расписанию не выключились — причина выше"
	# Таймер выключен, но задача, запущенная им раньше, ещё может идти.
	systemctl stop "airlok-cron@${NAME}_*.service" >/dev/null 2>&1 || true
	systemctl disable --now "airlok-backup@${NAME}.timer" >/dev/null 2>&1 || true
	ok "задачи по расписанию и бэкапы выключены"
}

# last_backup — свежий дамп перед остановкой: забрать данные из файла проще, чем из тома.
last_backup() {
	if newer_parts "$NAME"; then
		note "копии данных перед удалением нет: снимать её у приложения из compose.yml умеет только более новая версия агента"
		return
	fi
	[[ -f $APP_DIR/compose.yml && -n $(compose ps -q --status running db 2>/dev/null) ]] || return 0
	if /usr/local/sbin/airlok-backup "$NAME"; then
		ok "свежий дамп базы в ${APP_DIR}/shared/backups"
	else
		note "дамп базы не снялся, том ${NAME}_pgdata остаётся как есть"
	fi
}

# newer_volumes — тома с данными, о которых помнит только более новая версия агента: служб из compose.yml проекта и подключённые самому
# приложению. Последние записаны в compose.yml внешними, и compose down --volumes их не удаляет.
newer_volumes() {
	local shared=$APP_DIR/shared name
	while read -r name; do
		! docker volume inspect "$name" >/dev/null 2>&1 || echo "$name"
	done < <({
		[[ ! -f $shared/parts.json ]] || python3 -I -c 'import json, sys
for name in json.load(open(sys.argv[1], encoding="utf-8"))["volumes"]: print(f"{sys.argv[2]}_{name}")' "$shared/parts.json" "$NAME" || true
		cat "$shared/volumes.new" "$shared/app.volumes" 2>/dev/null || true
		grep -oP '"Name": ?"\K[^"]+' "$shared/app.mounts" 2>/dev/null || true
		sed -n '/^    external: true$/{n;s/^    name: //p}' "$APP_DIR/compose.yml" 2>/dev/null || true
	} | awk 'NF && !seen[$0]++')
}

# drop_newer_volumes — свой том узнаём по метке проекта или по безымянности: к приложению мог быть подключён и том другой программы.
drop_newer_volumes() {
	local name label
	for name in "${NEWER_VOLUMES[@]}"; do
		label=$(docker volume inspect -f '{{index .Labels "com.docker.compose.project"}}' "$name" 2>/dev/null) || continue
		if [[ $label != "$NAME" && ! $name =~ ^[0-9a-f]{64}$ ]]; then
			note "том Docker ${name} был подключён к приложению, но завёл его не Airlok: он остаётся на сервере"
		elif ! docker volume rm "$name" >/dev/null; then
			note "внимание: том Docker ${name} с данными приложения остался на сервере. Удалить самому: sudo docker volume rm ${name}"
		fi
	done
}

# stop_containers — только свои контейнеры и том базы: в проекте compose с тем же именем могут быть
# контейнеры, которые человек поднял сам (foreign_containers в lib.sh). Тогда compose down не зовём — он
# остановил бы и их, а сеть и том проекта общие с ними.
stop_containers() {
	local down=(down) ids=() foreign
	((WITH_DATA)) && down+=(--volumes)
	mapfile -t NEWER_VOLUMES < <(newer_volumes)
	foreign=$(foreign_containers "$NAME" "$APP_DIR" | awk -F'\t' '{printf "%s%s", sep, $2; sep = ", "}') || die "Docker не ответил, какие контейнеры есть у приложения — причина выше"
	if [[ -n $foreign ]]; then
		note "контейнеры ${foreign} из проекта Docker Compose ${NAME} запущены не Airlok — их не трогаем"
	elif [[ -f $APP_DIR/compose.yml ]]; then
		compose "${down[@]}" || die "контейнеры приложения не остановились — причина выше"
	fi
	# Разовые контейнеры задач и остатки прошлой попытки compose.yml уже не знает.
	mapfile -t ids < <(own_containers "$NAME" "$APP_DIR")
	((${#ids[@]} == 0)) || docker rm -f "${ids[@]}" >/dev/null || die "не удалось удалить контейнеры приложения"
	[[ -n $foreign ]] || docker network rm "${NAME}_default" >/dev/null 2>&1 || true
	# Образы, собранные по Dockerfile проекта: без приложения они только занимают диск.
	mapfile -t ids < <(docker images -q "airlok-${NAME}" | sort -u)
	((${#ids[@]} == 0)) || docker image rm -f "${ids[@]}" >/dev/null 2>&1 || true
	# Том ИМЯ_pgdata наш, только если Airlok заводил приложению базу (shared/db.env): app-deploy.sh
	# не публикует приложение с базой поверх чужого тома.
	if ((WITH_DATA)); then
		if [[ -n $foreign ]]; then
			note "данные в Docker (${NEWER_VOLUMES[*]:-том ${NAME}_pgdata}) оставлены: проект ${NAME} использует и другой Docker Compose"
		else
			if [[ -s $APP_DIR/shared/db.env ]] && docker volume inspect "${NAME}_pgdata" >/dev/null 2>&1; then
				docker volume rm "${NAME}_pgdata" >/dev/null || die "не удалось удалить том базы"
			fi
			drop_newer_volumes
		fi
	fi
	ok "контейнеры остановлены и удалены"
}

remove_site() {
	local enabled=/etc/nginx/sites-enabled/airlok-${NAME}.conf available=/etc/nginx/sites-available/airlok-${NAME}.conf conf domain=""
	nginx_lock
	for conf in "$enabled" "$available"; do
		[[ -f $conf ]] && domain=$(awk '$1=="server_name"{gsub(";", "", $2); print $2; exit}' "$conf") && break
	done
	if [[ -e $enabled || -L $enabled || -e $available ]]; then
		rm -f "$enabled" "$available" "/etc/nginx/snippets/airlok-speed.${NAME}.conf" "/var/log/nginx/airlok-${NAME}.speed.log"
		nginx -t -q || die "nginx не принял конфиг без сайта ${NAME}: сайт снят с диска, но nginx его ещё отдаёт — исправьте ошибку из nginx -t и перезагрузите nginx"
		systemctl reload nginx
		ok "сайт ${domain:-$NAME} снят"
	fi
	rm -f "/etc/ssl/airlok/${NAME}.crt" "/etc/ssl/airlok/${NAME}.key"
	if [[ $domain =~ $DOMAIN_RE && -e /etc/letsencrypt/renewal/${domain}.conf ]] && command -v certbot >/dev/null; then
		# Домен мог перейти другому приложению или сайту человека вместе с сертификатом: без него nginx при следующем
		# запуске не поднял бы ни одного сайта.
		local dump
		if ! dump=$(nginx -T 2>/dev/null) || [[ $dump == *"/etc/letsencrypt/live/${domain}/"* ]]; then
			note "сертификат Let's Encrypt для ${domain} оставлен: им пользуется другой сайт nginx"
		elif certbot delete --cert-name "$domain" --non-interactive >/dev/null 2>&1; then
			ok "сертификат Let's Encrypt для ${domain} удалён"
		else
			note "сертификат Let's Encrypt для ${domain} не удалился: certbot будет пытаться его продлить"
		fi
	fi
	nginx_unlock
	# Журналы — после reload: до него nginx писал бы в них дальше. По ним metrics.py находит приложения
	# сервера, и убранное снова появилось бы в дашборде. Ротированные копии — туда же.
	rm -f "/var/log/nginx/airlok-${NAME}.access.log"* "/var/log/nginx/airlok-${NAME}.visits.log"* \
		"/var/log/nginx/airlok-${NAME}.speed.log"*
}

# remove_git_cache — копия репозитория, из которого публиковалось приложение (её записал app-deploy.sh в
# shared/git.slug). Остаётся, если из того же репозитория публикуется другое приложение или он настроен
# на сервере руками (ключ или webhook в /etc/airlok/github). Приложения, опубликованные до этой отметки,
# своего репозитория не помнят — их копию не трогаем.
remove_git_cache() {
	local slug other
	slug=$(cat "$APP_DIR/shared/git.slug" 2>/dev/null) || return 0
	[[ $slug =~ ^[A-Za-z0-9_][A-Za-z0-9_.~-]*$ && $slug != *..* ]] || return 0
	for other in "$APPS_ROOT"/*/shared/git.slug; do
		[[ $other == "$APP_DIR/shared/git.slug" || ! -f $other ]] && continue
		[[ $(cat "$other" 2>/dev/null) == "$slug" ]] && return 0
	done
	[[ -e /etc/airlok/github/$slug ]] && return 0
	if [[ -d /var/lib/airlok/git/${slug}.git ]]; then
		rm -rf --one-file-system "/var/lib/airlok/git/${slug}.git"
		ok "копия репозитория ${slug//__//} удалена"
	fi
}

remove_files() {
	if ! ((WITH_DATA)); then
		rm -rf --one-file-system "$APP_DIR/compose.yml" "$APP_DIR/current" "$APP_DIR/releases"
		return
	fi
	local unit dir
	for dir in "$APP_DIR/shared/uploads" "$APP_DIR/shared/data"; do
		unit=$(systemd-escape --path --suffix=mount "$dir")
		if [[ -e /etc/systemd/system/$unit ]]; then
			systemctl disable --now "$unit" >/dev/null 2>&1 || true
			rm -f "/etc/systemd/system/$unit"
			systemctl daemon-reload
		fi
		findmnt -n "$dir" >/dev/null && die "папка ${dir} не отмонтировалась"
	done
	rm -rf --one-file-system "$APP_DIR"
	# Пользователя оставляем, пока целы загрузки: его uid система отдала бы следующему
	# приложению вместе с чужими файлами.
	if id "app-${NAME}" >/dev/null 2>&1; then
		userdel "app-${NAME}" || note "пользователь app-${NAME} не удалился"
	fi
	ok "код, база, постоянная папка, бэкапы, загрузки и секреты удалены"
}

main() {
	need_root
	NAME=${1:-}
	WITH_DATA=0
	[[ $NAME =~ ^[a-z][a-z0-9-]{1,30}$ ]] || die "некорректное имя приложения: ${NAME}"
	case ${2:-} in
	"") ;;
	--with-data) WITH_DATA=1 ;;
	*) die "использование: $0 ИМЯ [--with-data]" ;;
	esac
	APP_DIR=$APPS_ROOT/$NAME

	exec 8>"/run/airlok-deploy-${NAME}.lock"
	flock -w 60 8 || die "у ${NAME} идёт публикация: уберите приложение после неё"

	# Журнал остаётся только у приложений из compose.yml (after_newer в server-base.sh).
	local kept="" journal=/var/lib/airlok/unfinished/$NAME
	if ! ((WITH_DATA)) && [[ $(conf_value "$journal" phase) == replacing ]]; then
		die "восстановление данных ${NAME} прервалось посреди замены, и закончить его может только более новая версия агента: уберите приложение после следующего обновления или вместе с данными"
	fi
	step "Убираем ${NAME} с сервера"
	stop_jobs
	((WITH_DATA)) || last_backup
	stop_containers
	remove_site
	remove_git_cache
	remove_files
	rm -f "$journal" "/var/lib/airlok/health/${NAME}" "$JOBS_DIR/airlok-publish-${NAME}".* "$JOBS_DIR/airlok-restart-${NAME}".*
	# Кэш сборки — не данные: без приложения он только занимает диск.
	rm -rf --one-file-system "/var/lib/airlok/cache/${NAME}" "/var/lib/airlok/cache/${NAME}.used" "/var/lib/airlok/cache/${NAME}.deps" \
		"/var/lib/airlok/cache/${NAME}.modules" "/var/lib/airlok/cache/${NAME}.modules.key" "/var/lib/airlok/cache/${NAME}.modules.tmp" \
		"/var/lib/airlok/images/app-${NAME}.pull" "/var/lib/airlok/images/app-${NAME}.pull.failed"

	# Замок держим мы сами, а следующей публикации под этим именем файл создастся заново.
	rm -f "/run/airlok-deploy-${NAME}.lock"

	if ((WITH_DATA)); then
		printf '\n%sГотово:%s приложение %s убрано с сервера вместе с данными\n' "$C_B" "$C_0" "$NAME"
		return
	fi
	docker volume inspect "${NAME}_pgdata" >/dev/null 2>&1 && kept="том базы ${NAME}_pgdata и "
	((${#NEWER_VOLUMES[@]} == 0)) || kept+="тома Docker ${NEWER_VOLUMES[*]} и "
	if [[ -d $APP_DIR/shared ]]; then
		kept+="${APP_DIR}/shared"
	else
		kept=${kept% и }
	fi
	printf '\n%sГотово:%s приложение %s убрано с сервера%s\n' "$C_B" "$C_0" "$NAME" "${kept:+, данные остались: ${kept}}"
}

main "$@"

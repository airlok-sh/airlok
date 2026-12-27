#!/usr/bin/env bash
# Убирает приложение с сервера: останавливает его контейнеры, снимает сайт nginx, выключает
# задачи по расписанию и бэкапы, удаляет код и кэш сборки. Данные остаются: том базы ИМЯ_pgdata и
# /srv/apps/ИМЯ/shared с бэкапами, загрузками и секретами — выкатка под тем же именем их подхватит.
#
#   app-remove.sh ИМЯ [--with-data]
#
# У приложения из compose данные — в томах его служб, ИМЯ_ТОМ: их помнит shared/parts.json.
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
	# Замок у нас, поэтому ночная копия, если и запущена, только ждёт его.
	systemctl stop "airlok-backup@${NAME}.service" >/dev/null 2>&1 || true
	ok "задачи по расписанию и бэкапы выключены"
}

# last_backup — свежий дамп перед остановкой: забрать данные из файла проще, чем из тома.
last_backup() {
	if [[ -f $APP_DIR/shared/parts.json ]]; then
		note "данные служб остаются на диске, в томах Docker"
		return
	fi
	[[ -f $APP_DIR/compose.yml && -n $(compose ps -q --status running db 2>/dev/null) ]] || return 0
	if "$RECIPES_DIR/app-backup.sh" "$NAME"; then
		ok "свежий дамп базы в ${APP_DIR}/shared/backups"
	else
		note "дамп базы не снялся, том ${NAME}_pgdata остаётся как есть"
	fi
}

# stop_containers — только свои контейнеры и том базы: в проекте compose с тем же именем могут быть
# контейнеры, которые человек поднял сам (foreign_containers в lib.sh). Тогда compose down не зовём — он
# остановил бы и их, а сеть и том проекта общие с ними.
stop_containers() {
	local down=(down) ids=() foreign tag kept
	((WITH_DATA)) && down+=(--volumes)
	remember_mounts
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
	# Образы, собранные по Dockerfile проекта: без приложения они только занимают диск. По имени, а не по номеру: у соседа,
	# собранного из того же кода, номер бывает тем же.
	while IFS= read -r tag; do
		docker image rm "airlok-${NAME}:$tag" >/dev/null 2>&1 || true
	done < <(docker images --format '{{.Tag}}' "airlok-${NAME}" 2>/dev/null)
	docker rm -fv "airlok-probe-$NAME" >/dev/null 2>&1 || true
	drop_pulled all
	# Папки зависимостей — не данные: следующая публикация возьмёт их из образа заново.
	while IFS= read -r tag; do
		docker volume rm "$tag" >/dev/null 2>&1 || true
	done < <(docker volume ls -q --filter "label=com.docker.compose.project=$NAME" --filter label=airlok.fresh)
	((!WITH_DATA)) || [[ -n $foreign || (! -f $APP_DIR/shared/parts.json && ! -f $APP_DIR/shared/volumes.new) ]] || drop_volumes
	((!WITH_DATA)) || drop_moved
	# Том ИМЯ_pgdata наш, только если Airlok заводил приложению базу (shared/db.env): app-deploy.sh
	# не публикует приложение с базой поверх чужого тома.
	if ((WITH_DATA)); then
		if [[ -n $foreign ]]; then
			kept=$(part_volumes | paste -sd ' ' -)
			note "данные в Docker (${kept:-том ${NAME}_pgdata}) оставлены: проект ${NAME} использует и другой Docker Compose"
		elif [[ -s $APP_DIR/shared/db.env ]] && docker volume inspect "${NAME}_pgdata" >/dev/null 2>&1; then
			docker volume rm "${NAME}_pgdata" >/dev/null || die "не удалось удалить том базы"
		fi
	fi
	ok "контейнеры остановлены и удалены"
}

# remember_mounts — где приложение хранило данные: публикация под тем же именем подключит те же тома (data_plan в app-deploy.sh), а удаление с
# данными уберёт и их (MOVED). Без контейнера имя безымянного тома уже не узнать, поэтому записанное раньше бережём.
remember_mounts() {
	local ids mounts=[] file=$APP_DIR/shared/app.mounts
	MOVED=""
	[[ -d $APP_DIR/shared && ! -f $APP_DIR/shared/parts.json ]] || return 0
	ids=$(app_ids -a --filter label=com.docker.compose.oneoff=False) || die "Docker не ответил, где приложение хранит данные"
	if [[ -n $ids ]]; then
		mounts=$(docker inspect -f '{{json .Mounts}}' "${ids%%$'\n'*}") || die "Docker не ответил, где приложение хранит данные"
	fi
	if [[ -z $ids && ! -s $file ]] || folder_stale "$mounts"; then
		mounts=$(python3 "$RECIPES_DIR/runset.py" mounts "$APP_DIR/compose.yml" "$file") || die "не прочитать, где приложение хранит данные"
	fi
	# Приложение уже пишет в постоянную папку — главная она, даже если публикацию с ней оборвали.
	[[ $mounts != *"\"Source\":\"$APP_DIR/shared/data\""* ]] || rm -f "$APP_DIR/shared/data.from"
	MOVED=$(python3 "$RECIPES_DIR/runset.py" names "$file" "$mounts") || die "не прочитать, где приложение хранит данные"
	if ! { python3 "$RECIPES_DIR/runset.py" remember "$file" "$mounts" >/dev/null && printf '%s\n' "$MOVED" >>"$APP_DIR/shared/app.volumes"; }; then
		((WITH_DATA)) || die "не записать, в каких томах данные приложения"
		# Убирают и ради места на диске: список держим в памяти.
		note "внимание: список томов приложения не записался. Если удаление оборвётся, уберите их сами: docker volume rm ${MOVED//$'\n'/ }"
	fi
}

# part_volumes — тома служб приложения из compose, которые есть на сервере. В volumes.new — те, что завела оборванная публикация.
part_volumes() {
	local name shared=$APP_DIR/shared
	while IFS= read -r name; do
		[[ $name != "${NAME}_"* ]] || ! docker volume inspect "$name" >/dev/null 2>&1 || echo "$name"
	done < <({
		[[ ! -f $shared/parts.json ]] || python3 "$RECIPES_DIR/parts.py" get "$shared/parts.json" volumes | sed "s/^/${NAME}_/"
		[[ ! -f $shared/volumes.new ]] || cat "$shared/volumes.new"
	} | sort -u)
}

# drop_moved — тома, куда приложение писало само, и те, что завели вместо постоянной папки (data_keep в app-deploy.sh). Удаляем только свои: безымянные и
# с меткой приложения. Человек мог подключить к нему и том другой программы.
drop_moved() {
	local name label users
	while IFS= read -r name; do
		label=$(docker volume inspect -f '{{index .Labels "com.docker.compose.project"}}' "$name" 2>/dev/null) || continue
		if [[ $label != "$NAME" && ! $name =~ ^[0-9a-f]{64}$ ]]; then
			note "том Docker ${name} был подключён к приложению, но завёл его не Airlok: он остаётся на сервере"
		elif ! docker volume rm "$name" >/dev/null; then
			users=$(docker ps -a --filter "volume=$name" --format '{{.Names}}' | paste -sd ' ' -) || users=""
			note "внимание: том Docker ${name} с данными приложения остался на сервере${users:+, его держит контейнер ${users}}. Удалить самому: docker volume rm ${name}"
		fi
	done < <({ printf '%s\n' "$MOVED"; cat "$APP_DIR/shared/app.volumes" 2>/dev/null; } | awk 'NF && !seen[$0]++')
}

# data_left — где на сервере остались данные приложения: тома Docker и папка shared.
data_left() {
	local name names=()
	if [[ -f $APP_DIR/shared/parts.json ]]; then
		mapfile -t names < <(part_volumes)
	else
		mapfile -t names < <(! docker volume inspect "${NAME}_pgdata" >/dev/null 2>&1 || echo "${NAME}_pgdata"; own_mounts)
	fi
	name=${names[*]:+тома Docker ${names[*]}}
	[[ ! -d $APP_DIR/shared ]] || name+="${name:+ и }$APP_DIR/shared"
	echo "$name"
}

# drop_volumes — compose down удаляет только тома из последнего compose.yml, а его могло уже не быть, если приложение убирали раньше.
drop_volumes() {
	local names=()
	mapfile -t names < <(part_volumes)
	((${#names[@]} == 0)) || docker volume rm "${names[@]}" >/dev/null || die "не удалось удалить тома приложения — причина выше"
}

# remove_slice — группа процессов приложения из compose с его пределом памяти.
remove_slice() {
	local name=airlokapps-${NAME//-/_}.slice
	[[ -e /etc/systemd/system/$name ]] || return 0
	systemctl stop "$name" >/dev/null 2>&1 || true
	rm -f "/etc/systemd/system/$name"
	systemctl daemon-reload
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
	local unit dir
	if ! ((WITH_DATA)); then
		# Оборванная публикация уже запускала свои службы, и данные в её томах настоящие: раз обещали их оставить, они больше не «новые».
		# Том, которого нет и в parts.json, она только завела: его уберёт следующая.
		if [[ -f $APP_DIR/shared/parts.json && -f $APP_DIR/shared/volumes.new ]]; then
			grep -vxF -f <(python3 "$RECIPES_DIR/parts.py" get "$APP_DIR/shared/parts.json" volumes | sed "s/^/${NAME}_/") "$APP_DIR/shared/volumes.new" |
				write_if_changed "$APP_DIR/shared/volumes.new" 0600 || true
			[[ -s $APP_DIR/shared/volumes.new ]] || rm -f "$APP_DIR/shared/volumes.new"
		fi
		for dir in compose.yml current releases; do app_rm "$APP_DIR/$dir"; done
		return
	fi
	for dir in "$APP_DIR/shared/uploads" "$APP_DIR/shared/data"; do
		unit=$(systemd-escape --path --suffix=mount "$dir")
		if [[ -e /etc/systemd/system/$unit ]]; then
			systemctl disable --now "$unit" >/dev/null 2>&1 || true
			rm -f "/etc/systemd/system/$unit"
			systemctl daemon-reload
		fi
		findmnt -n "$dir" >/dev/null && die "папка ${dir} не отмонтировалась"
	done
	app_rm "$APP_DIR"
	rm -rf --one-file-system "/var/lib/airlok/move/${NAME:?}"
	unfinished_done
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

	app_lock "$NAME" remove 60 300 || die "$(app_lock_reason "$NAME"): уберите приложение после этого"
	# Без compose.yml уже не узнать, загрузилась ли база: остались бы база из копии и прежняя папка.
	if ! ((WITH_DATA)) && [[ $(unfinished phase) == replac* ]]; then
		die "восстановление данных ${NAME} оборвалось, и закончить его пока не выходит — причина выше. Исправьте её и повторите или уберите приложение вместе с данными"
	fi

	local kept=""
	step "Убираем ${NAME} с сервера"
	# Данные остаются — домены тоже остаются за приложением: иначе дашборд убрал бы его и отдал домен другому. До
	# остановки: отказ не должен застать сайт уже без контейнеров.
	((WITH_DATA)) || hold_domains "$NAME"
	stop_jobs
	((WITH_DATA)) || last_backup
	# Иначе служба возврата запустила бы убранное приложение снова.
	((WITH_DATA)) || unfinished_done
	stop_containers
	remove_slice
	remove_site
	remove_git_cache
	remove_files
	rm -f "/var/lib/airlok/health/${NAME}" "$COPIES_DIR/$NAME" "$COPIES_SENDING/$NAME" "$JOBS_DIR/airlok-publish-${NAME}".* "$JOBS_DIR/airlok-restart-${NAME}".*
	# Кэш сборки — не данные: без приложения он только занимает диск.
	rm -rf --one-file-system "/var/lib/airlok/cache/${NAME}" "/var/lib/airlok/cache/${NAME}.used" "/var/lib/airlok/cache/${NAME}.deps" \
		"/var/lib/airlok/cache/${NAME}.modules" "/var/lib/airlok/cache/${NAME}.modules.key" "/var/lib/airlok/cache/${NAME}.modules.tmp" \
		"/var/lib/airlok/images/app-${NAME}".*

	# Замок держим мы сами, а следующей публикации под этим именем файл создастся заново.
	rm -f "/run/airlok-deploy-${NAME}.lock" "/run/airlok-deploy-${NAME}.owner"

	if ((WITH_DATA)); then
		python3 "$RECIPES_DIR/strict.py" drop-domains "$NAME" || note "домены приложения остались записаны за ним"
		printf '\n%sГотово:%s приложение %s убрано с сервера вместе с данными\n' "$C_B" "$C_0" "$NAME"
		return
	fi
	kept=$(data_left)
	printf '\n%sГотово:%s приложение %s убрано с сервера%s\n' "$C_B" "$C_0" "$NAME" "${kept:+, данные остались: ${kept}}"
}

main "$@"

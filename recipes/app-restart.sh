#!/usr/bin/env bash
# Перезапуск выкаченного приложения без сборки: та же версия, контейнер создаётся заново и
# перечитывает переменные окружения.
#
#   app-restart.sh ИМЯ [СЛУЖБА]
#
# СЛУЖБА — только одна служба приложения из compose; переменные при этом остаются прежними.
# Агент передаёт в AIRLOK_PANEL_ENV расшифрованные переменные из дашборда: ими заменяется
# shared/panel.env, как при выкатке. Переменные, встроенные в код при сборке, так не меняются.

source "$(dirname "$0")/lib.sh"
source "$RECIPES_DIR/parts.sh"

# crashing — контейнер приложения остановился, перезапускается или уже перезапускался.
crashing() {
	local running restarting restarts
	read -r running restarting restarts < <(docker inspect -f '{{.State.Running}} {{.State.Restarting}} {{.RestartCount}}' \
		"$(compose ps -aq app)" 2>/dev/null)
	[[ $running != true || $restarting == true || ${restarts:-0} -gt 0 ]]
}

compose() { docker compose -f "$APP_DIR/compose.yml" --project-directory "$APP_DIR" "$@" </dev/null; }

# wait_started ждёт ответа сайта до 2 минут, у фонового приложения — что контейнер не упал
# в первые секунды. Как после выкатки.
wait_started() {
	local port=$1 path=$2 i code
	if [[ -z $port ]]; then
		sleep 10
		! crashing
		return
	fi
	for ((i = 0; i < 60; i++)); do
		code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${port}${path:-/}" || true)
		health_ok "$code" "$path" && return 0
		((i >= 10 && i % 5 == 0)) && crashing && return 1
		sleep 2
	done
	return 1
}

# restart_finished КОД — итог для агента, если тот перезапустился, пока шёл перезапуск приложения.
restart_finished() {
	rm -rf "${WORK:-/nonexistent}"
	if (($1 == 0)); then
		job_outcome "$RESTART_UNIT" success
	else
		job_outcome "$RESTART_UNIT" failed "${DIE_MSG:-}"
	fi
}

main() {
	need_root
	local name=${1:-} part=${2:-} port="" path release where waited why docker
	[[ $name =~ ^[a-z][a-z0-9-]{1,30}$ ]] || die "некорректное имя приложения: ${name}"
	[[ -z $part || $part =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$ ]] || die "некорректное имя службы: ${part}"
	# shellcheck disable=SC2034 # NAME читает lib.sh
	APP_DIR=$APPS_ROOT/$name NAME=$name
	[[ -f $APP_DIR/compose.yml && -L $APP_DIR/current ]] || die "приложение ${name} на этом сервере ещё не публиковали"
	[[ -z $part ]] || has_parts || die "приложение ${name} запущено не из compose, и отдельных служб у него нет: перезапустите его целиком"
	# Своей службой systemd: остановка агента между остановкой старого контейнера и запуском нового
	# оставила бы приложение лежать. Перезапуск короткий, и его всегда доводим до конца.
	RESTART_UNIT=airlok-restart-$name
	detach "$RESTART_UNIT" true "$RECIPES_DIR/app-restart.sh" "$name" ${part:+"$part"} || true

	# Та же блокировка, что у выкатки: перезапуск не пересечётся с ней, а проверка
	# доступности не примет его за простой.
	app_lock "$name" restart 60 300 || die "$(app_lock_reason "$name"): перезапустите после этого"
	trap 'restart_finished $?' EXIT

	if [[ -n $part ]]; then
		step "Перезапуск службы ${part} приложения ${name}"
		parts_restart_one "$name" "$part"
		printf '\n%sГотово:%s служба %s перезапущена\n' "$C_B" "$C_0" "$part"
		return
	fi

	# Файла может уже не быть: агент остановился, пока служба перезапуска ждала замка.
	if [[ -n ${AIRLOK_PANEL_ENV:-} && -r $AIRLOK_PANEL_ENV ]]; then
		write_if_changed "$APP_DIR/shared/panel.env" 0600 <"$AIRLOK_PANEL_ENV" || true
		ok "переменные из дашборда записаны"
	fi

	step "Перезапуск ${name}"
	if has_parts; then
		parts_restart "$name"
		printf '\n%sГотово:%s приложение %s перезапущено\n' "$C_B" "$C_0" "$name"
		return
	fi
	[[ $(unfinished phase) != publish ]] ||
		die "публикация оборвалась, а настройки прежней версии вернуть не удалось: проверьте, есть ли место на диске сервера, и перезапустите снова"
	# Оборвут, пока Docker останавливает приложение, — запустит служба возврата.
	waited=$(unfinished phase) docker=$(docker_age)
	unfinished_save phase=start && recover_later || true
	data_undo
	why="контейнер приложения не создался"
	# После переноса данных приложение остановлено целиком, вместе с задачами по расписанию:
	# «Запустить снова» в дашборде — это перезапуск, и он поднимает всё остальное тоже.
	# А если саму команду убили (код от 128), Docker остановит контейнер и без неё, и поднять его сможет только служба возврата.
	compose up -d --force-recreate --no-deps app && why="службы приложения не запустились" && compose up -d && why="" ||
		{ (($? < 128)) || waited=start; }
	restart_ended "$why" "$waited" "$docker"
	[[ -z $why ]] || die "$why"
	start_cron_timers "$name"
	# Порт наружу публикуют только сайты: у фонового приложения его нет.
	grep -q '^    ports:' "$APP_DIR/compose.yml" && port=$(<"$APP_DIR/shared/port")
	release=$(readlink -f "$APP_DIR/current")
	path=$(release_health "$release")
	if ! wait_started "$port" "$path"; then
		where=$(app_tail "$APP_DIR/shared/deploy.log")
		die "приложение не запустилось после перезапуска — причина ${where}. Если ему не хватает переменных окружения, задайте их $(env_where "$name") и перезапустите снова"
	fi
	printf '\n%sГотово:%s приложение %s перезапущено\n' "$C_B" "$C_0" "$name"
}

main "$@"

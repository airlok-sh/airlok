#!/usr/bin/env bash
# Данные приложения при «Переехать» в дашборде: база, загрузки и постоянная папка уходят в
# хранилище по временной ссылке и приходят оттуда на новом месте.
#
#   app-data.sh export ИМЯ  — остановить приложение и выгрузить его данные
#   app-data.sh import ИМЯ  — заменить данные выгруженными и запустить приложение
#   app-data.sh resume ИМЯ  — запустить остановленное переездом снова: перенос не удался
#   app-data.sh backup ИМЯ  — копия базы и постоянной папки в хранилище, приложение работает
#   app-data.sh restore ИМЯ — заменить их копией из хранилища (на время замены приложение стоит)
#   app-data.sh restore-local ИМЯ [КОПИЯ] — заменить данные служб из compose копией с этого сервера, без имени — последней
#   app-data.sh undo ИМЯ    — вернуть данные служб, которые были до восстановления
#   app-data.sh recover ИМЯ — доделать то, что оборвалось: снять с паузы, закончить или отменить замену
#
# Ссылки — в AIRLOK_DB_URL, AIRLOK_FILES_URL и AIRLOK_DATA_URL (PUT при выгрузке, GET при загрузке),
# а не в аргументах: там их было бы видно в ps. Пустая ссылка — эта часть не нужна. Приложение
# останавливается целиком, кроме базы, и задачи по расписанию тоже: иначе записи, сделанные
# во время переноса, остались бы только на старом месте.
#
# У приложения из compose данные — тома его служб (volumes.sh). Выгрузить и загрузить их при переезде агент согласен, только если дашборд знает, что это
# тома (AIRLOK_VOLUMES=1): иначе он положил бы их не туда.

source "$(dirname "$0")/lib.sh"
source "$RECIPES_DIR/parts.sh"
source "$RECIPES_DIR/volumes.sh"

# Больше этого постоянная папка в хранилище не копируется: 11 копий такого размера на каждое приложение
# бесплатного сервера. Копии на самом сервере это не ограничивает.
DATA_BACKUP_MAX_BYTES=$((2 * 1024 * 1024 * 1024))

compose() { docker compose -f "$APP_DIR/compose.yml" --project-directory "$APP_DIR" "$@" </dev/null; }
# psql_in — psql в контейнере базы со входом из конвейера: compose() вход закрывает.
psql_in() { docker compose -f "$APP_DIR/compose.yml" --project-directory "$APP_DIR" exec -T db psql -U app -d app -q -v ON_ERROR_STOP=1; }
has_db() { grep -q '^  db:' "$APP_DIR/compose.yml"; }
has_data() { grep -q '/shared/data:/' "$APP_DIR/compose.yml"; }

stop_app() {
	local services ids
	# Контейнер задачи писал бы в прежнюю папку и держал бы таблицы базы.
	stop_cron "$NAME"
	services=$(compose config --services | grep -vx db) || true
	# shellcheck disable=SC2086 # имена служб compose без пробелов
	[[ -z $services ]] || compose stop $services
	mapfile -t ids < <(running_app)
	((${#ids[@]} == 0)) || docker stop "${ids[@]}" >/dev/null
	ok "приложение остановлено, задачи по расписанию тоже"
}

start_app() {
	if has_parts; then
		volumes_alive
		volumes_start || return 1
	else
		drop_unstarted "$NAME" && start_again compose up -d || return 1
	fi
	start_cron_timers "$NAME"
	ok "приложение запущено"
}

free_mb() { mb "$(df -B1 --output=avail "$WORK" | tail -1)"; }
no_room_text() { echo "не хватает места на диске, ${1}: свободно $(free_mb). Освободите место и повторите"; }
# dir_bytes ПАПКА — сколько она занимает. Файлы работающего приложения исчезают на ходу, и du на это жалуется.
dir_bytes() { du -sB1 "$1" 2>/dev/null | cut -f1 || true; }
no_room() { die "$(no_room_text "$1")"; }

# Ссылка уходит в curl конфигом из stdin (-K -): в аргументах её прочитал бы любой пользователь
# сервера. Кавычка или обратная косая черта в ссылке поменяли бы смысл конфига — такие не берём.
STORE_URL_RE='^https://[^[:space:]"'\''\\]+$'
check_store_url() { [[ $1 =~ $STORE_URL_RE ]] || die "некорректная ссылка хранилища"; }

# upload ФАЙЛ ССЫЛКА — выгрузить по временной ссылке хранилища. Не вышло — 1 и причина в LOST, как и у save_part.
upload() {
	check_store_url "$2"
	curl -sS --fail --retry 3 --max-time 3600 -T "$1" -o /dev/null -K - <<<"url = \"$2\"" && return 0
	part_lost failed "не удалось передать в хранилище Airlok" "не удалось выгрузить $(basename "$1") в хранилище"
	return 1
}

# download ССЫЛКА ФАЙЛ — скачать по временной ссылке хранилища.
download() {
	local room rc=0
	check_store_url "$1"
	room=$(disk_room "$WORK")
	((room > 0)) || no_room "чтобы скачать копию"
	(ulimit -f $((room / 1024)) && curl -sS --fail --retry 3 --max-time 3600 --max-filesize "$room" -o "$2" -K - <<<"url = \"$1\"") || rc=$?
	# 63 — ответ больше предела, 153 — файл остановил ulimit, если размер заранее не назвали.
	if ((rc == 63 || rc == 153)); then
		: >"$2"
		no_room "чтобы скачать копию"
	fi
	((rc == 0)) || die "не удалось скачать $(basename "$2") из хранилища"
}

# save_part ФАЙЛ КОМАНДА… — вывод команды, сжатый, во временный файл для хранилища.
save_part() {
	local rc=0
	write_gz "$WORK/$1" "$(disk_room "$WORK")" "${@:2}" || rc=$?
	case $rc in
	0) return 0 ;;
	2) part_lost no_space "на сервере не хватило места: свободно $(free_mb)" "$(no_room_text "чтобы собрать $1")" ;;
	*) part_lost failed "база не отдала данные" "$1 не собрался — причина выше" ;;
	esac
	return 1
}

dump_db() { compose exec -T db pg_dump -U app --no-owner --no-privileges app; }

# gz_over ПРЕДЕЛ КОМАНДА… — больше ли ПРЕДЕЛА байт её вывод в сжатом виде. Дальше предела не читает.
gz_over() {
	local size
	size=$("${@:2}" 2>/dev/null | gzip -1 | head -c "$(($1 + 1))" | wc -c) || true
	((size > $1))
}

# send_fits ЧТО РАЗМЕР КОМАНДА… — поместится ли часть переезда на диск и в хранилище: там файл до SEND_MAX. Узнать это надо,
# пока приложение работает. Несжатое больше предела — сжимаем вхолостую.
send_fits() {
	local room limit
	room=$(disk_room "$WORK")
	limit=$((room < SEND_MAX ? room : SEND_MAX))
	(($2 > limit)) || return 0
	note "проверяем, поместится ли в сжатом виде: ${1}. Это несколько минут, приложение пока работает"
	gz_over "$limit" "${@:3}" || return 0
	((room >= SEND_MAX)) || die "$(no_room_text "чтобы выгрузить данные (${1})"). Приложение не остановлено"
	die "не переедет ${1}: в сжатом виде больше 5 ГБ, а через Airlok столько не проходит. Приложение не остановлено"
}

# part_url ЧАСТЬ — ссылка на неё в хранилище.
part_url() { if [[ $1 == db ]]; then echo "${AIRLOK_DB_URL:-}"; else echo "${AIRLOK_DATA_URL:-}"; fi; }

need_volumes() { [[ ${AIRLOK_VOLUMES:-} == 1 ]] || die "приложение запущено из compose, а дашборд этой версии не умеет перевозить данные его служб. Данные и приложение не тронуты"; }

# export_volumes — всё или ничего: переезд без части данных закончился бы словом «готово», а старое место потом удаляют. Что не поместится, узнаём до остановки.
export_volumes() {
	local part missed rc
	need_volumes
	volumes_whole
	# shellcheck disable=SC2034 # читает volumes.sh
	PICK=$WORK/pick.json STAMP=$(date +%Y%m%d-%H%M%S)
	PARTS_FILE=${AIRLOK_PARTS_FILE:-}
	vols choose "$SHARED" "$NAME" "$VOLUMES" export "$(disk_room "$WORK")" "$PICK" >/dev/null || die "приложение не остановлено, данные на месте"
	missed=$(vols missed "$PICK" db) && part=$(vols missed "$PICK" data) || die "приложение не остановлено, данные на месте"
	missed+=${missed:+${part:+; }}$part
	[[ -z $missed ]] || die "эти данные не переедут: ${missed}. Через Airlok проходит до 10 ГБ баз и до 10 ГБ остальных данных. Приложение не остановлено"
	send_fits "база" "$(vols bytes "$PICK" db)" volumes_tar db 0
	send_fits "часть данных, кроме баз" "$(vols bytes "$PICK" data)" volumes_tar data 0
	# shellcheck disable=SC2034 # читает volumes.sh
	OP="export" RUN=alive STAGE_DIR="" SWAP=()
	volumes_alive
	volumes_journal start || die "не удалось записать шаг работы на диск. Приложение не остановлено"
	recover_later
	: >"$SHARED/moved-out" || die "не удалось записать шаг работы на диск. Приложение не остановлено"
	volumes_stop || die "службы приложения не остановились"
	ok "приложение остановлено"
	for part in db data; do
		if [[ -z $(vols dirs "$PICK" "$part") ]]; then
			missed=$(vols report "$PICK" "$part" 0 "") || die "состав данных не записался"
			[[ -z $PARTS_FILE ]] || printf '%s\n' "$missed" >>"$PARTS_FILE"
			[[ $missed == *'"status":"absent"'* ]] || die "часть данных приложения не собрать: $(sed 's/.*"reason":"\([^"]*\)".*/\1/' <<<"$missed")"
			continue
		fi
		[[ -n $(part_url "$part") ]] || die "дашборд не дал ссылки для части данных"
		step "Выгрузка: $([[ $part == db ]] && echo "базы" || echo "остальные данные")"
		rc=0
		GZIP_FAST=1 write_gz "$WORK/$part.tar.gz" "$(($(disk_room "$WORK") < SEND_MAX ? $(disk_room "$WORK") : SEND_MAX))" volumes_stream "$part" 0 || rc=$?
		((rc != 2)) || die "данные не помещаются: в сжатом виде их больше 5 ГБ или на сервере кончилось место"
		((rc == 0)) || die "данные не собрались — причина выше"
		COPY_PART=$part
		upload "$WORK/$part.tar.gz" "$(part_url "$part")" || die "$LOST"
		vols report "$PICK" "$part" "$(stat -c %s "$WORK/$part.tar.gz")" "" >>"${PARTS_FILE:-/dev/null}"
		ok "$(mb "$(stat -c %s "$WORK/$part.tar.gz")") в сжатом виде"
		: >"$WORK/$part.tar.gz"
	done
	unfinished_done
	printf 'Готово: данные выгружены, приложение остановлено — дальше оно работает на новом месте\n'
}

# load_volumes import|restore — заменить данные служб архивами из хранилища.
load_volumes() {
	local part files=()
	[[ $1 != import ]] || need_volumes
	[[ -z ${AIRLOK_FILES_URL:-} ]] || die "у приложения из compose нет отдельных загрузок: их архив не от него. Данные остались прежними"
	step "Загрузка данных"
	for part in db data; do
		[[ -n $(part_url "$part") ]] || continue
		download "$(part_url "$part")" "$WORK/$part.tar.gz"
		files+=("$part=$WORK/$part.tar.gz")
	done
	((${#files[@]})) || die "дашборд не дал ссылок на данные. Данные остались прежними"
	SAYS="данные $([[ $1 == import ]] && echo "перенесены" || echo "восстановлены")"
	volumes_put "$1" 1 "${files[@]}"
	volumes_result
}

# restore_local [КОПИЯ] — из копии на этом сервере.
restore_local() {
	local copy=${1:-} dir=$APP_DIR/shared/backups part files=()
	has_parts || die "из копии на сервере Airlok пока восстанавливает только приложения из compose"
	[[ -z $copy || $copy =~ ^(before-deploy/)?[0-9]{8}-[0-9]{6}(-manual)?$ ]] || die "некорректное имя копии: ${copy}. Список: sudo airlokctl backup"
	if [[ -z $copy ]]; then
		copy=$(cd "$dir" 2>/dev/null && find . -type f \( -name '*.db.tar.gz' -o -name '*.data.tar.gz' \) -printf '%f %P\n' | sort | tail -1 | cut -d' ' -f2) || true
		copy=${copy%.*.tar.gz}
		[[ -n $copy ]] || die "копий этого приложения на сервере нет"
	fi
	for part in db data; do
		[[ ! -f $dir/$copy.$part.tar.gz || -L $dir/$copy.$part.tar.gz ]] || files+=("$part=$dir/$copy.$part.tar.gz")
	done
	((${#files[@]})) || die "копии ${copy} на сервере нет. Список: sudo airlokctl backup"
	SAYS="данные восстановлены"
	volumes_put restore 0 "${files[@]}"
	volumes_result
}

# backup_volumes — копия в хранилище: она же остаётся и на сервере, поэтому ночной таймер второй раз приложение не морозит.
backup_volumes() {
	local out=$WORK/copy part line file kind=()
	[[ ${AIRLOK_NIGHTLY:-} != 1 ]] || kind=(--nightly)
	step "Копия данных"
	rm -f "$out" "$out.parts"
	AIRLOK_COPY_OUT=$out "$RECIPES_DIR/app-backup.sh" "$NAME" "${kind[@]}" --store || LOST="копия не снялась — причина выше"
	PARTS_FILE=${AIRLOK_PARTS_FILE:-}
	while IFS= read -r line; do
		part=$(sed -n 's/.*"part": *"\([a-z]*\)".*/\1/p' <<<"$line")
		file=$(sed -n "s/^$part //p" "$out")
		if [[ -n $file ]]; then
			COPY_PART=$part
			# Не выгрузилась — отметку поставит сама upload.
			if [[ -z $(part_url "$part") ]]; then
				part_lost failed "дашборд не дал для неё ссылки" "дашборд не дал ссылки для части данных"
				continue
			fi
			upload "$file" "$(part_url "$part")" || continue
			ok "$(basename "$file") — в хранилище"
		fi
		[[ -z $PARTS_FILE ]] || printf '%s\n' "$line" >>"$PARTS_FILE"
	done < <(cat "$out.parts" 2>/dev/null)
	[[ -z $LOST ]] || die "$LOST"
	printf 'Готово: копия в хранилище\n'
}

export_data() {
	local size uploads=$APP_DIR/shared/uploads loose
	if [[ -n ${AIRLOK_DB_URL:-} ]] && has_db; then
		size=$(compose exec -T db psql -U app -d app -tAc "SELECT pg_database_size('app')") || die "база не ответила — причина выше. Приложение не остановлено"
		send_fits "база" "$size" dump_db
	fi
	[[ -z ${AIRLOK_FILES_URL:-} || ! -d $uploads ]] || send_fits "папка загрузок" "$(dir_bytes "$uploads")" pack_dir "$uploads"
	[[ -z ${AIRLOK_DATA_URL:-} ]] || ! has_data || send_fits "постоянная папка" "$(dir_bytes "$APP_DIR/shared/data")" pack_dir "$APP_DIR/shared/data"
	# Оборвётся — приложение запустит on_exit или служба airlok-recover: старое место не должно остаться без сайта.
	unfinished_save phase=start
	recover_later
	stop_app
	if [[ -n ${AIRLOK_DB_URL:-} ]] && has_db; then
		step "Выгрузка базы"
		{ save_part db.sql.gz dump_db && upload "$WORK/db.sql.gz" "$AIRLOK_DB_URL"; } || die "$LOST"
		ok "база: $(du -h "$WORK/db.sql.gz" | cut -f1) в сжатом виде"
		# Место нужно следующей части.
		: >"$WORK/db.sql.gz"
	fi
	if [[ -n ${AIRLOK_FILES_URL:-} && -d $uploads ]]; then
		step "Выгрузка загрузок"
		{ save_part files.tar.gz pack_dir "$uploads" && upload "$WORK/files.tar.gz" "$AIRLOK_FILES_URL"; } || die "$LOST"
		ok "загрузки: $(du -h "$WORK/files.tar.gz" | cut -f1) в сжатом виде"
		: >"$WORK/files.tar.gz"
	fi
	if [[ -n ${AIRLOK_DATA_URL:-} ]] && has_data; then
		step "Выгрузка постоянной папки"
		{ save_part data.tar.gz pack_dir "$APP_DIR/shared/data" && upload "$WORK/data.tar.gz" "$AIRLOK_DATA_URL"; } || die "$LOST"
		ok "постоянная папка: $(du -h "$WORK/data.tar.gz" | cut -f1) в сжатом виде"
	fi
	loose=$(own_mounts | paste -sd ' ' -) || loose=""
	[[ -z $loose ]] || note "внимание: приложение хранит файлы и в томах Docker (${loose}). Они не выгружены и остаются на этом сервере"
	: >"$APP_DIR/shared/moved-out" || die "не удалось записать, что приложение переехало"
	unfinished_done
	printf 'Готово: данные выгружены, приложение остановлено — дальше оно работает на новом месте\n'
}

# wipe_sql очищает базу перед загрузкой: дамп создаёт заново всё. Схемы — все, а не только public:
# например, Drizzle держит миграции в схеме drizzle. Большие объекты не лежат ни в какой схеме.
wipe_sql() {
	cat <<'SQL'
DO $$
DECLARE s name;
BEGIN
	FOR s IN SELECT nspname FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema' LOOP
		EXECUTE format('DROP SCHEMA %I CASCADE', s);
	END LOOP;
	PERFORM lo_unlink(oid) FROM pg_largeobject_metadata;
END $$;
CREATE SCHEMA public;
SQL
}

# load_dump ФАЙЛ — заменить базу дампом. Одна транзакция: если дамп не загрузится или оборвётся, база
# останется прежней. Без COMMIT psql на конце входа откатит её сам. Номер транзакции — в журнал: по нему
# после обрыва сам Postgres скажет, успела ли она закончиться (dump_committed).
load_dump() {
	{
		# Открытая транзакция чужого подключения (psql, подключение снаружи) не дала бы удалить схемы, а приложение стоит.
		printf "SET client_min_messages = warning;\nSET lock_timeout = '1min';\n"
		printf 'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid();\n'
		printf 'BEGIN;\n'
		printf "SELECT 'airlok-xid ' || txid_current();\n"
		wipe_sql
		# Дамп с хостинга сделан pg_dump 17: настройки transaction_timeout 16-й Postgres не знает, а
		# \restrict — psql из старого образа postgres:16, который мог остаться на сервере. Свой COMMIT дампа
		# после больших объектов зафиксировал бы загрузку до индексов и ограничений.
		gunzip -c "$1" | grep -v -e '^SET transaction_timeout' -e '^\\restrict ' -e '^\\unrestrict ' |
			sed '/^SELECT pg_catalog\.lo_close(/{n;n;/^COMMIT;$/d}' &&
			xid_saved && printf 'COMMIT;\n'
	} | psql_in | sed -un '0,/airlok-xid/s/^ *airlok-xid \([0-9]*\)$/\1/p' >"$UNFINISHED_DIR/$NAME.xid"
}

# xid_saved — COMMIT отправляем, только когда номер транзакции уже на диске: тогда пустой файл после
# отключения питания значит «не закончилась». Перевод строки проверяет, что psql ещё слушает.
xid_saved() {
	local xid=$UNFINISHED_DIR/$NAME.xid try
	for ((try = 0; try < 300; try++)); do
		[[ ! -s $xid ]] || break
		printf '\n' || return 1
		sleep 0.2
	done
	[[ -s $xid ]] && sync "$xid"
}

# dump_committed — успела ли закончиться загрузка дампа: 0 — да, 1 — нет, 2 — база не ответила. psql в контейнере
# может пережить нас и взять COMMIT уже из буфера, поэтому незаконченную загрузку сначала обрываем. Номер из будущего
# значит, что том базы с тех пор завели заново: дампа в нём нет.
dump_committed() {
	local xid state="" try
	xid=$(cat "$UNFINISHED_DIR/$NAME.xid" 2>/dev/null) || return 1
	[[ $xid =~ ^[0-9]+$ ]] || return 1
	[[ -f $APP_DIR/compose.yml ]] || return 2
	compose up -d --wait db >/dev/null 2>&1 || return 2
	for ((try = 0; try < 30; try++)); do
		state=$(compose exec -T db psql -U app -d app -tA \
			-c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE backend_xid::text::bigint = ${xid} % 4294967296 AND pid <> pg_backend_pid()" \
			-c "SELECT CASE WHEN ${xid} >= txid_current() THEN 'aborted' ELSE txid_status(${xid}) END" | tail -1) || return 2
		[[ $state == "in progress" ]] || break
		sleep 1
	done
	case $state in
	committed) return 0 ;;
	aborted) return 1 ;;
	*) return 2 ;;
	esac
}

# mount_unit ПАПКА — служба, которая монтирует uploads или data саму на себя с noexec (app-deploy.sh); нет — пусто.
mount_unit() {
	local unit
	unit=$(systemd-escape --path --suffix=mount "$APP_DIR/shared/$1" 2>/dev/null) || return 0
	[[ ! -e /etc/systemd/system/$unit ]] || echo "$unit"
}

# swap ПАПКА — поменять местами рабочую папку и ту, что в $STAGE. Точку монтирования ядро переименовать не даёт.
swap() {
	local dir=$APP_DIR/shared/$1 unit
	unit=$(mount_unit "$1")
	[[ -z $unit ]] || systemctl stop "$unit" 2>/dev/null || true
	while mountpoint -q "$dir"; do umount -l "$dir" || return 1; done
	python3 "$RECIPES_DIR/appdata.py" exchange "$dir" "$STAGE/$1"
}

mount_dirs() {
	local dir unit try
	for dir in uploads data; do
		unit=$(mount_unit "$dir")
		[[ -n $unit ]] || continue
		# systemd узнаёт о размонтировании не сразу и до того считает службу работающей.
		for try in 1 2 3 4 5; do
			mountpoint -q "$APP_DIR/shared/$dir" && continue 2
			systemctl start "$unit" 2>/dev/null || true
			mountpoint -q "$APP_DIR/shared/$dir" || sleep "$try"
		done
		mountpoint -q "$APP_DIR/shared/$dir" || note "папка ${APP_DIR}/shared/${dir} осталась без noexec: опубликуйте приложение заново"
	done
}

clean_work() { rm -rf --one-file-system "/var/lib/airlok/move/${NAME:?}"; }

# settle_rest — под копией или восстановлением в журнале был незаконченный запуск или возврат версии.
settle_rest() { [[ ! -e $UNFINISHED_DIR/$NAME ]] || settle; }

# settle — по журналу довести приложение до целого состояния и запустить. Дамп загружен — новые данные остаются
# целиком, иначе целиком возвращаются прежние. Повторный вызов после обрыва продолжает с того же места.
# Код возврата — всегда числом: в ловушке голый return отдал бы код команды, на которой всё оборвалось.
settle() {
	local dir old now phase said new=0 rc=0 stuck=0 began
	clean_work
	phase=$(unfinished phase)
	if [[ $(unfinished kind) == volumes ]]; then
		volumes_open
		volumes_settle || return 1
		clean_work
		start_cron_timers "$NAME"
		settle_rest || return 1
		return 0
	fi
	# shellcheck disable=SC2034 # читают lib.sh, parts.sh и volumes.sh
	local APP_NAME=$NAME SHARED=$APP_DIR/shared BASES=$APP_DIR/shared/bases.json
	case $phase in
	paused)
		unpause_app || return 1
		settle_rest || return 1
		return 0
		;;
	unpacking)
		app_rm "$STAGE"
		unfinished_resume || return 1
		settle_rest || return 1
		return 0
		;;
	publish)
		install -d -m 700 "$WORK"
		data_unused
		began=$(date +%s)
		publish_back "$APP_DIR/shared/deploy.log" || stuck=$began
		if [[ ! -L $APP_DIR/current ]]; then
			has_parts || first_back "$APP_DIR/shared/deploy.log" || return 1
			clean_work
			unfinished_done
			return 0
		fi
		if has_parts; then
			dir=$(parts_kept)
			if [[ -n $dir ]]; then
				# Новый образ базы мог перевести её файлы, и прежний их не откроет. Из-за этого мог отказать и сам запуск.
				parts_proven "$stuck" || rc=$?
				if ((rc == 1)); then
					# У восстановления в журнале своя запись. Не вышло — раз за разом не повторяем: что делать, скажет healthcheck.sh.
					unfinished_done
					if ! parts_data_back "$dir"; then
						said="прежняя версия ${NAME} не открывает файлы базы, которые перевела новая, а вернуть данные не удалось. Данные до публикации — в копии: sudo airlokctl backup restore ${NAME} ${dir}"
						echo "$said"
						notify "❌ ${said}"
						# Но запускать продолжаем: помешать могло и место на диске.
						((!stuck)) || { unfinished_save phase=start && recover_later; } || true
						return 1
					fi
					said="публикация ${NAME} оборвалась, когда новая версия уже перевела файлы базы. Вернули прежнюю версию и данные из копии $(parts_copied_at "$dir"). Записи, сделанные позже, не сохранились$(parts_undo_hint)"
					echo "$said"
					notify "⚠️ ${said}"
					rm -f "$APP_DIR/shared/keep-copy"
					start_cron_timers "$NAME"
					return 0
				fi
				# После отказа отвечать мог и контейнер, которого скоро не станет.
				((rc || stuck)) || rm -f "$APP_DIR/shared/keep-copy"
				rc=0
			fi
		fi
		((!stuck)) || return 1
		unfinished_save phase=start || return 1
		;;
	replaced) new=1 ;;
	replacing)
		dump_committed || rc=$?
		if ((rc == 2)); then
			echo "база ${NAME} не отвечает, поэтому неизвестно, загрузился ли дамп: данные пока не трогаем. Почему она не работает: docker compose -f ${APP_DIR}/compose.yml logs db"
			return 1
		fi
		((rc)) || new=1
		rc=0
		;;
	esac
	if [[ $phase == replac* ]]; then
		for dir in uploads data; do
			old=$(unfinished "$dir")
			[[ -n $old && -d $STAGE/$dir ]] || continue
			now=$(stat -c %i "$APP_DIR/shared/$dir") || return 1
			if { ((new)) && [[ $now == "$old" ]]; } || { ((!new)) && [[ $now != "$old" ]]; }; then
				swap "$dir" || return 1
			fi
		done
		# Рабочие папки теперь окончательные, в $STAGE осталось лишнее. Журнал может лежать на другом диске: запись о
		# замене не должна обогнать саму замену.
		sync -f "$APP_DIR/shared"
		unfinished_save phase=start || return 1
	fi
	if [[ -f $APP_DIR/compose.yml ]]; then
		mount_dirs
		has_parts || data_undo
		start_app || rc=1
	fi
	app_rm "$STAGE"
	clean_work
	((rc == 0)) || return 1
	rm -f "$APP_DIR/shared/held"
	unfinished_done
}

# stage_dir ПАПКА ССЫЛКА ФАЙЛ — скачать архив и распаковать в $STAGE, рядом с рабочей папкой и на том же диске.
stage_dir() {
	local dir=$1 out uid
	uid=$(id -u "app-$NAME") || die "нет пользователя app-${NAME}: опубликуйте приложение заново"
	download "$2" "$WORK/$3"
	out=$(python3 "$RECIPES_DIR/appdata.py" unpack "$WORK/$3" "$STAGE/$dir" "$APP_DIR/shared/$dir" "$uid" "$(disk_room "$STAGE")" 2>&1) ||
		die "копия папки не подошла, данные остались прежними: ${out}"
	[[ -z $out ]] || note "$out"
	# Место нужно уже сейчас, а сам файл уберёт on_exit.
	: >"$WORK/$3"
}

# stage_dump — скачать дамп и дочитать его до конца.
stage_dump() {
	local raw volume
	download "$AIRLOK_DB_URL" "$WORK/db.sql.gz"
	raw=$(python3 "$RECIPES_DIR/appdata.py" dump "$WORK/db.sql.gz" 2>&1) || die "копия базы не подошла, данные остались прежними: ${raw}"
	volume=$(docker volume inspect -f '{{.Mountpoint}}' "${NAME}_pgdata" 2>/dev/null) || return 0
	# Прежняя база уступит место только после загрузки, и ещё столько же, но не больше 1 ГБ, займёт журнал Postgres.
	((raw + (raw < 1 << 30 ? raw : 1 << 30) <= $(disk_room "$volume"))) || no_room "чтобы загрузить базу ($(mb "$raw") без сжатия)"
}

import_data() {
	local dirs=() dir journal=() log
	if [[ -n ${AIRLOK_DATA_URL:-} ]] && ! has_data; then
		die "у приложения на этом сервере нет постоянной папки: включите её в настройках запуска или в airlok.yml (capabilities.data) и опубликуйте заново"
	fi
	if [[ -n ${AIRLOK_DB_URL:-} ]] && ! has_db; then
		die "у приложения на этом сервере нет базы: включите её в airlok.yml (database) и опубликуйте заново"
	fi
	if [[ -n ${AIRLOK_FILES_URL:-} && ! -d $APP_DIR/shared/uploads ]]; then
		die "у приложения на этом сервере нет загрузок: включите их в airlok.yml (uploads) и опубликуйте заново"
	fi
	[[ -z ${AIRLOK_FILES_URL:-} ]] || dirs+=(uploads)
	[[ -z ${AIRLOK_DATA_URL:-} ]] || dirs+=(data)

	# Сначала всё скачать, проверить и распаковать рядом: приложение пока работает на прежних данных.
	app_rm "$STAGE"
	unfinished_save phase=unpacking "$(unfinished_then)"
	recover_later
	install -d -m 700 "$STAGE"
	if ((${#dirs[@]})); then
		for dir in "${dirs[@]}"; do
			[[ $(stat -c %d "$APP_DIR/shared/$dir") == "$(stat -c %d "$STAGE")" ]] ||
				die "папка ${APP_DIR}/shared/${dir} на отдельном диске, поэтому заменить её целиком нельзя, данные остались прежними. Напишите в поддержку: https://app.airlok.ru/support"
		done
		install -d "$STAGE/.a" "$STAGE/.b"
		python3 "$RECIPES_DIR/appdata.py" exchange "$STAGE/.a" "$STAGE/.b" ||
			die "файловая система сервера не умеет менять папки местами, данные остались прежними. Напишите в поддержку: https://app.airlok.ru/support"
		rmdir "$STAGE/.a" "$STAGE/.b"
	fi
	if [[ -n ${AIRLOK_DB_URL:-} ]]; then
		step "Загрузка базы"
		stage_dump
		ok "дамп целый"
	fi
	if [[ -n ${AIRLOK_FILES_URL:-} ]]; then
		step "Загрузка файлов"
		stage_dir uploads "$AIRLOK_FILES_URL" files.tar.gz
		ok "архив целый"
	fi
	if [[ -n ${AIRLOK_DATA_URL:-} ]]; then
		step "Загрузка постоянной папки"
		stage_dir data "$AIRLOK_DATA_URL" data.tar.gz
		ok "архив целый"
	fi

	step "Замена данных"
	for dir in "${dirs[@]}"; do journal+=("${dir}=$(stat -c %i "$APP_DIR/shared/$dir")"); done
	sync -f "$STAGE"
	# Номер транзакции прошлого восстановления сошёл бы за нынешний.
	: >"$UNFINISHED_DIR/$NAME.xid"
	unfinished_save phase=replacing "${journal[@]}"
	stop_app
	# База — последней: папки можно поменять обратно, а законченную транзакцию не отменить.
	for dir in "${dirs[@]}"; do
		swap "$dir" || die "папка ${APP_DIR}/shared/${dir} не заменилась, данные остались прежними"
	done
	if [[ -n ${AIRLOK_DB_URL:-} ]]; then
		if ! log=$(load_dump "$WORK/db.sql.gz" 2>&1); then
			echo "$log"
			[[ $log != *"No space left on device"* ]] ||
				die "на диске не хватило места, чтобы загрузить базу, данные остались прежними. Освободите место и повторите"
			die "дамп базы не загрузился, данные остались прежними"
		fi
		ok "база заменена данными из хранилища"
	fi
	unfinished_save phase=replaced "${journal[@]}"
	[[ -z ${AIRLOK_FILES_URL:-} ]] || ok "загрузки заменены файлами со старого места"
	[[ -z ${AIRLOK_DATA_URL:-} ]] || ok "постоянная папка заменена данными из хранилища"
	settle || die "данные заменены, но приложение не запустилось: docker compose -f ${APP_DIR}/compose.yml logs app"
	printf 'Готово: %s\n' "${1:-данные перенесены, приложение запущено}"
}

resume_app() {
	RESUMING=1
	unfinished_save phase=start && recover_later || true
	start_app || die "приложение не запустилось: docker compose -f ${APP_DIR}/compose.yml logs"
	unfinished_done
	printf 'Готово: приложение снова запущено\n'
}

# backup_data — копия базы и постоянной папки в хранилище. Не снялась папка — команда закончится ошибкой, хотя база уже
# выгружена: по составу копии дашборд это увидит и базу сохранит, а дашборд, который о составе не знает, не примет её
# за полную копию. Копировать нечего — файлов в хранилище не появится.
backup_data() {
	[[ -n ${AIRLOK_DB_URL:-} ]] || die "нет ссылки на хранилище для копии"
	PARTS_FILE=${AIRLOK_PARTS_FILE:-}
	part_uploads
	has_db || part_mark db absent
	has_data || part_mark data absent
	if has_db; then
		step "Копия базы"
		COPY_PART=db
		backup_db
	fi
	if has_data; then
		if [[ -n $LOST ]]; then
			part_mark data failed 0 "$NOT_TRIED"
		elif [[ -n ${AIRLOK_DATA_URL:-} ]]; then
			step "Копия постоянной папки"
			COPY_PART=data
			backup_dir
		else
			part_mark data failed 0 "дашборд не дал для неё ссылки"
		fi
	fi
	[[ -z $LOST ]] || die "$LOST"
	printf 'Готово: копия в хранилище\n'
}

backup_db() {
	{ save_part db.sql.gz dump_db && upload "$WORK/db.sql.gz" "$AIRLOK_DB_URL"; } || return 0
	part_done "$WORK/db.sql.gz"
	ok "база: $(du -h "$WORK/db.sql.gz" | cut -f1) в сжатом виде"
}

backup_dir() {
	local room rc=0 big="постоянная папка больше 2 ГБ в сжатом виде"
	room=$(disk_room "$WORK")
	# Сверх предела хранилища архив не дописываем: место и пауза приложения ушли бы впустую.
	((room <= DATA_BACKUP_MAX_BYTES)) || room=$((DATA_BACKUP_MAX_BYTES + 1048576))
	pause_app
	write_gz "$WORK/data.tar.gz" "$room" pack_dir "$APP_DIR/shared/data" || rc=$?
	unpause_app || note "приложение ещё на паузе: снять её снова попробует служба airlok-recover@${NAME}"
	if ((rc == 2 && room > DATA_BACKUP_MAX_BYTES || $(stat -c %s "$WORK/data.tar.gz") > DATA_BACKUP_MAX_BYTES)); then
		if has_db; then
			part_mark data too_big 0 "больше 2 ГБ в сжатом виде"
			note "${big}: в хранилище её не отправляем"
		else
			part_lost too_big "больше 2 ГБ в сжатом виде" "${big}: в хранилище она не копируется, копии остались на сервере в ${APP_DIR}/shared/backups"
		fi
	elif ((rc == 2)); then
		part_lost no_space "на сервере не хватило места: свободно $(free_mb)" "$(no_room_text "чтобы собрать копию постоянной папки")"
	elif ((rc)); then
		part_lost failed "папку не удалось упаковать" "постоянная папка не скопировалась — причина выше"
	elif upload "$WORK/data.tar.gz" "$AIRLOK_DATA_URL"; then
		part_done "$WORK/data.tar.gz"
		ok "постоянная папка: $(du -h "$WORK/data.tar.gz" | cut -f1) в сжатом виде"
	fi
}

# on_exit убирает временное и, если работа оборвалась, возвращает приложение в целое состояние. Не вышло — журнал
# остаётся, и попробует служба airlok-recover.
on_exit() {
	local rc=$?
	# Процесс конвейера, которого сигнал застал сразу после fork, ещё с нашими ловушками: убирать дважды нельзя.
	[[ $BASHPID == "$$" ]] || exit "$rc"
	trap '' TERM INT HUP
	part_cut
	if [[ -e $UNFINISHED_DIR/$NAME ]]; then
		[[ $(unfinished phase) =~ ^(unpacking|replaced)$ ]] || echo "не получилось — возвращаем приложение в работу"
		if ! settle; then
			echo "приложение не вернулось в работу: служба airlok-recover@${NAME} попробует ещё раз"
		elif [[ -n $RESUMING ]]; then
			# Просили только запустить, и со второго раза это вышло. Иначе дашборд попросил бы человека сделать это самому.
			printf 'Готово: приложение снова запущено\n'
			rc=0
		fi
	else
		clean_work
		app_rm "$STAGE"
	fi
	# Данные уже заменены, и «не получилось» было бы неправдой: оборвалась только проверка сайта.
	if ((rc)) && [[ -n $REPLACED ]]; then
		printf 'Готово: %s, но проверить, работает ли с ними приложение, не успели. Откройте его и посмотрите%s\n' "$SAYS" "${SAID:+; ${SAID}}"
		rc=0
	fi
	exit "$rc"
}

# recover — её зовут служба airlok-recover@ИМЯ и app_lock, если под замком осталась незаконченная работа.
recover() {
	app_lock "$NAME" recover 7200 || die "замок приложения ${NAME} занят больше двух часов"
	if [[ ! -e $UNFINISHED_DIR/$NAME ]]; then
		# Замок у нас, значит, скачанное и распакованное здесь уже никому не нужно.
		clean_work
		return 0
	fi
	step "Возвращаем ${NAME} в работу после обрыва"
	# shellcheck disable=SC2034 # читает lib.sh
	CUT=1
	settle || die "приложение ${NAME} не вернулось в работу: docker compose -f ${APP_DIR}/compose.yml logs app"
	ok "готово"
}

recover_all() {
	local file rc=0
	for file in "$UNFINISHED_DIR"/*; do
		[[ ${file##*/} =~ ^[a-z][a-z0-9-]{1,30}$ ]] || continue
		"$RECIPES_DIR/app-data.sh" recover "${file##*/}" || rc=1
	done
	return "$rc"
}

main() {
	need_root
	local op=${1:-}
	NAME=${2:-} REPLACED="" SAYS="" SAID="" RESUMING=""
	if [[ $op == recover && $NAME == _all ]]; then
		recover_all
		return
	fi
	[[ $NAME =~ ^[a-z][a-z0-9-]{1,30}$ ]] || die "некорректное имя приложения: ${NAME}"
	APP_DIR=$APPS_ROOT/$NAME
	STAGE=$APP_DIR/shared/.restore
	# Своя папка у каждого приложения: два восстановления разом не должны подменить друг другу дамп.
	WORK=/var/lib/airlok/move/$NAME
	if [[ $op == recover ]]; then
		recover
		return
	fi
	[[ -f $APP_DIR/compose.yml ]] || die "приложение ${NAME} на этом сервере ещё не публиковали"
	# Копия в хранилище для остальных — обычная копия: публикация её подождёт.
	local who=data
	[[ $op != backup ]] || who=copy
	app_lock "$NAME" "$who" 60 1800 || die "$(app_lock_reason "$NAME"): перенос данных — после этого"
	trap on_exit EXIT
	trap 'CUT=1; exit 143' TERM INT HUP
	install -d -m 700 "$WORK"
	# Прежние версии складывали части прямо сюда, и после kill -9 они оставались.
	find /var/lib/airlok/move -maxdepth 1 -type f -name '*.gz' -mmin +1440 -delete
	if has_parts; then
		volumes_open
		case $op in
		export) export_volumes ;;
		import | restore) load_volumes "$op" ;;
		backup) backup_volumes ;;
		restore-local) restore_local "${3:-}" ;;
		undo)
			volumes_undo
			volumes_result
			;;
		*) resume_app ;;
		esac
		return
	fi
	case $op in
	export) export_data ;;
	import) import_data ;;
	resume) resume_app ;;
	restore-local | undo) die "из копии на сервере Airlok пока восстанавливает только приложения из compose" ;;
	backup) backup_data ;;
	restore)
		[[ -n ${AIRLOK_DB_URL:-}${AIRLOK_DATA_URL:-} ]] || die "нет ссылки на копию"
		AIRLOK_FILES_URL="" import_data "данные восстановлены из копии, приложение запущено"
		;;
	*) die "app-data.sh export|import|resume|backup|restore|restore-local|undo|recover ИМЯ" ;;
	esac
}

main "$@"

#!/usr/bin/env bash
# Копия данных приложения на этом же сервере: дамп базы и архив постоянной папки /data. На сервере это команда
# airlok-backup — ссылка сюда, поэтому обновление агента сразу обновляет и её.
#
#   airlok-backup ИМЯ                  — копия руками
#   airlok-backup ИМЯ --nightly        — ночная, её зовёт airlok-backup@ИМЯ.timer
#   airlok-backup ИМЯ --before-deploy  — перед сменой версии, её зовёт app-deploy.sh
#   app-backup.sh --install            — поставить команду airlok-backup и её таймер
#
# У приложения из compose копия — тома его служб (volumes.sh). С --store в неё войдёт столько, сколько берёт хранилище: ту же копию следом выгрузит
# app-data.sh. Какие архивы получились — в файле AIRLOK_COPY_OUT.
#
# У каждого вида своя ротация: десять публикаций за день не вытесняют ни одной ночной копии. На тесном диске копий
# всего 7, как было, пока все лежали вместе: одна из них — перед публикацией. У приложения из compose общий предел —
# четверть диска, и держатся наверняка только две последние копии (rotate_copies).

source "$(dirname "$(readlink -f "$0")")/lib.sh"
source "$RECIPES_DIR/parts.sh"
source "$RECIPES_DIR/volumes.sh"

COMMAND=/usr/local/sbin/airlok-backup
STAMP_RE='[0-9]{8}-[0-9]{6}'

compose() { docker compose -f "$APP_DIR/compose.yml" --project-directory "$APP_DIR" "$@" </dev/null; }

install_command() {
	local changed=no
	if [[ $(readlink "$COMMAND" 2>/dev/null) != "$RECIPES_DIR/app-backup.sh" ]]; then
		# Через переименование: копия, которая идёт прямо сейчас, дочитает прежний файл.
		ln -sfn "$RECIPES_DIR/app-backup.sh" "$COMMAND.new"
		mv -Tf "$COMMAND.new" "$COMMAND"
	fi
	write_if_changed /etc/systemd/system/airlok-backup@.service 0644 <<EOF && changed=yes
[Unit]
Description=Копия данных %i
After=docker.service

[Service]
Type=oneshot
ExecStart=${COMMAND} %i --nightly
EOF
	write_if_changed /etc/systemd/system/airlok-backup@.timer 0644 <<'EOF' && changed=yes
[Unit]
Description=Ежедневная копия данных %i

[Timer]
OnCalendar=*-*-* 03:30
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
EOF
	[[ $changed == no ]] || systemctl daemon-reload
	recover_unit
}

# last_size РАСШИРЕНИЕ — сколько весит самая свежая копия этой части, 0 — копий нет.
last_size() {
	local f last=""
	for f in "$BACKUPS"/*."$1" "$BACKUPS"/before-deploy/*."$1"; do
		if [[ -f $f && ! -L $f && (-z $last || $f -nt $last) ]]; then last=$f; fi
	done
	if [[ -n $last ]]; then stat -c %s "$last"; else echo 0; fi
}

# check_room РАСШИРЕНИЕ ЧТО РАЗМЕР_СЕЙЧАС — хватит ли места ещё на одну копию, если она не больше прошлой и самих
# данных. Перед публикацией не гадаем: ошибка в прикидке сорвала бы её. Предел на саму запись действует всегда.
check_room() {
	local need room now=${3:-0}
	room=$(disk_room "$DIR")
	need=$(last_size "$1")
	((need <= now)) || need=$now
	[[ $KIND != before-deploy ]] || need=0
	((room > 0 && need <= room)) && return 0
	no_room "$2"
	return 1
}

no_room() {
	local free
	free=$(mb "$(df -B1 --output=avail "$DIR" | tail -1)")
	part_lost no_space "на сервере не хватило места: свободно ${free}" \
		"не хватает места на диске для копии (${1}): свободно ${free}. Освободите место или уберите лишние копии из ${BACKUPS}"
}

# write_part РАСШИРЕНИЕ ЧТО КОМАНДА… — вывод команды в недописанную копию. Не вышло — 1, причина в LOST.
write_part() {
	local what=$2 rc=0
	PART=$DIR/$STAMP$SUFFIX.$1.part
	write_gz "$PART" "$(disk_room "$DIR")" "${@:3}" || rc=$?
	((rc)) || return 0
	rm -f "$PART"
	PART=""
	if ((rc == 2)); then
		no_room "$what"
	else
		part_lost failed "данные не прочитались" "копия не снялась (${what}) — причина выше"
	fi
	return 1
}

# keep_part РАСШИРЕНИЕ ЧТО — копия готова: дать ей имя и убрать лишние прежние того же вида.
keep_part() {
	local out=${PART%.part} size
	sync "$PART"
	mv -f "$PART" "$out"
	sync "$DIR"
	PART=""
	size=$(stat -c %s "$out")
	part_done "$out"
	rotate "$DIR" "$SUFFIX" "$1" "$KEEP" "$out"
	# Не поместится следующая — встанут и публикации, и ночные копии.
	if tight "$size"; then rotate "$BACKUPS/before-deploy" "" "$1" 1 "$out"; fi
	if tight "$size"; then
		copies "$BACKUPS/before-deploy" "" "$1"
		rotate "$BACKUPS" "(-manual)?" "$1" $((7 - ${#COPIES[@]})) "$out"
	fi
	ok "копия (${2}): $(mb "$size"), ${out}"
}

# tight РАЗМЕР — копия чуть больше такой уже не поместится.
tight() { (($(disk_room "$DIR") < $1 * 5 / 4)); }

# copies ПАПКА ОКОНЧАНИЕ РАСШИРЕНИЕ — в COPIES её копии от старых к новым. Порядок — по имени, в нём время. Файлы с
# другими именами и ссылки не наши.
copies() {
	local f
	COPIES=()
	for f in "$1"/*; do
		if [[ ${f##*/} =~ ^${STAMP_RE}${2}\.${3//./\\.}$ && -f $f && ! -L $f ]]; then COPIES+=("$f"); fi
	done
}

# rotate ПАПКА ОКОНЧАНИЕ РАСШИРЕНИЕ СКОЛЬКО НОВАЯ — оставить СКОЛЬКО свежих копий. Новую не трогаем, даже если часы
# сервера ушли назад и она кажется самой старой.
rotate() {
	local f left
	copies "$1" "$2" "$3"
	left=${#COPIES[@]}
	for f in "${COPIES[@]}"; do
		((left > $4)) || return 0
		[[ $f != "$5" ]] || continue
		rm -f -- "$f"
		left=$((left - 1))
	done
}

copy_db() {
	COPY_PART=db
	check_room sql.gz "база" "$(compose exec -T db psql -U app -d app -tAc "SELECT pg_database_size('app')" 2>/dev/null || echo 0)" || return 0
	write_part sql.gz "база" compose exec -T db pg_dump -U app app || return 0
	keep_part sql.gz "база"
}

copy_data() {
	local ready=0
	COPY_PART=data
	check_room data.tar.gz "папка /data" "$(du -sB1 "$APP_DIR/shared/data" | cut -f1)" || return 0
	pause_app
	write_part data.tar.gz "папка /data" pack_dir "$APP_DIR/shared/data" links && ready=1
	unpause_app || note "приложение ещё на паузе: снять её снова попробует служба airlok-recover@${NAME}"
	((!ready)) || keep_part data.tar.gz "папка /data"
}

# rotate_copies НОВАЯ — убрать лишние копии приложения из compose; какие лишние, решает volumes.py surplus. Копия — это оба архива.
rotate_copies() {
	local copy tight size
	size=$(df -B1 --output=size "$BACKUPS" | tail -1)
	vols surplus "$APP_DIR/shared" "$1" "$((size / 4))" "$(disk_room "$BACKUPS")" >"$WORK/surplus" || { note "лишние копии не удалены: причина выше" && return 0; }
	while IFS=$'\t' read -r copy tight; do
		[[ $copy =~ ^(before-deploy/)?${STAMP_RE}(-manual)?$ ]] || continue
		rm -f -- "${BACKUPS:?}/$copy.db.tar.gz" "${BACKUPS:?}/$copy.data.tar.gz"
		((!tight)) || note "копиям тесно на диске: удалили раньше срока ${copy}"
	done <"$WORK/surplus"
}

# had_tonight — эту ночную копию уже снял дашборд: второй раз за ночь приложение не морозим.
had_tonight() {
	local stamp
	[[ $KIND == nightly ]] && ((!STORE)) && [[ $(cat "$BACKUPS/.last" 2>/dev/null) =~ ^([0-9]+)\ full$ ]] || return 1
	stamp=${BASH_REMATCH[1]}
	stamp=$(($(date +%s) - stamp))
	# Меньше нуля — отметку поставили, пока часы сервера спешили.
	((stamp >= 0 && stamp < 72000))
}

copy_parts() {
	local full=full name
	if had_tonight; then
		ok "копия за эту ночь уже есть"
		PARTS_FILE=""
		return
	fi
	STAMP=$(date +%Y%m%d-%H%M%S)
	SAVED=()
	name=$([[ $KIND != before-deploy ]] || echo before-deploy/)$STAMP$SUFFIX
	[[ -z ${AIRLOK_COPY_OUT:-} ]] || printf 'stamp %s\n' "$name" >"$AIRLOK_COPY_OUT"
	volumes_copy "$DIR/$STAMP$SUFFIX"
	((${#SAVED[@]} == 0)) || rotate_copies "$name"
	[[ -z $LOST ]] && ! vols again "$PICK" || full=part
	[[ $KIND != nightly ]] || printf '%s %s\n' "$(date +%s)" "$full" >"$BACKUPS/.last" || true
	# Сохранили хоть что-то — это копия, а чего в ней нет, сказано в составе.
	((${#SAVED[@]} == 0)) || [[ -z $LOST ]] || { note "внимание: $LOST" && LOST=""; }
}

# report_start и report_save — итог копии для дашборда. Пишется рядом и меняется целиком: отметка могла бы прочитать его
# на середине.
report_start() {
	local file=$COPIES_DIR/.$NAME.$$
	# Сведения о копии не важнее самой копии: не записались — снимаем без них.
	install -d -m 700 "$COPIES_DIR" && : >"$file" && PARTS_FILE=$file || true
}

report_save() {
	[[ -n ${PARTS_FILE:-} ]] || return 0
	{ printf '%s %s\n' "$KIND" "$(date +%s)" && cat "$PARTS_FILE"; } >"$PARTS_FILE.new" && mv -f "$PARTS_FILE.new" "$COPIES_DIR/$NAME" || true
	rm -f "$PARTS_FILE" "$PARTS_FILE.new"
}

has_db() { grep -q '^  db:' "$APP_DIR/compose.yml"; }
has_data() { grep -q '/shared/data:/data' "$APP_DIR/compose.yml"; }

# missed_night — ночная копия так и не дождалась замка. Остальные виды заказывает человек или публикация: они узнают сразу.
missed_night() {
	[[ $KIND == nightly ]] || return 0
	report_start
	part_uploads
	if has_db || has_parts; then part_mark db failed 0 "$1"; else part_mark db absent; fi
	if has_data || has_parts; then part_mark data failed 0 "$1"; else part_mark data absent; fi
	report_save
}

on_exit() {
	local rc=$?
	# Процесс конвейера, которого сигнал застал сразу после fork, ещё с нашими ловушками: убирать дважды нельзя.
	[[ $BASHPID == "$$" ]] || exit "$rc"
	trap '' TERM INT HUP
	[[ -z ${PART:-} ]] || rm -f "$PART"
	rm -rf "${WORK:-/nonexistent}"
	part_cut
	[[ -z ${AIRLOK_COPY_OUT:-} || -z ${PARTS_FILE:-} ]] || cp "$PARTS_FILE" "$AIRLOK_COPY_OUT.parts" || true
	report_save
	unpause_app || note "приложение ещё на паузе: снять её снова попробует служба airlok-recover@${NAME}"
	exit "$rc"
}

main() {
	need_root
	if [[ ${1:-} == --install ]]; then
		install_command
		return
	fi
	umask 077
	NAME=${1:-}
	local wait=600
	[[ $NAME =~ ^[a-z][a-z0-9-]{1,30}$ ]] || die "некорректное имя приложения: ${NAME}"
	APP_DIR=$APPS_ROOT/$NAME
	BACKUPS=$APP_DIR/shared/backups
	# WORK удаляет on_exit: чужая папка из окружения сюда попасть не должна.
	DIR=$BACKUPS SUFFIX="" KEEP=7 PART="" STORE=0 WORK="" PICK=""
	[[ ${*: -1} != --store ]] || { STORE=1 && set -- "${@:1:$#-1}"; }
	case ${2:-} in
	--nightly) KIND=nightly wait=7200 ;;
	--before-deploy) KIND=before-deploy DIR=$BACKUPS/before-deploy KEEP=3 ;;
	"") KIND=manual SUFFIX=-manual ;;
	*) die "использование: airlok-backup ИМЯ [--nightly|--before-deploy]" ;;
	esac
	[[ -f $APP_DIR/compose.yml ]] || has_parts || die "приложение ${NAME} на этом сервере ещё не публиковали"

	if ! app_lock "$NAME" copy "$wait"; then
		missed_night "$(app_lock_reason "$NAME")"
		die "копия не снята: $(app_lock_reason "$NAME")"
	fi
	# Только под замком: до него в журнале может быть пауза, которую поставила чужая копия.
	trap on_exit EXIT
	trap 'CUT=1; exit 143' TERM INT HUP
	report_start
	if ! has_parts; then
		part_uploads
		has_db || part_mark db absent
		has_data || part_mark data absent
		has_db || has_data || return 0
	fi
	install -d -m 700 "$BACKUPS" "$DIR"
	# Недописанное прошлым разом: .part и .raw пишут только под этим замком, .tmp — скрипт прежней версии, без замка.
	find "$BACKUPS" -maxdepth 2 -type f -regextype posix-extended -regex ".*/${STAMP_RE}(-manual)?\.(sql\.gz|(db|data)\.tar\.gz|db|data)\.(part|tmp|raw)" \
		\( -not -name '*.tmp' -o -mmin +60 \) -delete
	if has_parts; then
		WORK=$(mktemp -d -p "${PARTS_RUN:-/run}" airlok-copy.XXXXXX) || die "не удалось создать временную папку"
		volumes_open
		part_mark uploads absent
		copy_parts
		[[ -z $LOST ]] || die "$LOST"
		return
	fi
	STAMP=$(date +%Y%m%d-%H%M%S)
	! has_db || copy_db
	if has_data; then
		if [[ -z $LOST ]]; then copy_data; else part_mark data failed 0 "$NOT_TRIED"; fi
	fi
	[[ -z $LOST ]] || die "$LOST"
}

main "$@"

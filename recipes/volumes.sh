# Данные приложения из compose: копия томов его служб, замена и возврат. Подключается через source в app-backup.sh и app-data.sh вместе с parts.sh;
# что войдёт в копию и куда ляжет, решает volumes.py. Нужны NAME, APP_DIR и папка WORK.
# shellcheck shell=bash disable=SC2034 # часть переменных читают parts.sh и рецепты, которые подключили этот файл

# Дольше приложение не морозим: очереди и посетители ждут, но не бесконечно. Что не успели, в копию не войдёт и будет названо.
FREEZE_LIMIT=120
# Больше этого в сжатом виде хранилище не берёт: столько ночных копий на каждое приложение.
declare -A STORE_MAX=([db]=$((4 << 30)) [data]=$((2 << 30)))
# А один файл при переезде — больше этого.
SEND_MAX=5000000000
# Столько после восстановления лежат прежние данные.
UNDO_KEEP=86400
# Замороженные контейнеры приложения и чужие, которые пишут в те же тома.
FROZEN=() FOREIGN="" STUCK="" HELD=""

vols() { python3 "$RECIPES_DIR/volumes.py" "$@"; }

volumes_open() {
	local root
	APP_NAME=$NAME SHARED=$APP_DIR/shared
	root=$(docker info -f '{{.DockerRootDir}}' 2>/dev/null) && [[ -d $root/volumes ]] || die "Docker не ответил, где лежат данные служб"
	VOLUMES=$root/volumes
}

# volumes_who — кому сейчас нужны эти тома (volumes.py who). Docker не ответил — ошибка, а не «никому»: иначе копия снялась бы с работающей базы.
volumes_who() {
	local ids try
	for try in 1 2 3; do
		ids=$(docker ps -q --no-trunc) || return 1
		if [[ -z $ids ]]; then
			: >"$1"
			return 0
		fi
		# Контейнер мог исчезнуть между двумя вопросами.
		# shellcheck disable=SC2086 # id контейнеров без пробелов
		docker inspect $ids 2>/dev/null >"$WORK/running.json" && vols who "$SHARED" "$NAME" <"$WORK/running.json" >"$1" && return 0
		sleep "$try"
	done
	return 1
}

# frozen_as — в каком состоянии замороженные: если за время копии оно не изменилось, никто не просыпался.
frozen_as() { docker inspect -f '{{.Id}} {{.State.Paused}} {{.State.Running}} {{.State.StartedAt}} {{.RestartCount}}' "${FROZEN[@]}" 2>/dev/null; }

# cache_save КОНТЕЙНЕР ПОРТ ПАРОЛЬ — Redis держит данные в памяти и пишет их на диск не сразу. Если автор выключил сохранение, файла быть не должно: после
# перезапуска из него ожили бы старые очереди.
cache_save() {
	# Пустой пароль redis-cli тоже предъявил бы, и его жалоба смешалась бы с ответом.
	# shellcheck disable=SC2016 # это программа для оболочки внутри контейнера
	REDISCLI_AUTH=$3 timeout 60 docker exec -e REDISCLI_AUTH "$1" sh -c '
		for cli in redis-cli valkey-cli keydb-cli none; do command -v $cli >/dev/null 2>&1 && break; done
		[ "$cli" != none ] || exit 1
		[ -n "$REDISCLI_AUTH" ] || unset REDISCLI_AUTH
		cli="$cli -p $1"
		save=$($cli CONFIG GET save) || exit 1
		case $save in save*) ;; *) exit 1 ;; esac
		[ -n "$(echo "$save" | sed -n 2p)" ] || exit 0
		[ "$($cli CONFIG GET appendonly | sed -n 2p)" != yes ] || exit 0
		i=0
		while [ $i -lt 60 ]; do
			out=$($cli SAVE 2>&1)
			case $out in OK) exit 0 ;; *"in progress"*) sleep 0.5 ;; *) exit 1 ;; esac
			i=$((i + 1))
		done
		exit 1' sh "$2" >/dev/null 2>&1 </dev/null
}

# freeze — приложение замирает целиком. Сначала службы, через секунду базы: за неё база успевает записать на диск последнее, что подтвердила.
freeze() {
	local kind id name port password i apps=() bases=() stops=() caches=()
	FROZEN=() FOREIGN="" STUCK="Docker не ответил, какие контейнеры работают"
	volumes_who "$WORK/who" || return 1
	STUCK="службы не остановились на время копии"
	while IFS=$'\t' read -r kind id name port password; do
		case $kind in
		foreign) FOREIGN+=${FOREIGN:+, }$name && continue ;;
		# Копии он не мешает: файлы только читает.
		reader) continue ;;
		stop) stops+=("$id") ;;
		base) bases+=("$id") ;;
		*) apps+=("$id") ;;
		esac
		[[ $port == 0 || $kind != base ]] || caches+=("$id" "$port" "$password" "$name")
	done <"$WORK/who"
	rm -f "$WORK/running.json" "$WORK/who"
	FROZEN=("${bases[@]}" "${apps[@]}" "${stops[@]}")
	FROZEN_SINCE=$SECONDS
	((${#FROZEN[@]})) || return 0
	unfinished_save phase=paused "containers=${bases[*]} ${apps[*]}" "stopped=${stops[*]}" "$(unfinished_then)" || return 1
	recover_later
	# Служба, которая падает по кругу, паузу не примет, а проснуться может в любой миг.
	((${#stops[@]} == 0)) || docker stop "${stops[@]}" >/dev/null 2>&1 || true
	((${#apps[@]} == 0)) || docker pause "${apps[@]}" >/dev/null 2>&1 || true
	((${#bases[@]} == 0)) || sleep 1
	for ((i = 0; i < ${#caches[@]}; i += 4)); do
		cache_save "${caches[@]:i:3}" || note "служба ${caches[i + 3]} не сохранила данные по просьбе: в копии будет то, что она записала на диск сама"
	done
	((${#bases[@]} == 0)) || docker pause "${bases[@]}" >/dev/null 2>&1 || true
	FROZEN_AS=$(frozen_as) && ! awk '$2 != "true" && $3 != "false" {bad = 1} END {exit !bad}' <<<"$FROZEN_AS" || return 1
	volumes_who "$WORK/who" && ! grep -Eqv '^(foreign|reader)' "$WORK/who"
}

still_frozen() { ((${#FROZEN[@]} == 0)) || [[ $(frozen_as) == "$FROZEN_AS" ]]; }

thaw() { unpause_app || note "приложение ещё на паузе: снять её снова попробует служба airlok-recover@${NAME}"; }

# volumes_tar ЧАСТЬ СЕКУНДЫ — тома этой части в stdout, по порядку важности; 0 секунд — без предела. Жалобы tar — в tar.log, по-английски: их читает volumes.py.
volumes_tar() {
	local dirs=() rc=0
	mapfile -t dirs < <(vols dirs "$PICK" "$1")
	((${#dirs[@]})) || return 1
	LANGUAGE="" LC_ALL=C.UTF-8 timeout "$2" tar -C "$VOLUMES" -S --numeric-owner --format=posix --pax-option=delete=atime,delete=ctime -cf - "${dirs[@]}" 2>"$WORK/tar.log" || rc=$?
	# 1 — файл изменился на ходу. Приложение стоит, так что это чужой контейнер, и о нём скажем отдельно. Но так же tar отвечает, когда файл не дочитался
	# до конца и вместо остатка записаны нули.
	((rc != 1)) || { [[ -z $FOREIGN ]] && grep -q ': File shrank by ' "$WORK/tar.log"; } || rc=0
	((rc == 0)) || tail -3 "$WORK/tar.log" >&2
	return "$rc"
}

# volumes_stream ЧАСТЬ СЕКУНДЫ|ФАЙЛ — архив без сжатия: опись и тома, прямо с диска или из рабочего файла.
volumes_stream() {
	local halfway=0
	parts_consistent && [[ ! -e $SHARED/switching ]] || halfway=1
	vols head "$SHARED" "$NAME" "$VOLUMES" "$PICK" "$1" "$STAMP" "$halfway" || return 1
	if [[ $2 == /* ]]; then vols body "$PICK" "$1" "$2"; else volumes_tar "$1" "$2"; fi
}

# volumes_seconds — сколько ещё можно держать приложение замороженным.
volumes_seconds() { echo $((FREEZE_LIMIT - (SECONDS - FROZEN_SINCE))); }

# volumes_raw ЧАСТЬ ДЕСКРИПТОР — тома в рабочий файл. Причина, по которой вошли не все, — в WHY.
volumes_raw() {
	local rc=0 left
	left=$(volumes_seconds)
	WHY=""
	if ((left <= 0)); then
		WHY=slow
		return
	fi
	(ulimit -f $(($(disk_room "$DIR") / 1024)) && volumes_tar "$1" "$left") 1>&"$2" || rc=$?
	case $rc in
	0) return ;;
	124) WHY=slow ;;
	153) WHY=no_space ;;
	*) WHY=failed ;;
	esac
}

# volumes_copy ОСНОВА — копия томов в ОСНОВА.db.tar.gz и ОСНОВА.data.tar.gz с одного момента. В хранилище — с его пределами (STORE=1).
volumes_copy() {
	local base=$1 kind=local mode part try woke=0 fd
	declare -A raw=() whys=() ready=()
	PICK=$WORK/pick.json
	[[ $KIND != before-deploy ]] || kind=before-deploy
	((!STORE)) || kind=store
	volumes_forget
	if ! mode=$(vols choose "$SHARED" "$NAME" "$VOLUMES" "$kind" "$(disk_room "$DIR")" "$PICK" 2>&1); then
		LOST="копия данных не снялась: ${mode}"
		return
	fi
	for try in 1 2; do
		[[ $mode != none ]] || break
		woke=0 raw=() ready=() whys=()
		if freeze; then
			for part in $(vols order "$PICK"); do
				[[ -n $(vols dirs "$PICK" "$part") ]] || continue
				if [[ $mode == raw ]]; then
					# Имени у рабочего файла нет: оборвись копия, место вернёт само ядро.
					exec {fd}<>"$base.$part.raw" && rm -f "$base.$part.raw"
					raw[$part]=$fd
					volumes_raw "$part" "$fd"
					whys[$part]=$WHY
					mv -f "$WORK/tar.log" "$WORK/tar.$part.log" 2>/dev/null || : >"$WORK/tar.$part.log"
				elif volumes_pack "$part" "$base"; then
					ready[$part]=1
				fi
			done
			still_frozen || woke=1 STUCK="служба проснулась, пока снималась копия"
		else
			woke=1
		fi
		thaw
		((woke)) || break
		for part in "${!raw[@]}"; do fd=${raw[$part]} && exec {fd}>&-; done
		raw=() ready=()
		rm -f "$base".{db,data}.tar.gz.part
		note "${STUCK}, пробуем ещё раз"
	done
	[[ -z $FOREIGN ]] || note "внимание: в эти же тома пишет контейнер, запущенный не Airlok (${FOREIGN}): его файлы в копии могут быть не дописаны"
	for part in db data; do
		if [[ -n ${raw[$part]:-} ]]; then
			fd=${raw[$part]}
			[[ -z ${whys[$part]} ]] || vols seal "$PICK" "$part" "/dev/fd/$fd" "${whys[$part]}" "$WORK/tar.$part.log"
			[[ -z $(vols dirs "$PICK" "$part") ]] || ! volumes_pack "$part" "$base" "/dev/fd/$fd" || ready[$part]=1
			exec {fd}>&-
		fi
		volumes_ready "$part" "$base.$part.tar.gz" "${ready[$part]:-0}" "$( ((!woke)) || echo "$STUCK")"
	done
}

# volumes_pack ЧАСТЬ ОСНОВА [ФАЙЛ] — сжатый архив в ОСНОВА.ЧАСТЬ.tar.gz.part: из рабочего файла, а без него — с диска, пока приложение заморожено. Не поместился —
# без последнего, самого большого тома, и так пока есть от чего отказаться.
volumes_pack() {
	local out=$2.$1.tar.gz.part from=${3:-} room rc why
	while [[ -n $(vols dirs "$PICK" "$1") ]]; do
		room=$(disk_room "$(dirname "$out")") why=no_space rc=2
		if ((${STORE:-0} && room > STORE_MAX[$1])); then room=${STORE_MAX[$1]} why=too_big; fi
		[[ -n ${3:-} ]] || from=$(volumes_seconds)
		if [[ $from == /* ]] || ((from > 0)); then
			rc=0
			GZIP_FAST=1 write_gz "$out" "$room" volumes_stream "$1" "$from" || rc=$?
			((rc)) || return 0
			rm -f "$out"
		fi
		if [[ -z ${3:-} ]] && (($(volumes_seconds) <= 0)); then why=slow rc=2; fi
		((rc == 2)) && vols trim "$PICK" "$1" "$why" || return 1
	done
	return 1
}

# volumes_ready ЧАСТЬ ФАЙЛ 0|1 ПРИЧИНА — готовому архиву дать имя, а в состав копии записать, что вышло.
volumes_ready() {
	local size=0 line what="базы" missed
	[[ $1 == db ]] || what="остальные данные"
	if (($3)); then
		sync "$2.part" && mv -f "$2.part" "$2" && size=$(stat -c %s "$2")
	fi
	line=$(vols report "$PICK" "$1" "$size" "$4") || return 0
	[[ -z ${PARTS_FILE:-} ]] || printf '%s\n' "$line" >>"$PARTS_FILE" || true
	missed=$(vols missed "$PICK" "$1")
	((size == 0)) || ok "копия (${what}): $(mb "$size"), $2"
	[[ -z $missed ]] || note "в копию не вошло: ${missed}"
	if ((size)); then
		SAVED+=("$1")
		[[ -z ${AIRLOK_COPY_OUT:-} ]] || printf '%s %s\n' "$1" "$2" >>"$AIRLOK_COPY_OUT"
	elif [[ $line != *'"status":"absent"'* ]]; then
		LOST="копия не снялась (${what}): ${4:-${missed:-причина выше}}"
	fi
}

# volume_rm ТОМ airlok-restore|airlok-previous — только эти две папки и только в томах приложения: рядом лежат сами данные.
volume_rm() {
	[[ $1 == "${NAME:?}_"* && $1 != */* && $2 =~ ^airlok-(restore|previous)$ ]] || die "удаление вне томов приложения ${NAME}: $1/$2"
	rm -rf --one-file-system -- "${VOLUMES:?}/${1:?}/${2:?}"
}

# volumes_drop ПАПКА — убрать её из всех томов приложения. Не вышло — 1.
volumes_drop() {
	local path full rc=0
	for path in "$VOLUMES/${NAME}_"*"/$1"; do
		[[ -d $path ]] || continue
		full=${path%/*}
		volume_rm "${full##*/}" "$1" || rc=1
	done
	return "$rc"
}

# volumes_forget [all] — прежние данные после восстановления больше не нужны: прошли сутки или их сменили новые.
volumes_forget() {
	local file=$SHARED/undo.json
	[[ ${1:-} == all || ! -e $file ]] || (($(date +%s) - $(stat -c %Y "$file") > UNDO_KEEP)) || return 0
	volumes_drop airlok-previous || note "внимание: прежние данные приложения удалились не до конца: ${VOLUMES}/${NAME}_…/airlok-previous"
	rm -f "$file"
}

# volume_mounted ТОМ — его папка или что-то внутри неё лежит на отдельном диске: замена увела бы этот диск вместе с прежними данными.
volume_mounted() { awk -v dir="$VOLUMES/$1/_data" '$5 == dir || index($5, dir "/") == 1 {found = 1} END {exit !found}' /proc/self/mountinfo; }

# volumes_whole — приложение в состоянии, из которого его можно остановить и запустить снова.
volumes_whole() {
	parts_consistent && [[ ! -e $SHARED/switching ]] && ! compgen -G "$SHARED/owners/*=moving" >/dev/null ||
		die "публикация или перезапуск оборвались на середине. Опубликуйте приложение снова или перезапустите его, потом повторите. Данные остались прежними"
	volumes_who "$WORK/who" || die "Docker не ответил, какие контейнеры работают. Данные остались прежними"
	volumes_held "$(awk -F'\t' '$1 == "foreign" || $1 == "reader" {printf "%s%s", sep, $3; sep = ", "}' "$WORK/who")"
}

# volumes_held ИМЕНА — Docker не отдаёт том, пока он кому-то подключён, а чужой контейнер так и остался бы на прежних файлах.
volumes_held() { [[ -z $1 ]] || die "к данным приложения подключён контейнер, запущенный не Airlok: $1. Остановите его и повторите. Данные остались прежними"; }

# volumes_alive — службы, которые работают постоянно: разовые, сделавшие своё, повторять нельзя. Спрашивать, пока всё работает.
volumes_alive() {
	parts_settled
	mapfile -t ALIVE < <(parts get "$SHARED/parts.json" alive)
	((${#ALIVE[@]})) || die "не удалось узнать, какие службы запускать. Данные остались прежними"
}

# volumes_stop — остановить службы приложения, которые держат тома: та, что переживёт замену, писала бы в прежние файлы. Чужие контейнеры — в HELD.
volumes_stop() {
	local full ids names
	HELD=""
	compose stop >>"$SHARED/deploy.log" 2>&1 || true
	# Список для проверки раз в минуту: перезагрузись сервер сейчас, она подняла бы службы в обход нас.
	rm -f "$SHARED/running"
	while IFS= read -r full; do
		ids=$(docker ps -q --no-trunc --filter "volume=${NAME}_$full" --filter "label=com.docker.compose.project=$NAME") || return 1
		# shellcheck disable=SC2086 # id контейнеров без пробелов
		[[ -z $ids ]] || docker stop $ids >/dev/null 2>&1 || true
		ids=$(docker ps -q --filter "volume=${NAME}_$full" --filter "label=com.docker.compose.project=$NAME") && [[ -z $ids ]] || return 1
		names=$(docker ps --format '{{.Names}}' --filter "volume=${NAME}_$full") || return 1
		[[ -z $names || ", $HELD, " == *", ${names//$'\n'/, }, "* ]] || HELD+=${HELD:+, }${names//$'\n'/, }
	done < <(parts get "$SHARED/parts.json" volumes)
}

# volumes_run alive|all — запустить. all — вместе с разовыми службами: данные от другой версии, и миграции нужны снова.
volumes_run() {
	local log=$SHARED/deploy.log
	private_log "$log"
	install -d -m 700 "$WORK"
	: >"$SHARED/held" || true
	if [[ $1 == all ]]; then parts_up "$log" || return 1; else parts_up "$log" --no-deps "${ALIVE[@]}" || return 1; fi
	# После обрыва службы ещё могут останавливаться: решит start_again.
	((${CUT:-0})) || rm -f "$SHARED/held"
}

# volumes_start — запустить всё, что работает постоянно, и убедиться, что оно не гаснет после обрыва.
volumes_start() {
	start_again volumes_run alive || return 1
	rm -f "$SHARED/held"
}

# volumes_site СЕКУНДЫ — сайт отвечает и службы не падают. Нет — причина в WHY.
volumes_site() {
	local until=$((SECONDS + $1)) port="" path code=200 state="" bad
	[[ -z $(parts get "$SHARED/parts.json" site) ]] || port=$(cat "$SHARED/port" 2>/dev/null) || true
	path=$(release_health "$(readlink -f "$APP_DIR/current")")
	while :; do
		[[ -z $port ]] || code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${port}${path:-/}" || true)
		state=$(parts_state)
		! health_ok "$code" "$path" || ! parts_fine "$state" || return 0
		((SECONDS < until)) || break
		sleep 2
	done
	bad=$(parts_bad "$state" | awk -F'\t' '{printf "%sслужба %s: %s", sep, $1, $3; sep = "; "}')
	health_ok "$code" "$path" && [[ -z $bad ]] && return 0
	WHY=${bad:-сайт отвечает кодом ${code}}
	[[ -n $bad || $code != 000 ]] || WHY="сайт не ответил"
	return 1
}

# volumes_elsewhere — сайт отправляет посетителей на другой адрес: он записан в самих данных, как у WordPress. Печатает этот адрес.
volumes_elsewhere() {
	local domain to
	domain=$(awk '$1 == "server_name" {gsub(";", "", $2); print $2; exit}' "/etc/nginx/sites-enabled/airlok-${NAME}.conf" 2>/dev/null) || return 0
	[[ -n $domain && -f $SHARED/port ]] || return 0
	to=$(curl -s -o /dev/null -w '%{redirect_url}' --max-time 5 -H "Host: $domain" -H 'X-Forwarded-Proto: https' "http://127.0.0.1:$(<"$SHARED/port")/" | tr -cd '[:graph:]' | cut -c1-200)
	[[ ! $to =~ ^https?://([^/:]+) || ${BASH_REMATCH[1],,} == "${domain,,}" || ${BASH_REMATCH[1]} == 127.0.0.1 ]] || echo "${BASH_REMATCH[1]}"
}

# volumes_journal ШАГ — записать его вместе со всем, без чего работу не закончить другому процессу.
volumes_journal() { unfinished_save kind=volumes "phase=$1" "op=$OP" "run=$RUN" "services=${ALIVE[*]}" "stage=$STAGE_DIR" "volumes=${SWAP[*]}"; }

volume_swap() { python3 "$RECIPES_DIR/appdata.py" exchange "$VOLUMES/$1/_data" "$VOLUMES/$1/$STAGE_DIR/_data"; }

# volumes_switch — поменять данные на те, что лежат рядом, и запустить. OP — import, restore, undo (вернуть прежние) или redo (снова из копии); тома — в FULLS.
# Любой die отсюда возвращает то, что было.
volumes_switch() {
	local full strayed
	step "Замена данных"
	volumes_alive
	SWAP=()
	for full in "${FULLS[@]}"; do SWAP+=("$full:$(stat -c %i "$VOLUMES/$full/_data")"); done
	sync -f "$VOLUMES"
	volumes_journal replacing || die "не удалось записать шаг работы на диск. Данные остались прежними"
	recover_later
	parts_containers | vols resting "$SHARED" "$WORK/bases.json" || true
	volumes_stop || die "службы приложения не остановились. Данные остались прежними"
	# Появился уже после проверки в volumes_whole.
	volumes_held "$HELD"
	for full in "${FULLS[@]}"; do volume_swap "$full" || die "том ${full} не заменился. Данные остались прежними"; done
	sync -f "$VOLUMES"
	volumes_run "$RUN" || true
	parts_proven || die "${WHY}. Вернули прежние данные"
	if [[ $OP == import || $OP == restore ]]; then
		strayed=$(vols strayed "$WORK/plan.json" "$VOLUMES") || die "не удалось проверить, какие файлы открыла база. Вернули прежние данные"
		[[ -z $strayed ]] || die "PostgreSQL не нашёл файлы из копии и завёл новую пустую базу в ${strayed}. Проверьте PGDATA и то, куда подключён том. Вернули прежние данные"
	fi
	if [[ $OP == import ]]; then volumes_site 300 || die "с этими данными приложение не заработало: ${WHY}. Вернули прежние данные"; fi
	volumes_journal replaced || die "не удалось записать шаг работы на диск. Вернули прежние данные"
	volumes_finish
}

# volumes_first — рядом лежат данные, которые были до первого восстановления за эти сутки: второе их не стирает.
volumes_first() { [[ -e $SHARED/undo.json ]] && ! grep -q '"undone": true' "$SHARED/undo.json"; }

# volumes_finish — новые данные остаются, а прежние ещё сутки лежат рядом. Обрыв на середине не страшен: отложенное первым разом второй раз не трогаем.
volumes_finish() {
	local path full first=0
	! volumes_first || first=1
	if [[ $OP != undo && $OP != redo ]]; then
		for path in "$VOLUMES/${NAME}_"*; do
			full=${path##*/}
			if [[ -d $path/airlok-restore ]]; then
				if ((first)) && [[ -d $path/airlok-previous ]]; then
					volume_rm "$full" airlok-restore
				else
					[[ ! -d $path/airlok-previous ]] || volume_rm "$full" airlok-previous
					mv -T "$path/airlok-restore" "$path/airlok-previous" || return 1
				fi
			elif ((!first)) && [[ " ${SWAP[*]%:*} " != *" $full "* && -d $path/airlok-previous ]]; then
				volume_rm "$full" airlok-previous
			fi
		done
	fi
	vols keep "$SHARED" "$VOLUMES" "$OP" "${SWAP[@]%:*}" || return 1
	unfinished_done
	# Базы эти файлы открыли: копия на случай, если не откроют, больше не нужна.
	rm -f "$SHARED/keep-copy"
	REPLACED=1
}

# volumes_settle — закончить или отменить то, что оборвалось (settle в app-data.sh).
volumes_settle() {
	local pair full now phase
	phase=$(unfinished phase)
	OP=$(unfinished op) RUN=$(unfinished run) STAGE_DIR=$(unfinished stage)
	read -ra ALIVE <<<"$(unfinished services)"
	read -ra SWAP <<<"$(unfinished volumes)"
	case $phase in
	unpacking)
		volumes_drop airlok-restore
		unfinished_resume || return 1
		return 0
		;;
	replacing)
		volumes_stop || return 1
		for pair in "${SWAP[@]}"; do
			full=${pair%:*}
			now=$(stat -c %i "$VOLUMES/$full/_data") || return 1
			[[ $now == "${pair##*:}" ]] || volume_swap "$full" || return 1
		done
		sync -f "$VOLUMES"
		# Сначала место: распакованное могло занять весь диск, и ни записать шаг, ни запустить службы было бы не на чем. Повторить этот шаг не страшно:
		# прежние папки уже на месте.
		[[ $STAGE_DIR == airlok-previous ]] || volumes_drop airlok-restore
		# Разовые службы могли запуститься на данных из копии и упасть. На прежних данных они своё уже сделали.
		parts_drop_done "$SHARED/parts.json"
		RUN=alive
		volumes_journal start || echo "шаг работы на диск не записался: проверьте, есть ли место"
		;;
	replaced)
		! volumes_run "$RUN" || rm -f "$SHARED/held"
		volumes_finish || return 1
		return 0
		;;
	esac
	volumes_start || return 1
	[[ $STAGE_DIR == airlok-previous ]] || volumes_drop airlok-restore
	unfinished_done
}

# volumes_put import|restore 0|1 ЧАСТЬ=АРХИВ… — заменить тома содержимым архивов; 1 — архивы временные, место от них нужно сразу. Заметки для итога — в SAID.
volumes_put() {
	local spent=$2 plan=$WORK/plan.json out name fresh arg first repeated=0
	OP=$1 STAGE_DIR=airlok-restore RUN=alive ALIVE=() SWAP=() FULLS=() SAID=""
	shift 2
	volumes_whole
	volumes_forget
	volumes_drop airlok-restore || die "не удалось убрать остатки прошлого восстановления. Данные остались прежними"
	unfinished_save kind=volumes phase=unpacking "op=$OP" stage=airlok-restore "$(unfinished_then)" || die "не удалось записать шаг работы на диск. Данные остались прежними"
	recover_later
	out=$(vols plan "$SHARED" "$NAME" "$VOLUMES" "$(id -u "app-$NAME"):$(id -g "app-$NAME")" "$OP" "$plan" "$@" 2>&1 >"$WORK/rows") || die "${out}. Данные остались прежними"
	while IFS=$'\t' read -r name fresh; do
		FULLS+=("${NAME}_$name")
		[[ $fresh != 1 ]] || docker volume create --label "com.docker.compose.project=$NAME" --label "com.docker.compose.volume=$name" "${NAME}_$name" >/dev/null ||
			die "не удалось завести том ${name}. Данные остались прежними"
		# Папку стёрли, а Docker том помнит и заново её не создаёт.
		[[ $fresh != 1 || -d $VOLUMES/${NAME}_$name/_data ]] || install -d -m 755 "$VOLUMES/${NAME}_$name/_data" || die "не удалось завести папку тома ${name}. Данные остались прежними"
		! volume_mounted "${NAME}_$name" || die "том ${name} или папка в нём лежит на отдельном диске, и заменить его целиком нельзя. Данные остались прежними"
	done <"$WORK/rows"
	step "Распаковка"
	for arg in "$@"; do
		out=$(vols unpack "$plan" "${arg%%=*}" "${arg#*=}" "$VOLUMES" "$(disk_room "$VOLUMES")" 2>&1) || die "копия не подошла: ${out}. Данные остались прежними"
		[[ -z $out ]] || note "$out"
		((!spent)) || : >"${arg#*=}"
	done
	first=$VOLUMES/${FULLS[0]}/airlok-restore
	mkdir "$first/.a" "$first/.b" && python3 "$RECIPES_DIR/appdata.py" exchange "$first/.a" "$first/.b" ||
		die "файловая система сервера не умеет менять папки местами. Данные остались прежними. Напишите в поддержку: https://app.airlok.ru/support"
	rmdir "$first/.a" "$first/.b"
	ok "архив целый"
	while IFS= read -r name; do
		note "внимание: $name"
		SAID+="${SAID:+; }$name"
	done < <(vols notes "$plan")
	RUN=$(vols run "$plan")
	! volumes_first || repeated=1
	volumes_switch
	ok "данные заменены копией от $(vols label "$plan")"
	((!repeated)) || note "рядом остались данные, которые были до первого восстановления за эти сутки. То, что записано между восстановлениями, не сохранилось"
}

# volumes_undo — вернуть данные, которые были до восстановления. Восстановленные остаются на их месте, и второй вызов снова поставит их.
volumes_undo() {
	local plan=$WORK/plan.json out name
	STAGE_DIR=airlok-previous ALIVE=() SWAP=() FULLS=() SAID=""
	volumes_whole
	out=$(vols undo "$SHARED" "$NAME" "$VOLUMES" "$(id -u "app-$NAME"):$(id -g "app-$NAME")" "$plan" 2>&1 >"$WORK/rows") || die "$out"
	while IFS=$'\t' read -r name _; do
		[[ -d $VOLUMES/${NAME}_$name/airlok-previous/_data ]] || die "прежних данных на сервере уже нет: том ${name}"
		! volume_mounted "${NAME}_$name" || die "в томе ${name} лежит отдельный диск, и заменить его целиком нельзя. Данные остались прежними"
		FULLS+=("${NAME}_$name")
	done <"$WORK/rows"
	OP=$(vols op "$plan") RUN=$(vols run "$plan")
	# После восстановления том могла занять служба с другим пользователем: прежние файлы были бы ей чужими.
	vols reown "$plan" "$VOLUMES" || die "не удалось передать прежние данные нынешним службам. Данные остались прежними"
	SAYS="прежние данные возвращены"
	[[ $OP == undo ]] || SAYS="снова поставлены данные из копии"
	volumes_switch
	ok "данные заменены"
}

# volumes_result — итог для человека: заработал ли сайт с новыми данными и всё, о чём предупреждали по дороге.
volumes_result() {
	local to but="" advice=""
	case $OP in
	undo) advice=". Данные из копии отложены на сутки: та же команда поставит их снова" ;;
	redo) advice=". Прежние отложены на сутки: та же команда вернёт их" ;;
	esac
	if ! volumes_site 180; then
		but="приложение с ними не работает: ${WHY}"
		[[ -z $(parts get "$SHARED/parts.json" site) ]] || but="сайт с ними не отвечает: ${WHY}"
		[[ $OP != restore ]] || advice=". Прежние данные целы ещё сутки, вернуть их: sudo airlokctl backup undo ${NAME}"
	else
		to=$(volumes_elsewhere)
		[[ -z $to ]] || but="сайт отправляет посетителей на ${to}: этот адрес записан в самих данных. Подключите этот домен к приложению или поправьте адрес в настройках сайта"
	fi
	[[ -z $SAID ]] || but+="${but:+; }${SAID}"
	REPLACED=""
	[[ -z $but ]] && but=", приложение работает" || but=", но $but"
	printf 'Готово: %s%s%s\n' "$SAYS" "$but" "$advice"
}

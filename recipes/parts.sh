# Приложение из compose: сборка и скачивание образов, запуск всех служб, ожидание, откат. Подключается через source в app-deploy.sh,
# app-restart.sh и healthcheck.sh; данными занимается parts.py. От остальных такое приложение отличает shared/parts.json.
# shellcheck shell=bash disable=SC2034 # часть переменных читают функции app-deploy.sh и lib.sh

# Сколько ждать образ, запуск служб по порядку (с ожиданием базы и миграций) и первого ответа сайта.
PARTS_PULL_WAIT=1800
PARTS_UP_WAIT=900
PARTS_WAIT=300
# Столько прощаем падения. С новыми томами — дольше: приложение часто не дожидается, пока база впервые создаст свои файлы.
PARTS_GRACE=30
PARTS_FIRST_GRACE=90
# Порт, который назвал автор, ждём столько, прежде чем искать другой: первым часто открывается отладчик или метрики.
PARTS_PORT_GRACE=60
# А порт, на котором вместо страницы ошибка, — только под конец: на нём бывает служебный адрес, а сайт ещё запускается.
PARTS_LAST_CHANCE=100
PARTS_BACK_WAIT=90
# Служба, которую открывают в браузере, назвал ли автор её порт и какие порты сайтом не бывают.
SITE_SERVICE="" SITE_NAMED=0
SIDE_PORTS="22 443 2345 4443 5005 5858 8443 9229 9230 50051"
# Метка образов этого выпуска; у каждой службы свой, МЕТКА.СЛУЖБА.
IMAGE_TAG=""
# Тома, файлы которых пора отдать другому (parts_volumes): том, новый владелец, путь в контейнере, образ.
CHANGED=()
# Имя образа, которое на время скачивания отобрали у владельца сервера (pull_image).
OWN_IMAGE=""

# has_parts [ИМЯ] — приложение запущено из compose.
has_parts() { [[ -f ${1:+$APPS_ROOT/}${1:-$APP_DIR}/shared/parts.json ]]; }

parts() { python3 "$RECIPES_DIR/parts.py" "$@"; }

# parts_work — временная папка публикации: в плане и в нашем compose.yml есть значения переменных. В /run — чтобы не пережила перезагрузку.
parts_work() {
	WORK=$(mktemp -d -p "${PARTS_RUN:-/run}" airlok-parts.XXXXXX) || die "не удалось создать временную папку"
	# У публикации и перезапуска свои ловушки, и папку убирают они; эта — для отказа до них.
	[[ -n $(trap -p EXIT) ]] || trap 'rm -rf "$WORK"' EXIT
	export AIRLOK_PLAN_FILE=$WORK/plan.json AIRLOK_KNOWN_PARTS=$APP_DIR/shared/parts.json
	export AIRLOK_ENV_FILES=$APP_DIR/shared/user.env:${AIRLOK_PANEL_ENV:-$APP_DIR/shared/panel.env}
}

# parts_containers — docker inspect контейнеров приложения.
parts_containers() {
	local ids=()
	mapfile -t ids < <(compose ps -aq 2>/dev/null)
	if ((${#ids[@]})); then docker inspect "${ids[@]}" 2>/dev/null || echo '[]'; else echo '[]'; fi
}

# parts_state — службы, с которыми что-то не так: «служба<TAB>вид<TAB>причина» (parts.py state).
parts_state() { parts_containers | parts state "$APP_DIR/shared/parts.json"; }

# parts_bad — только те, что не работают.
parts_bad() { awk -F'\t' '$2 == "down" || $2 == "waiting"' <<<"$1"; }

# parts_fine — все службы работают или сделали своё.
parts_fine() { awk -F'\t' '$2 !~ /^(ended|done|unhealthy)?$/ {exit 1}' <<<"$1"; }

# put ОТКУДА КУДА — заменить файл целиком или никак: на заполненном диске обычная копия сначала обнулила бы прежний.
put() {
	install -m 600 "$1" "$2.new" && sync "$2.new" && mv -f "$2.new" "$2" && return 0
	rm -f "$2.new"
	return 1
}

# parts_build — образы служб, которые собираются из кода проекта, по очереди: сборке хватает памяти, пока она одна.
parts_build() {
	local fields=() i=0 n=0 total=0 service log why
	mapfile -d '' -t fields < <(parts builds "$WORK")
	while ((i < ${#fields[@]})); do i=$((i + 6 + fields[i + 5])) total=$((total + 1)); done
	((total)) || note "собирать нечего: все образы готовые"
	for ((i = 0; i < ${#fields[@]}; i += 6 + ${#PART_ARGS[@]})); do
		service=${fields[i]} n=$((n + 1))
		DOCKER_CONTEXT=${fields[i + 1]} DOCKER_FILE=${fields[i + 2]} DOCKER_TARGET=${fields[i + 3]}
		PART_PRIVATE=${fields[i + 4]} PART_ARGS=("${fields[@]:i+6:fields[i+5]}")
		RUN_IMAGE=${IMAGE_TAG}.$service
		note "служба ${service}: ${DOCKER_FILE}"
		stage build "${service}, ${n} из ${total}"
		log=${RELEASE}.$service.build.log
		private_log "$log"
		if ! build_image "$log"; then
			[[ ${AIRLOK_BUILD_OUTPUT:-} == 1 ]] || tail -30 "$log" >&2
			why=$(memory_out "$log") || why="сборка по ${DOCKER_FILE} не удалась$(hub_hint "$log")"
			FAILED="служба ${service}: ${why}. Полный лог: ${log}"
			return 1
		fi
		open_home
		ok "служба ${service}: образ собран"
	done
}

# open_home — домашняя папка в образе часто закрыта для всех, кроме хозяина (/root, а в новых Debian и Ubuntu и /home/ИМЯ), а туда кладут программу, её
# пакеты (~/.local) или данные. Служба работает от пользователя приложения, поэтому пускаем его туда читать: ещё одним слоем поверх образа.
open_home() {
	local user raw home probe=airlok-probe-$APP_NAME
	raw=$(release_image _raw)
	user=$(docker image inspect -f '{{.Config.User}}' "$RUN_IMAGE" 2>/dev/null) || return 0
	user=${user:-root}
	docker rm -fv "$probe" >/dev/null 2>&1 || true
	probe_create "$RUN_IMAGE" 2>/dev/null || return 0
	home=$(image_users | parts home "$user") || home=""
	docker rm -fv "$probe" >/dev/null 2>&1 || true
	[[ $home =~ ^(/[A-Za-z0-9_.-]+)+$ && $user =~ ^[A-Za-z0-9_.:-]+$ ]] && docker tag "$RUN_IMAGE" "$raw" || return 0
	# Не вышло — остаётся образ без этого слоя: в образе, где нет chmod, нет и программ в домашней папке.
	printf 'FROM %s\nUSER root\nRUN ["chmod", "go+rx", "%s"]\nUSER %s\n' "$raw" "$home" "$user" |
		docker build "${BUILD_PARENT[@]}" --network none -q -t "$RUN_IMAGE" - >/dev/null 2>&1 || true
	docker image rm "$raw" >/dev/null 2>&1 || true
}

# parts_images — есть ли на сервере все образы этой сборки.
parts_images() {
	local fields=() i
	mapfile -d '' -t fields < <(parts builds "$WORK")
	for ((i = 0; i < ${#fields[@]}; i += 6 + fields[i + 5])); do
		docker image inspect "${IMAGE_TAG}.${fields[i]}" >/dev/null 2>&1 || return 1
	done
}

# parts_same — в выпуск код попадает без .git, node_modules и ссылок наружу. План строился по исходникам, поэтому проверяем, что по выпуску
# он тот же: из него же план построит и перезапуск.
parts_same() {
	local kept=$WORK/source.json why
	mv "$WORK/plan.json" "$kept"
	why=$(python3 "$RECIPES_DIR/manifest.py" "$RELEASE" 2>&1 >/dev/null) || die "${why#Ошибка: }"
	cmp -s "$kept" "$WORK/plan.json" || die "compose ссылается на папки, которые в публикацию не попадают (.git, node_modules, .next, .venv или ссылка за пределы проекта): уберите эти подключения"
}

# parts_secrets — значения из compose для secretmask.py. До сборки: напечатать их может и она. И отдельным файлом, пока новая версия не
# заработала: прежняя живёт со своими.
parts_secrets() {
	parts secrets "$WORK" "$RELEASE" >"$WORK/parts.env" || die "не удалось собрать список секретов приложения — причина выше"
	install -m 600 "$WORK/parts.env" "$APP_DIR/shared/parts.next.env"
}

# pull_image ОБРАЗ — скачать готовый образ; в PULLED — его точная версия. Второй раз — уже по ней: иначе Docker забыл бы её, как только под
# тем же именем выйдет новый образ, и ни откатиться, ни перезапуститься было бы не на чем. Если имя появилось на сервере не от нас, возвращаем
# его прежнему образу: владелец мог собрать его сам. Что скачали мы, помнит shared/pulled (drop_pulled).
pull_image() {
	local image=$1 repo=${1%%@*} own digest
	PULLED=""
	if [[ $image != *@* ]] && ! grep -qsxF -- "$image" "$APPS_ROOT"/*/shared/pulled; then
		! docker tag "$image" "$(release_image _own)" 2>/dev/null || OWN_IMAGE=$image
	fi
	own=$OWN_IMAGE
	if docker_pull "$image" && digest=$(sed -n 's/^Digest: //p' "$WORK/pull.log") && [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
		[[ ${repo##*/} != *:* ]] || repo=${repo%:*}
		! docker_pull "$repo@$digest" || PULLED=$repo@$digest
	fi
	own_back
	[[ -n $PULLED ]] || return 1
	{ [[ -n $own || $image == *@* ]] || echo "$image"; echo "$PULLED"; } >>"$APP_DIR/shared/pulled"
}

# own_back — вернуть имя образу владельца, в том числе когда скачивание остановили.
own_back() {
	local own
	[[ -n $OWN_IMAGE ]] || return 0
	own=$(release_image _own)
	{ docker tag "$own" "$OWN_IMAGE" && docker image rm "$own"; } >/dev/null 2>&1 || true
	OWN_IMAGE=""
}

# В фоне: остановка публикации не ждёт, пока образ скачается.
docker_pull() {
	timeout "$PARTS_PULL_WAIT" docker pull "$1" >"$WORK/pull.log" 2>&1 &
	wait $!
}

# parts_pull — готовые образы. Скачиваем каждый раз: под тем же именем на сервере мог лежать образ, который владелец собрал для себя, и
# проект получил бы его. Дальше имеем дело с точной версией: откат вернёт её же, а не то, что тем временем вышло под именем latest. Возврат к
# прошлой версии из дашборда — обычная публикация готового выпуска, и образы ему нужны те, с которыми он работал.
parts_pull() {
	local fields=() i image before keep ref log=$APP_DIR/shared/deploy.log back=${RELEASE}.parts.json
	private_log "$log"
	((REUSED)) && [[ ! -e ${RELEASE}.untried && $RELEASE != "$(readlink -f "$APP_DIR/current")" ]] || back=""
	mapfile -d '' -t fields < <(parts ready "$WORK" "$APP_DIR/shared/parts.json" "$back")
	: >"$WORK/pins"
	((${#fields[@]} == 0)) || step "Готовые образы"
	for ((i = 0; i < ${#fields[@]}; i += 3)); do
		image=${fields[i]} before=${fields[i + 1]} keep=${fields[i + 2]} ref=""
		if [[ -n $before ]] && ! docker image inspect "$before" >/dev/null 2>&1; then
			if [[ $keep != 0 ]] && docker_pull "$before"; then
				echo "$before" >>"$APP_DIR/shared/pulled"
			elif [[ $keep == 1 ]]; then
				die "не скачался прежний образ базы ${before}: $(tail -1 "$WORK/pull.log" | cut -c1-300). В compose у неё нет версии (${image}), а новая может не открыть прежние данные: повторите позже или укажите версию"
			else
				before=""
			fi
		fi
		if [[ -n $before && $keep != 0 ]]; then
			ref=$before
			if [[ $keep == 1 ]]; then
				note "${image}: остаёмся на прежнем образе. В имени нет версии, а новая версия базы может не открыть её данные"
			elif [[ $keep == 2 ]]; then
				note "${image}: берём образ, с которым эта версия работала"
			fi
		else
			stage build "скачиваем ${image}, $((i / 3 + 1)) из $((${#fields[@]} / 3))"
			if pull_image "$image"; then
				ref=$PULLED
			else
				cat "$WORK/pull.log" >>"$log"
				[[ -n $before ]] || die "образ ${image} не скачался: $(tail -1 "$WORK/pull.log" | cut -c1-300)$(hub_hint "$WORK/pull.log"). Если этот образ собирается из кода проекта, добавьте службе build: ."
				note "образ ${image} обновить не удалось, берём прежний"
				ref=$before
			fi
		fi
		printf '%s\t%s\n' "$image" "$ref" >>"$WORK/pins"
	done
}

# parts_pins — образы работающей версии: перезапуск их не обновляет.
parts_pins() {
	python3 -I -c 'import json, sys
for s in json.load(open(sys.argv[1]))["services"].values():
    if not s["built"]: print(s["source"], s["image"], sep="\t")' "$APP_DIR/shared/parts.json" >"$WORK/pins"
}

# parts_inspect — что объявили сами образы: порт, папки с данными и папки, куда программа пишет.
parts_inspect() {
	local service built ref why
	install -d -m 700 "$WORK/images" "$WORK/writable" "$WORK/templates" "$WORK/passwd"
	why=$(parts refs "$WORK" 2>&1 >"$WORK/refs") || die "$why"
	while IFS=$'\t' read -r service built ref; do
		[[ $built == 0 ]] || ref=${IMAGE_TAG}.$ref
		docker image inspect "$ref" >"$WORK/images/$service.json" 2>/dev/null || die "образа службы ${service} нет на сервере: опубликуйте приложение заново"
		[[ $built == 0 ]] && continue
		RUN_IMAGE=$ref
		writable_dirs
		printf '%s\n' "$WRITABLE_DIRS" >"$WORK/writable/$service"
		printf '%s\n' "$IMAGE_USERS" >"$WORK/passwd/$service"
		((!HAS_TEMPLATES)) || touch "$WORK/templates/$service"
	done <"$WORK/refs"
	read -r LISTEN_PORT SITE_SERVICE SITE_NAMED < <(parts site "$WORK") || true
	known_port
	[[ $APP_KIND != web ]] || note "сайт — служба ${SITE_SERVICE}, порт ${LISTEN_PORT}"
}

# parts_slice — общий предел памяти на все службы приложения и ещё один — на все такие приложения сервера: чужой compose не должен оставить
# без памяти nginx, SSH и соседей. В имени группы дефис означал бы вложенность: my-shop попало бы внутрь приложения my.
parts_slice() {
	PARTS_SLICE="" PARTS_MEMORY=$(awk '/^MemTotal:/{print int($2 / 1024 * 3 / 4)}' /proc/meminfo)
	[[ $(docker info -f '{{.CgroupDriver}} {{.CgroupVersion}}' 2>/dev/null) == "systemd 2" ]] || return 0
	local name=airlokapps-${APP_NAME//-/_}.slice changed=0 max=75% swap
	((!MEMORY_MB || MEMORY_MB >= PARTS_MEMORY)) || max=${MEMORY_MB}M
	swap=$(awk '/^SwapTotal:/ && $2 {printf "MemorySwapMax=%dM", $2 / 1024 / 2}' /proc/meminfo)
	printf '[Unit]\nDescription=Приложения Airlok из compose\n\n[Slice]\nMemoryMax=85%%\nTasksMax=16384\nCPUWeight=50\n' |
		write_if_changed /etc/systemd/system/airlokapps.slice 0644 && changed=1
	printf '[Unit]\nDescription=Приложение %s\n\n[Slice]\nMemoryMax=%s\nTasksMax=8192\n%s\n' "$APP_NAME" "$max" "$swap" |
		write_if_changed "/etc/systemd/system/$name" 0644 && changed=1
	((!changed)) || systemctl daemon-reload
	systemctl start "$name" || { note "не запустился ${name}: у приложения не будет общего предела памяти" && return 0; }
	PARTS_SLICE=$name
}

# parts_render — наш compose.yml в рабочей папке. Прежний пока не трогаем.
parts_render() {
	local why note
	install -d -m 700 "$APP_DIR/shared/files"
	why=$(parts render "$WORK" "$APP_DIR/shared/files" "name=$APP_NAME" "release=$RELEASE" "release_id=$(basename "$RELEASE")" "uid=$APP_UID" "gid=$APP_GID" \
		"port=${APP_PORT:-0}" "site_port=${LISTEN_PORT:-0}" "memory_mb=$((MEMORY_MB && MEMORY_MB < PARTS_MEMORY ? MEMORY_MB : PARTS_MEMORY))" "slice=$PARTS_SLICE" \
		"tag=$IMAGE_TAG" "known=$APP_DIR/shared/parts.json" 2>&1 >"$WORK/notes") || die "${why:-не удалось собрать compose.yml приложения}"
	while IFS= read -r note; do note "внимание: $note"; done <"$WORK/notes"
	: >"$WORK/notes"
	docker compose -f "$WORK/compose.yml" -p "$APP_NAME" --env-file /dev/null --project-directory "$APP_DIR" config --format json 2>"$WORK/config.log" </dev/null |
		parts check "$WORK" "$RELEASE" "$APP_DIR/shared/files" || die "проверка compose.yml приложения не прошла, службы не запускаем: $(tail -1 "$WORK/config.log" | cut -c1-300)"
}

# volume_path ТОМ — где лежат его файлы.
volume_path() {
	local path
	path=$(docker volume inspect -f '{{.Mountpoint}}' "$1") && [[ -d $path && ! -L $path ]] && echo "$path"
}

# volume_from ТОМ ПУТЬ ОБРАЗ — положить в пустой том то, что лежит в образе по этому пути, вместе с владельцем: так делает сам Docker при
# создании контейнера.
volume_from() {
	local probe=airlok-probe-$APP_NAME
	docker rm -fv "$probe" >/dev/null 2>&1 || true
	probe_create -v "$1:$2" "$3" || return 1
	# С -v: остальные папки, которые образ объявил данными, Docker завёл безымянными томами.
	docker rm -v "$probe" >/dev/null
}

# owner_of ТОМ — чьи сейчас его файлы (parts.py owners); moving — владельца меняли и не закончили. Записано именем пустого файла в shared/owners:
# переименовать его можно и на заполненном диске.
owner_of() {
	local file
	for file in "$APP_DIR/shared/owners/$1="*; do
		[[ ! -e $file ]] || echo "${file##*=}"
	done
}

# owner_set ТОМ ЧЕЙ
owner_set() {
	local was dir=$APP_DIR/shared/owners
	was=$(owner_of "$1")
	if [[ -z $was ]]; then
		install -d -m 700 "$dir" && : >"$dir/$1=$2"
	elif [[ $was != "$2" ]]; then
		mv -f "$dir/$1=$was" "$dir/$1=$2"
	fi
}

# parts_volumes — завести новые тома. Собранная служба работает не от root, поэтому свой том получает во владение; начальные файлы из
# проекта заменяют то, что положил образ. Ссылки в них остаются ссылками, а путь к ним проверил composefile.py. Том, который уже есть, не
# трогаем: если писать в него теперь будет другая служба, он попадёт в CHANGED.
parts_volumes() {
	local fields=() i j count name own was seed fresh full path owner known there labels
	CHANGED=()
	parts_leftovers
	# Одним списком: сбой Docker в ответ на вопрос об одном томе сошёл бы за «тома нет», и начальные файлы легли бы поверх данных.
	there=$'\n'$(docker volume ls -q)$'\n' || return 1
	known=$'\n'$(! has_parts || parts get "$APP_DIR/shared/parts.json" volumes)$'\n'$(sed "s/^${APP_NAME}_//" "$APP_DIR/shared/volumes.new" 2>/dev/null)$'\n'
	mapfile -d '' -t fields < <(parts volumes "$WORK")
	for ((i = 0; i < ${#fields[@]}; i += 5 + 2 * count)); do
		name=${fields[i]} own=${fields[i + 1]} seed=${fields[i + 2]} fresh=${fields[i + 3]} count=${fields[i + 4]}
		full=${APP_NAME}_$name
		if [[ $there == *$'\n'"$full"$'\n'* ]]; then
			if [[ $fresh == 1 || $known == *$'\n'"$name"$'\n'* ]]; then
				was=$(owner_of "$full")
				[[ $fresh == 1 || ${was:-image} == "$own" ]] || CHANGED+=("$full" "$own" "${fields[@]:i+5:2}")
				continue
			fi
			FAILED="на сервере уже есть том Docker ${full}, который создал не Airlok: в нём могут быть чужие данные. Создайте приложение под другим именем или удалите том сами, если он точно не нужен: docker volume rm ${full}"
			return 1
		fi
		printf '%s\n' "$full" >>"$APP_DIR/shared/volumes.new"
		labels=(--label "com.docker.compose.project=$APP_NAME" --label "com.docker.compose.volume=$name")
		((!fresh)) || labels+=(--label airlok.fresh=1)
		docker volume create "${labels[@]}" "$full" >/dev/null || return 1
		path=$(volume_path "$full") || return 1
		for ((j = i + 5; j < i + 5 + 2 * count; j += 2)); do
			volume_from "$full" "${fields[@]:j:2}" || return 1
			[[ -z $(find "$path" -mindepth 1 -print -quit) ]] || break
		done
		owner=$(stat -c %u:%g "$path") || return 1
		case $own in
		app) owner=$APP_UID:$APP_GID ;;
		*:*) [[ $owner != 0:0 || -n $(find "$path" -mindepth 1 -print -quit) ]] || owner=$own ;;
		esac
		if [[ -n $seed ]]; then
			find "$path" -mindepth 1 -delete && cp -dR -- "$RELEASE/$seed/." "$path/" || return 1
		fi
		[[ $own == image && -z $seed ]] || chown -hR "$owner" "$path" || return 1
		((fresh)) || owner_set "$full" "$own" || return 1
	done
}

# parts_owners ЛОГ — отдать тома из CHANGED тем, кто пишет в них теперь: собранная служба работает от пользователя приложения, готовый образ — от
# своего, и чужих файлов они не изменят. У файлов в одном томе хозяева бывают разные, поэтому прежних помним, пока новая версия не заработает.
parts_owners() {
	local i full own was path owner probe=airlok-probe-$APP_NAME dir=$APP_DIR/shared/owners
	((${#CHANGED[@]})) || return 0
	[[ ! -f $APP_DIR/compose.yml ]] || compose stop >>"$1" 2>&1 || return 1
	for ((i = 0; i < ${#CHANGED[@]}; i += 4)); do
		full=${CHANGED[i]} own=${CHANGED[i + 1]}
		path=$(volume_path "$full") || return 1
		was=$(owner_of "$full")
		[[ ${was:-moving} == moving ]] || parts owners-save "$path" "$dir/$full@$was" || return 1
		owner_set "$full" moving || return 1
		if [[ -e $dir/$full@$own ]]; then
			parts owners-load "$path" "$dir/$full@$own" || return 1
		else
			owner=$own
			case $own in
			app) owner=$APP_UID:$APP_GID ;;
			image)
				# Какого владельца задал бы образ, видно по новому тому.
				docker volume create "$probe" >/dev/null && volume_from "$probe" "${CHANGED[@]:i+2:2}" && owner=$(stat -c %u:%g "$(volume_path "$probe")") || owner=""
				docker volume rm "$probe" >/dev/null 2>&1 || true
				;;
			esac
			[[ -n $owner ]] && chown -hR "$owner" "$path" || return 1
		fi
		owner_set "$full" "$own" || return 1
	done
}

# parts_others ФАЙЛ — в CHANGED тома, которые сейчас не у тех, у кого они при версии из этого parts.json.
parts_others() {
	local name own full
	CHANGED=()
	while IFS=$'\t' read -r name own; do
		full=${APP_NAME}_$name
		[[ $(owner_of "$full") =~ ^("$own")?$ ]] || CHANGED+=("$full" "$own" "" "")
	done < <(parts owners "$1")
}

# parts_owners_back ЛОГ — вернуть тома владельцам, которые были у них при прежней версии.
parts_owners_back() {
	parts_others "$APP_DIR/shared/parts.prev.json"
	if parts_owners "$1"; then
		rm -f "$APP_DIR/shared/owners/"*@*
	else
		note "внимание: владельцев файлов в томах вернуть не удалось, причина в $1 на сервере"
	fi
}

# parts_running — службы приложения, которые сейчас работают.
parts_running() {
	docker ps --filter "label=com.docker.compose.project=$APP_NAME" --filter "label=com.docker.compose.project.working_dir=$APP_DIR" \
		--format '{{.Label "com.docker.compose.service"}}' | sort
}

# parts_halfway — смену версии оборвали, когда службы или файлы в томах были уже от новой: запускать их в обход её порядка нельзя.
parts_halfway() {
	[[ -e $APP_DIR/shared/switching ]] || return 1
	parts_consistent || return 0
	parts_others "$APP_DIR/shared/parts.json"
	((${#CHANGED[@]}))
}

# parts_revive — поднять службы, которые работали до перезагрузки сервера или перезапуска Docker. Службу без restart, например фоновый обработчик, он
# сам не поднимет: она вышла без ошибки, когда её попросили, и для него это то же, что разовая, сделавшая своё. Что работало, смотрит проверка раз в минуту.
parts_revive() {
	local file=$APP_DIR/shared/running daemon was="" now name text names=()
	! parts_halfway || return 0
	daemon=$(stat -c %Y /run/docker.pid 2>/dev/null) && now=$(parts_running) || return 0
	# Docker уже останавливается — его службы тоже, и список был бы неполным.
	systemctl is-active -q docker || return 0
	[[ ! -f $file ]] || { read -r was && mapfile -t names; } <"$file" || true
	if [[ -n $was && $was != "$daemon" ]]; then
		for name in "${names[@]}"; do
			[[ -z $name || $'\n'$now$'\n' == *$'\n'"$name"$'\n'* ]] || docker start "${APP_NAME}_$name" >/dev/null 2>&1 || true
		done
		now=$(parts_running) || return 0
	fi
	text=$daemon$'\n'$now
	[[ $text == "$(cat "$file" 2>/dev/null)" ]] || echo "$text" >"$file" || true
}

# parts_noted — запомнить для parts_revive службы новой версии, пока current указывает на прежнюю: перезагрузка сервера сразу после его смены
# застала бы здесь прежний список, и остановленная фоновая служба сошла бы за разовую.
parts_noted() {
	local daemon now
	daemon=$(stat -c %Y /run/docker.pid 2>/dev/null) && now=$(parts_running) || return 0
	printf '%s\n%s\n' "$daemon" "$now" >"$APP_DIR/shared/running" || true
}

# parts_settled — записать в parts.json, какие службы своё уже сделали: ни откат, ни перезапуск их не повторят. Видно это по контейнерам, но не всегда:
# - shared/switching — смену версии оборвали, и контейнеры могут быть от другой. Пока она есть, нельзя и восстанавливать данные;
# - shared/held и moved-out — службы остановили мы сами, для перезапуска или переезда: бот, которому велели закончить, выглядит как разовая служба,
#   которая сделала своё. Снимает отметку запуск всего приложения.
parts_settled() {
	local held=0
	[[ ! -e $APP_DIR/shared/switching && ! -e $APP_DIR/shared/moved-out ]] || return 0
	if [[ -e $APP_DIR/shared/held ]]; then held=$(stat -c %Y "$APP_DIR/shared/held") || return 0; else parts_revive; fi
	parts_containers | parts "done" "$APP_DIR/shared/parts.json" "$held" || true
}

# parts_drop_done ФАЙЛ — убрать контейнеры служб, которые при версии из этого parts.json своё уже сделали: они остались от другой версии.
parts_drop_done() {
	local names=()
	mapfile -t names < <(parts get "$1" "done")
	((${#names[@]} == 0)) || docker rm -f "${names[@]/#/${APP_NAME}_}" >/dev/null 2>&1 || true
}

# parts_consistent — compose.yml на диске той версии, что работает, а не оставлен оборванной публикацией.
parts_consistent() {
	[[ -L $APP_DIR/current && -f $APP_DIR/compose.yml ]] && has_parts &&
		[[ $(parts get "$APP_DIR/shared/parts.json" release) == "$(basename "$(readlink -f "$APP_DIR/current")")" ]]
}

# parts_leftovers — тома, которые завела публикация, не дошедшая до конца. Базу в них создали с прежними переменными, и исправленный пароль
# не подействовал бы. Тома из parts.json не трогаем, даже если публикацию оборвали: её службы уже запускались и могли с тех пор накопить данные.
# Что удалить не вышло, остаётся в списке до следующего раза.
parts_leftovers() {
	local file=$APP_DIR/shared/volumes.new full keep="" ids=() left=()
	[[ -f $file ]] || return 0
	# Пробный контейнер держал бы том.
	docker rm -fv "airlok-probe-$APP_NAME" >/dev/null 2>&1 || true
	! has_parts || keep=$'\n'$(parts get "$APP_DIR/shared/parts.json" volumes)$'\n'
	while IFS= read -r full; do
		[[ $full == "${APP_NAME}_"* && $keep != *$'\n'"${full#"${APP_NAME}_"}"$'\n'* ]] || continue
		mapfile -t ids < <(docker ps -aq --filter "volume=$full" --filter "label=com.docker.compose.project=$APP_NAME")
		((${#ids[@]} == 0)) || docker rm -f "${ids[@]}" >/dev/null 2>&1 || true
		if docker volume rm "$full" >/dev/null 2>&1; then
			rm -f "$APP_DIR/shared/owners/$full"[=@]*
		else
			left+=("$full")
		fi
	done <"$file"
	rm -f "$file"
	((${#left[@]} == 0)) || printf '%s\n' "${left[@]}" >"$file"
}

# parts_save — запомнить работающую версию для отката. Прошлую публикацию оборвали — рабочая уже сохранена, а на диске лежит неудачная.
parts_save() {
	local shared=$APP_DIR/shared
	if parts_consistent; then
		parts_settled
		put "$APP_DIR/compose.yml" "$shared/compose.prev.yml" && put "$shared/parts.json" "$shared/parts.prev.json" || return 1
	elif [[ -L $APP_DIR/current && -f $APP_DIR/compose.yml && -f $shared/parts.prev.json ]]; then
		! has_parts || parts remember "$shared/parts.prev.json" "$shared/parts.json"
	else
		# Возвращаться не к чему: приложение убирали, а данные оставили, или первая публикация оборвалась. Но тома его parts.json помнит.
		rm -f "$shared/compose.prev.yml" "$shared/parts.prev.json"
		! has_parts || put "$shared/parts.json" "$shared/parts.prev.json"
	fi
}

parts_install() { put "$WORK/parts.json" "$APP_DIR/shared/parts.json" && put "$WORK/compose.yml" "$APP_DIR/compose.yml"; }

# parts_up ЛОГ [аргументы] — запустить. На паузе, которую ставит копия, Docker помечает службу нездоровой до её следующей проверки, а это бывает и пять
# минут, и не запускает никого, кто её ждёт. Сама она при этом работает: настоящий сбой отличается счётчиком неудач, у него он не ноль. Таких не ждём.
parts_up() {
	local rc=0 foreign file=${UP_FILE:-$APP_DIR/compose.yml} rested=()
	# Лишние службы убираем, только если все контейнеры проекта наши: Docker Compose удалил бы и те, что человек поднял сам под тем же именем.
	foreign=$(foreign_containers "$APP_NAME" "$APP_DIR") && [[ -z $foreign ]] && set -- "$@" --remove-orphans
	drop_unstarted "$APP_NAME" "${UP_ONLY:-}"
	parts_compose_up "$file" "$@" || rc=$?
	if ((rc)); then
		mapfile -t rested < <(docker ps -q --filter "label=com.docker.compose.project=$APP_NAME" --filter health=unhealthy |
			xargs -r docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}} {{.State.Health.FailingStreak}}' 2>/dev/null | awk '$2 == "0" {print $1}')
		if ((${#rested[@]})) && parts unwait "$file" "$WORK/up.json" "${rested[@]}"; then
			rc=0
			parts_compose_up "$WORK/up.json" "$@" || rc=$?
		fi
	fi
	((rc)) || rm -f "$APP_DIR/shared/moved-out"
	return "$rc"
}

# parts_compose_up COMPOSE ЛОГ [аргументы] — образы уже на месте, поэтому из реестра здесь ничего не берём.
parts_compose_up() {
	local rc=0
	# Сначала в свой файл: в журнале уже могут быть строки самих служб, а в строгом режиме им нельзя в вывод публикации.
	timeout "$PARTS_UP_WAIT" docker compose -f "$1" -p "$APP_NAME" --env-file /dev/null --project-directory "$APP_DIR" \
		up -d --pull never "${@:3}" >"$WORK/up.log" 2>&1 </dev/null || rc=$?
	# Отказала одна служба, а другие Docker в это время ещё останавливает. Если же вышло время (124), он всё давно остановил.
	# shellcheck disable=SC2034 # читает lib.sh
	((rc == 0 || rc == 124)) || CUT=1
	cat "$WORK/up.log" >>"$2"
	return "$rc"
}

# named_port АДРЕС — сайт открыл порт, который назвал автор, а мы ходим на найденный в прошлый раз: тогда он мог просто не успеть, и нашёлся служебный.
named_port() {
	local ip
	[[ $APP_KIND != worker ]] && ((SITE_NAMED)) && [[ $LISTEN_PORT != "$EXPECTED_PORT" ]] || return 1
	ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "${APP_NAME}_$SITE_SERVICE" 2>/dev/null) || return 1
	health_ok "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://${ip%% *}:${EXPECTED_PORT}${1:-/}")" "$1" || return 1
	note "сайт открыл порт ${EXPECTED_PORT}, который назван в compose: возвращаемся на него"
	LISTEN_PORT=$EXPECTED_PORT
	rm -f "$APP_DIR/shared/listen"
}

# parts_wait ЛОГ СЕКУНДЫ — сайт отвечает, и ни одна служба не падает. В TROUBLE остаётся, что было не так при последней проверке.
parts_wait() {
	local log=$1 path code i moved named=0 back=0 since=$SECONDS until=$((SECONDS + $2)) grace=$PARTS_GRACE
	[[ -L $APP_DIR/current && ! -f $APP_DIR/shared/volumes.new && ${3:-} != restart ]] || grace=$PARTS_FIRST_GRACE
	path=$(release_health "$RELEASE")
	# Начинаем с порта, найденного в прошлый раз, но названному автором даём время открыться: сайт пока и так отвечает. back — возвращались ли уже на
	# названный: два порта, которые открываются по очереди, водили бы нас по кругу.
	((!SITE_NAMED)) || [[ $LISTEN_PORT == "$EXPECTED_PORT" || $PORT_SURE == sure || ${3:-} == restart ]] || named=1
	TROUBLE="" LOCAL_PORT=""
	for ((i = 1; SECONDS < until; i++)); do
		code=000 moved=0
		[[ $APP_KIND == worker ]] || code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${APP_PORT}${path:-/}" || true)
		LAST_HEALTH_CODE=$code
		if [[ $APP_KIND == worker ]] || health_ok "$code" "$path"; then
			TROUBLE=$(parts_state) || return 1
			if parts_fine "$TROUBLE"; then
				if ((!back)) && named_port "$path"; then
					moved=1 back=1
				elif ((!named || SECONDS - since >= PARTS_PORT_GRACE)); then
					# Второй раз столько не ждём.
					((!named)) || printf '%s %s sure\n' "$EXPECTED_PORT" "$LISTEN_PORT" >"$APP_DIR/shared/listen" || true
					return 0
				fi
			fi
		elif ((i % 5 == 0)); then
			TROUBLE=$(parts_state) || return 1
			if ! grep -qE "^${SITE_SERVICE}"$'\t'"(down|flaps)" <<<"$TROUBLE"; then
				if ((!back)) && named_port "$path"; then
					moved=1 back=1
				elif [[ $code == 000 ]] && ((!SITE_NAMED || SECONDS - since >= PARTS_PORT_GRACE)) && find_port $((until - SECONDS > PARTS_LAST_CHANCE)); then
					moved=1
				fi
			fi
		fi
		if ((moved)); then
			# В своей оболочке: die отсюда закончил бы публикацию без отката.
			(parts_render) && parts_install && parts_up "$log" --no-deps "$SITE_SERVICE" || return 1
			since=$SECONDS until=$((SECONDS + $2)) named=0
		fi
		((SECONDS - since < grace)) || [[ -z $(parts_bad "$TROUBLE") ]] || return 1
		sleep 2
	done
	return 1
}

# parts_why ЛОГ — почему не запустилось: по каждой упавшей службе, а если все работают — почему молчит сайт. Последние строки служб — в вывод
# публикации, в строгом режиме — только в файл на сервере (app_tail).
parts_why() {
	local service kind text said reasons=() names=() where path real
	# Служба, которая только ждала другую, — не причина, если причина известна.
	real=$(awk -F'\t' '$2 ~ /^(down|ended|unhealthy|flaps)$/' <<<"$TROUBLE")
	while IFS=$'\t' read -r service kind text; do
		[[ -n $service ]] || continue
		names+=("$service")
		said=""
		# Это Docker знает точно, а в логе могла быть и посторонняя строка.
		[[ $text == "не хватило памяти"* || $text == "Docker не запустил"* ]] || said=$(app_reason "$service")
		reasons+=("служба ${service}: ${said:-$text}")
	done <<<"${real:-$(awk -F'\t' '$2 == "waiting"' <<<"$TROUBLE")}"
	((${#names[@]})) || names=("${SITE_SERVICE:-}")
	where=$(app_tail "$1" "${names[@]}")
	if ((${#reasons[@]})); then
		(IFS=';' && printf '%s' "${reasons[*]}" | sed 's/;служба/; служба/g')
		printf '. Подробности %s' "$where"
		return
	fi
	path=$(release_health "$RELEASE")
	said=$(app_reason "${SITE_SERVICE:-}")
	if [[ ${LOOPS:-} == http:* ]]; then
		printf 'служба %s отправляет посетителей на %s, а сайт открывается по https, и страница перенаправляла бы сама на себя. Задайте ей адрес https://%s%s' \
			"$SITE_SERVICE" "$LOOPS" "$APP_DOMAIN" "$(named_in "$LOOPS")"
	elif [[ -n ${LOOPS:-} ]]; then
		printf 'служба %s сама отправляет посетителей на https, а HTTPS и сертификат уже держит Airlok, и страница перенаправляла бы сама на себя. Уберите в ней перенаправление, пусть отвечает на http' "$SITE_SERVICE"
	elif [[ -n ${LOCAL_PORT:-} ]]; then
		printf 'служба %s слушает порт %s только на 127.0.0.1 внутри контейнера, и снаружи его не видно: запускайте её на 0.0.0.0' "$SITE_SERVICE" "$LOCAL_PORT"
	elif [[ -n $said ]]; then
		printf 'служба %s: %s' "$SITE_SERVICE" "$said"
	elif [[ ${LAST_HEALTH_CODE:-000} != 000 ]]; then
		printf 'службы работают, но сайт (служба %s) отвечает кодом %s на адрес %s. Подробности %s' "$SITE_SERVICE" "$LAST_HEALTH_CODE" "${path:-/}" "$where"
	elif [[ $APP_KIND == worker ]]; then
		printf 'Docker не запустил службы, причина %s' "$where"
	else
		printf 'сайт (служба %s) не ответил на порту %s. Другую службу или порт задайте в настройках запуска приложения или в airlok.yml: app.stack: compose, run.service и run.port. Если это бот или другая программа без сайта — app.stack: compose и app.type: worker. Подробности %s' \
			"$SITE_SERVICE" "$LISTEN_PORT" "$where"
	fi
}

# parts_loops — сайт отправляет посетителя по тому же адресу, хотя запрос пришёл именно туда и по https: браузер ходил бы по кругу. Адрес — в LOOPS.
# Если сайт отправляет на localhost, у автора он открывался, а у посетителей не откроется: предупреждаем.
parts_loops() {
	local path to inner names
	LOOPS=""
	[[ ${LAST_HEALTH_CODE:-} == 30? && -n ${APP_DOMAIN:-} ]] || return 1
	path=$(release_health "$RELEASE")
	to=$(curl -s -o /dev/null -w '%{redirect_url}' --max-time 5 -H "Host: $APP_DOMAIN" -H 'X-Forwarded-Proto: https' "http://127.0.0.1:${APP_PORT}${path:-/}" | tr -cd '[:graph:]' | cut -c1-300)
	if [[ $to =~ ^https?://([^/:]+)(:80|:443)?(/.*)?$ && ${BASH_REMATCH[1],,} == "${APP_DOMAIN,,}" && ${BASH_REMATCH[3]:-/} == "${path:-/}" ]]; then
		LOOPS=$to TROUBLE=""
		return 0
	fi
	# Адрес без имени сайта, например /login, curl дополняет своим.
	[[ ! $to =~ ^https?://(127\.0\.0\.1:$APP_PORT|"$APP_DOMAIN")([:/]|$) ]] || return 1
	read -r inner names < <(parts address "$WORK" "$to") || true
	[[ ${inner:-0} == 0 ]] || note "внимание: сайт отправляет посетителей на ${to}, а у них этот адрес не откроется. Задайте вместо него https://${APP_DOMAIN}$(named_in "$to")"
	return 1
}

# named_in АДРЕС — в каких переменных он записан.
named_in() {
	local inner names
	read -r inner names < <(parts address "$WORK" "$1") || true
	[[ -z ${names:-} ]] || echo " в переменной ${names// /, }"
}

# parts_back ВЫПУСК ЛОГ — вернуть прежнюю версию, а если её не было — убрать всё, что успели запустить.
parts_back() {
	local shared=$APP_DIR/shared names=() rc=0
	if [[ -n $1 && -f $shared/compose.prev.yml && -f $shared/parts.prev.json ]]; then
		parts_owners_back "$2"
		# Место на диске могла занять сама неудачная версия. Прежнюю всё равно запускаем. parts.json меняем вторым: пока он от неудачной версии,
		# видно, что compose.yml мог остаться от неё же.
		if cmp -s "$shared/compose.prev.yml" "$APP_DIR/compose.yml" || put "$shared/compose.prev.yml" "$APP_DIR/compose.yml"; then
			put "$shared/parts.prev.json" "$shared/parts.json" || true
		else
			local UP_FILE=$shared/compose.prev.yml
		fi
		parts_drop_done "$shared/parts.prev.json"
		mapfile -t names < <(parts get "$shared/parts.prev.json" alive)
		start_again parts_up "$2" --no-deps "${names[@]}" || rc=1
		if ((rc)); then : >"$shared/held" || true; else rm -f "$shared/held"; fi
		parts_leftovers
		rm -f "$shared/switching"
		return "$rc"
	fi
	compose down >>"$2" 2>&1 || true
	rm -f "$APP_DIR/compose.yml"
	if [[ ! -f $shared/parts.prev.json ]]; then rm -f "$shared/parts.json"; else put "$shared/parts.prev.json" "$shared/parts.json" || true; fi
	parts_leftovers
	rm -f "$shared/switching" "$shared/held"
	return 0
}

# parts_proven [ВРЕМЯ] — базы открыли свои файлы и держатся: на чужих файлах они падают не сразу, а сайт тем временем отвечает. Нет — причина в WHY,
# код 1 — упала на своих файлах, 2 — не запустилась по другой причине. ВРЕМЯ — когда начали запуск, если docker compose в нём отказал.
parts_proven() {
	local since=${1:-0} limit=$PARTS_UP_WAIT until said reason service
	# Базы после отказа может не быть вовсе, и ждать её долго незачем.
	((!since)) || limit=60
	until=$((SECONDS + limit))
	WHY="базы не запустились за $((limit / 60)) мин"
	while ((SECONDS < until)); do
		said=$(parts_containers | python3 "$RECIPES_DIR/volumes.py" proven "$APP_DIR/shared" "${BASES:-$WORK/bases.json}" "$since") || said="wait"
		case $said in
		ok) return 0 ;;
		wait) sleep 2 ;;
		*)
			service=${said#служба }
			reason=$(app_reason "${service%% *}")
			WHY="база не открыла эти файлы (${said}${reason:+, ${reason}})"
			[[ $(compose logs --no-log-prefix --tail 50 "${service%% *}" 2>/dev/null | grep -ciE 'no space left on device|cannot allocate memory') == 0 ]] || {
				WHY="базе не хватило места на диске или памяти (${said})"
				return 2
			}
			return 1
			;;
		esac
	done
	return 2
}

# parts_answers ПАПКА_ВЕРСИИ — прежняя версия после отката снова работает; если нет — в BACK_TROUBLE, что с ней. Одного ответа сайта мало: главная
# страница бывает и без базы. Есть ли у неё сайт, смотрим по ней самой: новая могла быть ботом или наоборот.
parts_answers() {
	local until=$((SECONDS + PARTS_BACK_WAIT)) port="" path code=200 state bad=""
	[[ -z $(parts get "$APP_DIR/shared/parts.json" site) ]] || port=$(cat "$APP_DIR/shared/port" 2>/dev/null) || true
	path=$(release_health "$1")
	BACK_TROUBLE="после возврата не отвечает"
	while :; do
		[[ -z $port ]] || code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${port}${path:-/}" || true)
		state=$(parts_state)
		bad=$(parts_bad "$state")
		if health_ok "$code" "$path" && parts_fine "$state"; then
			BACK_TROUBLE="" && return 0
		fi
		((SECONDS < until)) || break
		sleep 2
	done
	# Встаёт долго, но не падает.
	if health_ok "$code" "$path" && [[ -z $bad ]]; then
		BACK_TROUBLE="" && return 0
	fi
	[[ -z $bad ]] || BACK_TROUBLE="после возврата работает не вся: $(awk -F'\t' '{printf "%sслужба %s: %s", sep, $1, $3; sep = "; "}' <<<"$bad")"
	return 1
}

# parts_failed_base — первая публикация не удалась, пока приложение запускалось без compose: её пустая база могла занять имя тома, который нужен
# теперь. Заработавшее приложение сюда не попадает: у него способ запуска уже не меняется (built_as).
parts_failed_base() {
	[[ -z $AIRLOK_BUILT_AS && ! -L $APP_DIR/current && -s $APP_DIR/shared/db.env ]] && ! has_parts || return 0
	[[ ! -f $APP_DIR/compose.yml ]] || compose down -v >>"$1" 2>&1 || return 0
	rm -f "$APP_DIR/shared/db.env"
}

# parts_copy БАЗА… — копия данных перед сменой версии, её имя — в COPY. Не снялась — публикацию останавливаем, только если у базы новый образ: он переведёт
# файлы в свой формат, и вернуться было бы не к чему. Иначе служба, которая сломала копию, не дала бы опубликовать и своё исправление.
parts_copy() {
	local out why="" missed shared=$APP_DIR/shared
	COPY=""
	has_parts || return 0
	if out=$(AIRLOK_COPY_OUT=$WORK/copy "$RECIPES_DIR/app-backup.sh" "$APP_NAME" --before-deploy 2>&1); then
		printf '%s\n' "$out"
		COPY=$(sed -n 's/^stamp //p' "$WORK/copy" 2>/dev/null) || true
		if (($#)); then
			if why=$(python3 "$RECIPES_DIR/volumes.py" uncovered "$shared" "$WORK/parts.json" "$shared/backups/${COPY:-нет}" "$@" 2>&1); then
				missed=$(sed -n 's/^.*в копию не вошло: //p' <<<"$out" | paste -sd ';' -)
				[[ -z $why ]] || why="в ней нет томов базы: ${why}${missed:+. Не вошло: ${missed}}"
			else
				why="она не читается: ${why}"
			fi
			# Прошлую публикацию оборвали после смены базы: её копия — единственная, где файлы ещё прежние.
			[[ -n $why || -n $(parts_kept) ]] || printf '%s\n' "$COPY" >"$shared/keep-copy" || why="не удалось её запомнить: проверьте, есть ли место на диске"
		fi
	else
		printf '%s\n' "$out"
		why=$(sed -n 's/^.*Ошибка:[^ ]* //p' <<<"$out" | tail -1)
		why=${why:-она оборвалась}
	fi
	[[ -n $why ]] || return 0
	if (($#)); then
		parts_leftovers
		die "копия данных перед публикацией не удалась (${why}), а у базы (${*}) новый образ: без копии вернуться к прежнему было бы нельзя. Публикация остановлена, работает прежняя версия"
	fi
	note "внимание: копия данных перед публикацией не снялась: ${why}"
}

# parts_undo_hint — данные, которые заменила копия, ещё сутки лежат рядом.
parts_undo_hint() { echo ". То, что было до возврата, сервер хранит ещё сутки: sudo airlokctl backup undo ${APP_NAME}"; }

# parts_kept — копия, снятая до того, как файлы базы увидел новый образ. Лежит, пока работающая версия не доказала, что открывает свои файлы.
parts_kept() {
	local copy
	copy=$(cat "$APP_DIR/shared/keep-copy" 2>/dev/null) && compgen -G "$APP_DIR/shared/backups/$copy.*.tar.gz" >/dev/null || return 0
	echo "$copy"
}

# parts_data_back КОПИЯ — вернуть данные: новый образ базы успел перевести её файлы, и прежний их не открывает.
# parts_copied_at КОПИЯ — когда её сняли, словами.
parts_copied_at() {
	if [[ $1 =~ ([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})([0-9]{2}) ]]; then
		echo "${BASH_REMATCH[3]}.${BASH_REMATCH[2]}.${BASH_REMATCH[1]} в ${BASH_REMATCH[4]}:${BASH_REMATCH[5]}"
	else
		echo "перед публикацией"
	fi
}

parts_data_back() {
	note "прежняя версия не открывает файлы базы после новой: возвращаем данные из копии $1"
	"$RECIPES_DIR/app-data.sh" restore-local "$APP_NAME" "$1"
}

# parts_deploy — смена версии. Всё, что можно сделать до неё, делается до job_phase finish: дальше публикацию уже не остановить.
# parts_works — новая версия заработала, current уже указывает на неё.
parts_works() {
	local shared=$APP_DIR/shared
	# volumes.new — только после смены current: оборвись публикация до неё, новые тома остались бы ничьими, и следующая приняла бы их за чужие.
	rm -f "$shared/volumes.new" "$shared/switching" "$shared/held" "$shared/keep-copy" "$shared/bases.json" "$shared/owners/"*@*
	# Сразу: контейнер разовой службы может удалить docker system prune, и перезапуск повторил бы её.
	parts_settled
	put "$shared/parts.json" "$(readlink -f "$APP_DIR/current").parts.json" || true
	[[ ! -f $shared/parts.next.env ]] || mv -f "$shared/parts.next.env" "$shared/parts.env"
}

parts_deploy() {
	local prev="" log=$APP_DIR/shared/deploy.log moved="" why="" failed=0 name from to returned="" kept="" opened=0 before stuck=0 began
	local -A bases=()
	LOCAL_PORT="" LOOPS=""
	step "Запуск"
	stage start
	private_log "$log"
	[[ ! -L $APP_DIR/current ]] || prev=$(readlink -f "$APP_DIR/current")
	parts_inspect
	run_known
	parts_slice
	parts_render
	before=("$APP_DIR/shared/parts.json")
	# Прошлую публикацию оборвали: файлы базы могла открыть и та версия, и работающая.
	parts_consistent && [[ ! -e $APP_DIR/shared/switching ]] || before+=("$APP_DIR/shared/parts.prev.json")
	while [[ -n $prev ]] && IFS=$'\t' read -r name from to; do
		[[ -z ${bases[$name]:-} ]] || continue
		bases[$name]=1
		[[ $from != "$to" ]] || from="прежний ${from}"
		note "внимание: у базы ${name} новый образ: был ${from}, теперь ${to}. Он может перевести файлы базы в свой формат, и прежний их уже не откроет"
	done < <(for from in "${before[@]}"; do parts bases "$from" "$WORK/parts.json"; done)
	parts_failed_base "$log"
	FAILED=""
	if ! parts_volumes; then
		parts_leftovers
		die "${FAILED:-не удалось завести тома приложения — причина выше}"
	fi
	# Ещё раз: сборка и скачивание идут минутами.
	refuse_foreign
	job_phase "$PUBLISH_UNIT" finish
	# Публикацию могут убить, и базы проверит служба airlok-recover.
	BASES=$APP_DIR/shared/bases.json
	[[ -z $prev ]] || parts_containers | python3 "$RECIPES_DIR/volumes.py" resting "$APP_DIR/shared" "$BASES" || true
	parts_copy "${!bases[@]}"
	publish_ready
	if ! parts_save || ! publish_begin "$prev"; then
		parts_leftovers
		die "не удалось запомнить работающую версию: проверьте, есть ли место на диске сервера"
	fi
	# После журнала: оборвись публикация между ними, снять отметку было бы некому.
	: >"$APP_DIR/shared/switching" || true
	if [[ -n $prev ]]; then
		# Порт сайта на сервере один: новая служба не займёт его, пока прежняя не остановлена.
		moved=$(parts get "$APP_DIR/shared/parts.json" site)
		[[ -z $moved || $moved == "${SITE_SERVICE:-}" ]] || compose rm -sf "$moved" >>"$log" 2>&1 || true
	fi
	if ! parts_owners "$log"; then
		failed=1 why="не удалось передать файлы в томах службам новой версии: причина в $log на сервере"
	elif ! parts_install; then
		failed=1 why="не удалось записать настройки запуска: проверьте, есть ли место на диске сервера"
	elif ! parts_up "$log"; then
		failed=1
		TROUBLE=$(parts_state) || TROUBLE=""
		tail -5 "$WORK/up.log" >&2
	else
		stage start "ждём, что приложение заработает"
		parts_wait "$log" "$PARTS_WAIT" || failed=1
		((failed)) || ! parts_loops || failed=1
	fi
	if ((failed)); then
		# Причину узнать не вышло — не повод оставить сайт на сломанной версии.
		[[ -n $why ]] || why=$(parts_why "$log") || why="причину узнать не удалось, смотрите $log на сервере"
		[[ -n $prev || -n $AIRLOK_BUILT_AS || -f $RELEASE/airlok.yml ]] ||
			why+=". Если compose в проекте только для разработки, укажите в airlok.yml, как запускать приложение: app.stack: docker (по Dockerfile), node, python или go"
		began=$(date +%s)
		parts_back "$prev" "$log" || stuck=$began
		if [[ -z $prev ]]; then
			publish_end
			die "$why"
		fi
		why="новая версия не запустилась (${why})" name=$(release_id "$prev") kept=$(parts_kept)
		if [[ -n $kept ]]; then
			parts_proven "$stuck" || opened=$?
			# Молчит сайт или база ещё запускается — не повод трогать данные: возвращаем их, только если она упала на своих файлах.
			if ((opened == 1)); then
				# Восстановление данных ведёт в журнале свою запись.
				publish_end
				if parts_data_back "$kept"; then
					returned=1 opened=0
				elif ((stuck)); then
					# Данные ещё раз не возвращаем, а запускать надо: помешать могло и место на диске.
					publish_retry
				fi
			fi
			# После отказа отвечать мог и контейнер, которого скоро не станет.
			((opened || stuck)) && [[ -z $returned ]] || rm -f "$APP_DIR/shared/keep-copy"
		fi
		if publish_open; then
			# Порт или сеть могли помешать ненадолго.
			if ((stuck)); then publish_retry; else publish_undone; fi
		fi
		if ((opened)); then
			((!stuck)) || WHY+=". Сервер будет пробовать запустить её раз в минуту"
			why+=", а предыдущая (${name}) после возврата работает не вся: ${WHY}. Файлы базы новая версия могла перевести в свой формат: исправьте ошибку и опубликуйте"
			die "${why} снова, с новым образом базы. Данные до публикации — в копии: sudo airlokctl backup restore ${APP_NAME} ${kept}"
		fi
		if [[ -n $returned ]]; then
			why+=". Она успела обновить файлы базы, а прежняя версия такие не открывает, поэтому вернули и прежнюю версию (${name}), и данные из копии, снятой"
			why+=" $(parts_copied_at "$kept"). Записи, сделанные позже, не сохранились$(parts_undo_hint)"
			parts_answers "$prev" || die "${why}. Прежняя версия ${BACK_TROUBLE}"
		fi
		if ! parts_answers "$prev"; then
			why+=", а предыдущая (${name}) ${BACK_TROUBLE}"
			((!stuck)) || why+=". Сервер будет пробовать запустить её раз в минуту"
			# Встаёт дольше обычного, а данные целы: послушавшись совета вернуть копию, человек сам стёр бы новые записи.
			[[ -z $kept ]] || die "${why}. Её база работает, данные на месте"
			[[ -n $COPY ]] || die "$why"
			die "${why}. Если данные испортила новая версия, верните копию, снятую до неё: sudo airlokctl backup restore ${APP_NAME} ${COPY}. Записи после неё пропадут"
		fi
		# Ту же версию публикуют снова, например с другими переменными.
		[[ $name != "$RELEASE_ID" ]] || die "${why}$([[ -n $returned ]] || echo ", вернули прежние настройки запуска")"
		ROLLED_BACK=$name
		[[ -z $returned ]] || die "$why"
		die "${why}, вернули предыдущую (${ROLLED_BACK})"
	fi
	parts_noted
	release_works
	parts_works
	publish_end
	awk -F'\t' 'NF {printf "  внимание: служба %s %s\n", $1, $3}' <<<"$TROUBLE"
	unknown_host
	why="все службы работают"
	[[ -z $TROUBLE ]] || why="остальные службы работают"
	if [[ $APP_KIND == worker ]]; then ok "$why"; else ok "сайт отвечает на 127.0.0.1:${APP_PORT}, $why"; fi
	clean_releases || true
	parts_clean || true
}

# parts_restart ИМЯ — та же версия с новыми переменными: службы получают их из compose.yml, поэтому он собирается заново по коду выпуска. Не
# собрался — остаётся прежний, и приложение работает как работало.
parts_restart() {
	local log=$APP_DIR/shared/deploy.log name=$1 why alive=() release service kept waited docker failed=1
	LOCAL_PORT="" LOOPS=""
	RELEASE=$(readlink -f "$APP_DIR/current")
	release=$(basename "$RELEASE")
	# Переменные из дашборда уже записаны, а самого файла агента может не быть.
	AIRLOK_PANEL_ENV="" parts_work
	export AIRLOK_BUILT_AS=compose
	# Настройки работающей версии, а не последние заданные: с теми публикация могла и не удаться.
	AIRLOK_RUN_SETTINGS=$(python3 "$RECIPES_DIR/runset.py" works "$APP_DIR/shared/run.json") || die "$APP_DIR/shared/run.json не прочитать: опубликуйте приложение снова"
	export AIRLOK_RUN_SETTINGS
	load_manifest "$RELEASE"
	APP_NAME=$name
	why=$(missing_env $ENV_NAMES)
	[[ -z $why ]] || die "не заданы обязательные переменные: ${why}. Задайте их $(env_where "$name" "${why%% *}") и перезапустите снова"
	APP_UID=$(id -u "app-$name")
	APP_GID=$(id -g "app-$name")
	[[ $APP_KIND != web ]] || APP_PORT=$(<"$APP_DIR/shared/port")
	private_log "$log"
	if ! parts_consistent && [[ $(parts get "$APP_DIR/shared/parts.prev.json" release 2>/dev/null) == "$release" ]]; then
		# База оборванной версии могла уже перевести файлы в свой формат, и с прежним образом приложение осталось бы без неё.
		[[ -z $(parts bases "$APP_DIR/shared/parts.prev.json" "$APP_DIR/shared/parts.json") ]] ||
			die "публикация с новым образом базы оборвалась на середине, с прежним образом база может не запуститься. Опубликуйте приложение снова: если новая версия не заработает, вернутся и прежняя, и её данные"
		# Публикацию оборвали посреди смены версии: на диске образы той, что так и не заработала.
		parts remember "$APP_DIR/shared/parts.prev.json" "$APP_DIR/shared/parts.json"
		put "$APP_DIR/shared/compose.prev.yml" "$APP_DIR/compose.yml" && put "$APP_DIR/shared/parts.prev.json" "$APP_DIR/shared/parts.json"
	fi
	[[ ! -e $APP_DIR/shared/switching ]] || parts_drop_done "$APP_DIR/shared/parts.json"
	# Разовые службы уже сделали своё: начальные данные не должны вставляться при каждом перезапуске. Поэтому и --no-deps: иначе Docker Compose
	# запустил бы их для тех, кто их ждёт.
	parts_settled
	mapfile -t alive < <(parts get "$APP_DIR/shared/parts.json" alive)
	while IFS= read -r service; do
		note "службу ${service} не запускаем: она закончила работу сама. Если она нужна всё время, поставьте ей в compose restart: always и опубликуйте снова"
	done < <(parts get "$APP_DIR/shared/parts.json" idle)
	IMAGE_TAG=$(release_image "$release")
	refuse_foreign
	parts_secrets
	parts_pins
	parts_inspect
	parts_slice
	parts_render
	FAILED=""
	parts_volumes || die "${FAILED:-не удалось завести тома приложения — причина выше}"
	: >"$APP_DIR/shared/switching" || true
	parts_owners "$log" || die "не удалось передать файлы в томах службам приложения: причина в $log на сервере"
	parts_install || die "не удалось записать настройки запуска: проверьте, есть ли место на диске сервера"
	: >"$APP_DIR/shared/held" || true
	rm -f "$APP_DIR/shared/volumes.new" "$APP_DIR/shared/switching" "$APP_DIR/shared/owners/"*@*
	# Настройки на диске новее отложенных публикацией: служба возврата должна запускать их, а не прежние.
	waited=$(unfinished phase) docker=$(docker_age)
	unfinished_save phase=start && recover_later || true
	if parts_up "$log" --force-recreate --no-deps "${alive[@]}" || { ((${CUT:-0})) && start_again parts_up "$log" --no-deps "${alive[@]}"; }; then
		rm -f "$APP_DIR/shared/held"
		failed=""
	else
		TROUBLE=$(parts_state) || TROUBLE=""
		tail -5 "$WORK/up.log" >&2
	fi
	restart_ended "$failed" "$waited" "$docker"
	if [[ -z $failed ]] && parts_wait "$log" "$PARTS_WAIT" restart && ! parts_loops; then
		mv -f "$APP_DIR/shared/parts.next.env" "$APP_DIR/shared/parts.env"
		parts_clean
		rm -f "$APP_DIR/shared/keep-copy"
		return 0
	fi
	why=$(parts_why "$log") || why="причину узнать не удалось, смотрите $log на сервере"
	kept=$(parts_kept)
	[[ -z $kept ]] || why+=". Если база не открывает свои файлы, их обновила неудачная публикация. Копия до неё: sudo airlokctl backup restore ${name} ${kept}. Записи после $(parts_copied_at "$kept") пропадут"
	die "приложение не запустилось после перезапуска: ${why}"
}

# part_trouble СЛУЖБА — её строка из parts_state; пусто — работает.
part_trouble() { parts_containers | parts state "$APP_DIR/shared/parts.json" "$1"; }

# part_address СЛУЖБА — адрес её контейнера внутри приложения.
part_address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "${APP_NAME}_$1" 2>/dev/null || true; }

# parts_reread СЛУЖБА — её адрес сменился. nginx узнаёт адреса соседей, только когда читает настройки, и ходил бы на прежний: главная страница открывалась
# бы, а /api — нет. Перечитывает он их без простоя.
parts_reread() {
	local name names out
	names=$(parts_running) || return 0
	while IFS= read -r name; do
		[[ -n $name && $name != "$1" ]] || continue
		if out=$(timeout 10 docker exec "${APP_NAME}_$name" nginx -s reload </dev/null 2>&1); then
			note "адрес службы $1 сменился: nginx в службе ${name} перечитал настройки"
		elif [[ $out == *"nginx: ["* ]]; then
			# Перезапускать его нельзя: с такими настройками он не запустился бы вовсе.
			note "адрес службы $1 сменился, а nginx в службе ${name} не перечитал настройки: ${out##*nginx: }. Если часть сайта не отвечает, перезапустите приложение целиком"
		fi
	done <<<"$names"
}

# site_answers — сайт приложения отвечает; код ответа — в LAST_HEALTH_CODE.
site_answers() {
	local path
	path=$(release_health "$RELEASE")
	LAST_HEALTH_CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${APP_PORT}${path:-/}" || true)
	health_ok "$LAST_HEALTH_CODE" "$path"
}

# part_wait СЛУЖБА САЙТ СЕКУНДЫ — служба запустилась и не падает; САЙТ 1 — ещё и сайт отвечает. LOST=1 — служба запустилась, а сайт молчит уже столько секунд.
part_wait() {
	local since=$SECONDS quiet=$SECONDS
	LOST=0
	while ((SECONDS - since < PARTS_WAIT)); do
		TROUBLE=$(part_trouble "$1") || return 1
		if ((!$2)) || site_answers; then
			quiet=$SECONDS
			! parts_fine "$TROUBLE" || return 0
		elif [[ -n $(parts_bad "$TROUBLE") ]]; then
			quiet=$SECONDS
		elif ((SECONDS - quiet >= $3)); then
			LOST=1
			return 1
		fi
		((SECONDS - since < PARTS_GRACE)) || [[ -z $(parts_bad "$TROUBLE") ]] || return 1
		sleep 2
	done
	((!$2)) || site_answers || { LOST=1; return 1; }
	parts_fine "$TROUBLE"
}

# part_renew СЛУЖБА ЛОГ — создать её контейнер заново. Оборвут, пока Docker останавливает прежний, — запустит служба возврата, а отметка не даст ей счесть
# остановленную службу закончившей работу. Прежнюю отметку не снимаем: остальные службы могли остановить мы же.
part_renew() {
	local UP_ONLY=$1 rc=0 was=1 docker
	if [[ ! -e $APP_DIR/shared/held ]]; then
		was=0
		# Единица вместо времени отметки: судим только о разовых службах, остальные мог остановить человек.
		parts_containers | parts "done" "$APP_DIR/shared/parts.json" 1 || true
		: >"$APP_DIR/shared/held" || true
	fi
	docker=$(docker_age)
	unfinished_save phase=start && recover_later || true
	parts_up "$2" --force-recreate --no-deps "$1" || { ((${CUT:-0})) && start_again parts_up "$2" --no-deps "$1"; } || rc=1
	((rc || was)) || rm -f "$APP_DIR/shared/held"
	restart_ended "${rc#0}" "" "$docker"
	return "$rc"
}

# part_site СЛУЖБА ЛОГ — служба запустилась, а сайт после этого замолчал. Чаще всего сайт — прокси вроде nginx: адреса служб он узнаёт один раз, при своём
# запуске, а у нового контейнера адрес бывает другим.
part_site() {
	[[ $1 != "$SITE_SERVICE" ]] || return 1
	note "сайт после этого не отвечает (код ${LAST_HEALTH_CODE}): перезапускаем и службу ${SITE_SERVICE}, она могла запомнить прежний адрес службы $1"
	part_renew "$SITE_SERVICE" "$2"
}

# parts_restart_one ИМЯ СЛУЖБА — создать контейнер одной службы заново с прежними настройками, остальные не трогать. План не пересчитываем, поэтому новые
# переменные получает только перезапуск целиком.
parts_restart_one() {
	local log=$APP_DIR/shared/deploy.log service=$2 file=$APP_DIR/shared/parts.json why site=0 patience=$PARTS_GRACE failed=0 address
	LOST=0
	APP_NAME=$1 RELEASE=$(readlink -f "$APP_DIR/current")
	[[ $'\n'$(parts get "$file" services)$'\n' == *$'\n'"$service"$'\n'* ]] || die "у приложения ${APP_NAME} нет службы ${service}"
	[[ $'\n'$(parts get "$file" once)$'\n' != *$'\n'"$service"$'\n'* ]] ||
		die "служба ${service} разовая и второй раз могла бы повторить то, что уже сделала, например вставить начальные данные. Она запускается при публикации"
	# Служба возврата вернула бы прежние настройки, а рядом с незаконченной сменой версии её нельзя запускать вовсе.
	[[ ! -e $APP_DIR/shared/switching && ! -e $APP_DIR/shared/moved-out && ! -e $UNFINISHED_DIR/$APP_NAME ]] && parts_consistent ||
		die "публикация или перенос данных оборвались, и приложение ещё не вернулось в работу. Перезапустите его целиком"
	refuse_foreign
	parts_work
	private_log "$log"
	SITE_SERVICE=$(parts get "$file" site)
	if [[ -n $SITE_SERVICE ]]; then
		APP_PORT=$(<"$APP_DIR/shared/port")
		[[ $service != "$SITE_SERVICE" ]] && ! site_answers || site=1
	fi
	[[ $service != "$SITE_SERVICE" ]] || patience=$PARTS_WAIT
	address=$(part_address "$service")
	part_renew "$service" "$log" || failed=1
	((failed)) || [[ $(part_address "$service") == "$address" ]] || parts_reread "$service"
	if ((failed)); then
		TROUBLE=$(part_trouble "$service") || TROUBLE=""
		tail -5 "$WORK/up.log" >&2
	elif part_wait "$service" "$site" "$patience" || { ((LOST)) && part_site "$service" "$log" && part_wait "$service" 1 "$PARTS_WAIT"; }; then
		if [[ $TROUBLE == *$'\t'"done"$'\t'* ]]; then
			note "служба ${service} сделала своё и закончила работу без ошибки"
		else
			# Закончившую работу раньше теперь поднимут и следующий перезапуск, и откат. Остальных не пересчитываем: приложение мог остановить человек.
			parts undone "$file" "$service" || true
		fi
		return 0
	fi
	if ((failed)) && [[ $TROUBLE != *"Docker не запустил"* ]]; then
		# В TROUBLE сейчас прежний контейнер, и о причине отказа он не говорит.
		why="Docker не создал контейнер службы ${service} заново: $(tail -1 "$WORK/up.log")"
	elif [[ -n $(parts_bad "$TROUBLE") || $TROUBLE == *$'\t'flaps$'\t'* ]]; then
		why=$(parts_why "$log") || why="служба ${service} не работает, причину смотрите в $log на сервере"
	elif ((LOST)) && [[ $service == "$SITE_SERVICE" ]]; then
		why="служба ${service} запустилась, но сайт не отвечает (код ${LAST_HEALTH_CODE}). Подробности $(app_tail "$log" "$service")"
	elif ((LOST)); then
		why="служба ${service} перезапущена, но сайт после этого не отвечает (код ${LAST_HEALTH_CODE}), и перезапуск службы ${SITE_SERVICE} не помог. Перезапустите приложение целиком"
	elif [[ $TROUBLE == *$'\t'new$'\t'* ]]; then
		why="служба ${service} не успела запуститься за $((PARTS_WAIT / 60)) минут. Подробности $(app_tail "$log" "$service")"
	else
		why="что стало со службой ${service}, узнать не удалось. Подробности $(app_tail "$log" "$service")"
	fi
	# В дашборде причину показывают рядом со службой, без журнала.
	die "${why%. Подробности в логе выше}"
}

# parts_clean — папки зависимостей и файлы секретов, которых не знает ни эта версия, ни та, к которой можно откатиться.
parts_clean() {
	local name file used
	used=$(cat "$APP_DIR/compose.yml" "$APP_DIR/shared/compose.prev.yml" 2>/dev/null) || true
	while IFS= read -r name; do
		[[ $used == *"\"${name#"${APP_NAME}_"}\""* ]] || docker volume rm "$name" >/dev/null 2>&1 || true
	done < <(docker volume ls -q --filter "label=com.docker.compose.project=$APP_NAME" --filter label=airlok.fresh)
	drop_pulled
	for file in "$APP_DIR"/shared/files/*; do
		[[ ! -f $file || $used == *"$file"* ]] || rm -f "$file"
	done
}

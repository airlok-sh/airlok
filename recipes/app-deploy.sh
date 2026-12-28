#!/usr/bin/env bash
# Песочница и деплой приложения: по airlok.yml из корня проекта, а без него — по compose или по файлам
# проекта (Next.js, Node, Python, Go, статика). Compose запускается целиком, со всеми службами (parts.sh).
#
#   app-deploy.sh /путь/к/проекту
#
# Повторный запуск выкатывает новую версию. Если она не поднялась, остаётся предыдущая.

source "$(dirname "$0")/lib.sh"
source "$RECIPES_DIR/parts.sh"

BUILD_USER=airlok-build
PG_IMAGE=postgres:16
# Статику отдаёт nginx без root внутри контейнера: тот же откат, проверки и изоляция,
# что у приложений.
STATIC_IMAGE=nginxinc/nginx-unprivileged:1.30-alpine
# Базовые образы Docker сам не обновляет: берёт, только если их нет. Публикация скачивает их заново,
# но не чаще раза в сутки, а после неудачи — не чаще раза в час: недоступный Docker Hub не должен
# задерживать каждую публикацию.
BASE_STAMPS=/var/lib/airlok/images
BASE_PULL_MINUTES=1440
BASE_RETRY_MINUTES=60
# Порт приложения внутри контейнера; снаружи он доступен только nginx сервера.
CONTAINER_PORT=8080
KEEP_RELEASES=3
# Кэш сборки приложений; каталог закрыт root, внутри — по каталогу на приложение.
BUILD_CACHE_ROOT=/var/lib/airlok/cache
BUILD_CACHE_MIN_FREE_MB=2048
# Файлы зависимостей: по их отпечатку сбрасывается кэш сборки и подходит снимок зависимостей.
DEPS_FILES=(package.json package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock bun.lock bun.lockb .npmrc .yarnrc .yarnrc.yml bunfig.toml requirements.txt pyproject.toml poetry.lock uv.lock Pipfile Pipfile.lock go.mod go.sum composer.json composer.lock)
# Версия формата снимка зависимостей: меняется вместе с тем, что влияет на установку в контейнере
# сборки (переменные build_container, состав modules_outputs), — старые снимки тогда не подходят.
MODULES_REV=2
# Срок жизни снимка: пакеты, которые агент ставит сам без версий (gunicorn, uvicorn), иначе застыли бы.
MODULES_MAX_MINUTES=4320
BUILD_SLICE=airlokbuild.slice
# Сколько секунд публикация ждёт первого ответа приложения.
HEALTH_WAIT=120
# Столько прежней версии после отката: до публикации она уже работала.
BACK_WAIT=90
BUILD_CGROUP=/sys/fs/cgroup/$BUILD_SLICE
SLICE_REFUSED=$BASE_STAMPS/slice-refused
# Когда сборка подвесила сервер (stall_watch): столько минут подряд больше стольких процентов времени все процессы ждали
# память. Тяжёлая, но удачная сборка на 1 ГБ держит 90% минут семь, обычная не доходит и до 15%.
PRESSURE=/proc/pressure/memory
STALL_STEP=60
STALL_PERCENT=60
STALL_TIMES=15
# Память, которую сборка оставляет сайтам и базе.
BUILD_MEM_RESERVE_MB=256
IMAGE_EXTS="jpg jpeg png webp gif avif"
# Свой домен из дашборда: ASCII, кириллица уже в punycode (xn--p1ai для .рф).
DOMAIN_RE='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$'
# Аргументы сборки одной службы из compose, каждый — «ИМЯ=значение», и через пробел имена тех, где есть значения человека.
PART_ARGS=() PART_PRIVATE=""
# Эти переменные понимают Docker, git и сам Go: с ними проект менял бы работу программ, запущенных от root.
CLIENT_ENV='^(PATH|HOME|USER|SHELL|PWD|TMPDIR|LANG|TERM|EDITOR|PAGER|NO_COLOR|KUBECONFIG|SSLKEYLOGFILE|SOURCE_DATE_EPOCH|.*_PROXY|GO(DEBUG|GC|MAXPROCS|MEMLIMIT|TRACEBACK|COVERDIR)|(LC|LD|DOCKER|BUILDKIT|BUILDX|EXPERIMENTAL|COMPOSE|MOBY|CONTAINERD?|OTEL|SSH|SSL|XDG|KUBE|GIT|BASH|SYSTEMD)_.*)$'

ensure_users() {
	step "Пользователи"
	local u
	for u in "$APP_USER" "$BUILD_USER"; do
		id "$u" >/dev/null 2>&1 ||
			useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$u"
	done
	APP_UID=$(id -u "$APP_USER")
	APP_GID=$(id -g "$APP_USER")
	BUILD_UID=$(id -u "$BUILD_USER")
	BUILD_GID=$(id -g "$BUILD_USER")
	ok "${APP_USER} (uid ${APP_UID}): без входа, без sudo"
	ok "сборка идёт от отдельного ${BUILD_USER}"
}

# Bind-маунт с noexec: что бы ни загрузили пользователи, запустить это как программу нельзя.
# Docker при монтировании в контейнер наследует флаги этого маунта.
mount_noexec() {
	local dir=$1 unit
	unit=$(systemd-escape --path --suffix=mount "$dir")
	if write_if_changed "/etc/systemd/system/${unit}" 0644 <<EOF; then
[Unit]
Description=noexec для данных ${APP_NAME}
Before=docker.service

[Mount]
What=${dir}
Where=${dir}
Type=none
Options=bind,noexec,nosuid,nodev

[Install]
WantedBy=multi-user.target
EOF
		systemctl daemon-reload
	fi
	systemctl enable --now "$unit" >/dev/null 2>&1
	[[ $(findmnt -no OPTIONS --target "$dir") == *noexec* ]] || die "не удалось смонтировать ${dir} с noexec"
}

# folder_forgotten — приложение убирали, оставив данные, и завели снова. Настройки в дашборде теперь новые, а где была папка, помнит только сервер: без неё
# приложение молча начало бы с пустого места.
folder_forgotten() {
	local was now="постоянная папка не задана"
	[[ $APP_STACK != compose && ! -L $APP_DIR/current && ! -e $APP_DIR/compose.yml ]] || return 0
	was=$(python3 "$RECIPES_DIR/runset.py" data "$(python3 "$RECIPES_DIR/runset.py" get "$APP_NAME" 2>/dev/null)" 2>/dev/null) || was=""
	((!DATA_ENABLED)) || now="постоянная папка — ${DATA_PATHS// /, }"
	[[ -z $was || " $DATA_PATHS " == *" $was "* ]] || die "на сервере остались данные этого приложения: ${APP_DIR}/shared/data. Раньше они были подключены как ${was}, а сейчас ${now}, и приложение начало бы без них. Укажите ${was} в дашборде («Настройки» → «Запуск») и опубликуйте снова. Если данные не нужны, удалите файлы из этой папки"
}

layout() {
	step "Каталоги"
	install -d -m 755 -o root -g root "$APPS_ROOT" "$APP_DIR" "$APP_DIR/shared"
	# В коде с compose бывают и файлы с паролями, а читает его на сервере только Docker.
	install -d -m "$([[ $APP_STACK == compose ]] && echo 700 || echo 755)" -o root -g root "$APP_DIR/releases"
	install -d -m 700 -o root -g root "$APP_DIR/shared/backups"
	# Сейчас способ виден по данным на диске, а неудачная публикация положит рядом свой compose.yml.
	[[ ! ${AIRLOK_BUILT_AS:-} =~ ^(docker|files)$ || ${AIRLOK_MOVED:-} == 1 ]] || echo "$AIRLOK_BUILT_AS" >"$APP_DIR/shared/built_as"
	ok "код в ${APP_DIR}/releases: владелец root, приложению только чтение"
	if ((UPLOADS_ENABLED)); then
		local uploads=$APP_DIR/shared/uploads
		if ((UPLOADS_PUBLIC)); then
			# Файлам, загруженным, пока загрузки были закрыты, nginx нужна та же группа.
			if [[ -d $uploads && $(stat -c %G "$uploads") != www-data ]]; then
				python3 "$RECIPES_DIR/serverbase.py" uploads-group "$uploads" www-data ||
					die "не удалось открыть nginx файлы в ${uploads}"
			fi
			# setgid на каталоге: новые файлы получают группу www-data, и nginx может их отдавать.
			install -d -m 2750 -o "$APP_USER" -g www-data "$uploads"
		elif [[ ! -d $uploads ]]; then
			install -d -m 750 -o "$APP_USER" -g "$APP_GID" "$uploads"
		fi
		mount_noexec "$uploads"
		ok "загрузки в ${APP_DIR}/shared/uploads: единственное место с записью, noexec"
	fi
	if ((DATA_ENABLED)); then
		! has_files "$APP_DIR/shared/data" || folder_forgotten
		install -d -m 750 -o "$APP_USER" -g "$APP_USER" "$APP_DIR/shared/data"
		mount_noexec "$APP_DIR/shared/data"
		ok "постоянная папка ${APP_DIR}/shared/data, в приложении — ${DATA_PATHS// /, }, noexec"
	elif [[ -d $APP_DIR/shared/data ]] && has_files "$APP_DIR/shared/data"; then
		folder_forgotten
		note "постоянная папка больше не подключена, данные остались в ${APP_DIR}/shared/data"
	fi
}

# uploads_private — закрыть от nginx загрузки, которые сайт не отдаёт. Только после nginx_site:
# до него прежний конфиг сайта мог ещё отдавать их, и неудачная публикация оставила бы его без файлов.
uploads_private() {
	((UPLOADS_ENABLED && !UPLOADS_PUBLIC)) || return 0
	chgrp "$APP_GID" "$APP_DIR/shared/uploads"
	# Пять цифр: иначе chmod оставит каталогу setgid.
	chmod 00750 "$APP_DIR/shared/uploads"
	ok "загрузки закрыты от nginx: сайт их не отдаёт"
}

PORTS_LOCK=/run/airlok-ports.lock

allocate_port() {
	local f=$APP_DIR/shared/port p lock
	if [[ -s $f ]]; then
		APP_PORT=$(<"$f")
		return
	fi
	# Под замком: первая публикация соседа, начатая в ту же секунду, выбрала бы тот же порт.
	private_lock "$PORTS_LOCK"
	exec {lock}>"$PORTS_LOCK"
	flock "$lock"
	for ((p = 3100; p < 3300; p++)); do
		grep -qsx "$p" "$APPS_ROOT"/*/shared/port && continue
		[[ -n $(ss -H -tln "( sport = :${p} )") ]] && continue
		APP_PORT=$p
		echo "$p" >"$f"
		exec {lock}>&-
		return
	done
	die "не нашли свободный порт в диапазоне 3100–3299"
}

# app_env — переменные, которые задаёт сам рецепт, и пароль базы, которую он заводит. Действовать они начнут вместе с новой версией: порт и
# постоянную папку человек меняет, и прежняя с чужими не заработала бы.
app_env() {
	local db_env=$APP_DIR/shared/db.env pw=""
	if ((DB_ENABLED)); then
		if [[ ! -s $db_env ]]; then
			printf 'POSTGRES_USER=app\nPOSTGRES_DB=app\nPOSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 24)" |
				write_if_changed "$db_env" 0600
			ok "сгенерирован пароль базы"
		fi
		pw=$(sed -n 's/^POSTGRES_PASSWORD=//p' "$db_env")
	fi

	{
		echo "NODE_ENV=production"
		echo "NEXT_TELEMETRY_DISABLED=1"
		echo "HOME=/tmp"
		echo "PORT=${CONTAINER_PORT}"
		echo "HOST=0.0.0.0"
		echo "HOSTNAME=0.0.0.0"
		if ((DB_ENABLED)); then
			[[ $'\n'$DOCKER_DB_ENV == *$'\n'DATABASE_URL=* ]] || echo "DATABASE_URL=postgres://app:${pw}@db:5432/app"
			# Переменные базы под именами, которые проект дал им в compose.yml.
			[[ -z $DOCKER_DB_ENV ]] || printf '%s\n' "${DOCKER_DB_ENV//\{password\}/$pw}"
		fi
		if ((UPLOADS_ENABLED)); then
			echo "UPLOAD_DIR=/data/uploads"
			echo "UPLOAD_MAX_BYTES=$((UPLOAD_MAX_MB * 1024 * 1024))"
		fi
		if ((DATA_ENABLED)); then echo "DATA_DIR=${DATA_PATHS##* }"; fi
	} | write_if_changed "$APP_DIR/shared/app.env.new" 0600 || true
	# Значения из compose.yml проекта слабее всех остальных: файл стоит первым в env_file.
	if [[ -n $DOCKER_DEFAULTS ]]; then
		printf '%s\n' "$DOCKER_DEFAULTS" | write_if_changed "$APP_DIR/shared/defaults.env" 0600 || true
	else
		rm -f "$APP_DIR/shared/defaults.env"
	fi
}

secrets() {
	step "Секреты"
	local user_env=$APP_DIR/shared/user.env panel_env=$APP_DIR/shared/panel.env
	# Службам из compose переменные раздаёт их compose.yml.
	[[ $APP_STACK == compose ]] || app_env
	[[ -f $user_env ]] || install -m 600 /dev/null "$user_env"
	# Переменные из дашборда агент расшифровал перед выкаткой; файл заменяется целиком, так
	# что удалённая в дашборде переменная пропадёт. Выкатка без агента его не трогает.
	if [[ -n ${AIRLOK_PANEL_ENV:-} ]]; then
		write_if_changed "$panel_env" 0600 <"$AIRLOK_PANEL_ENV" || true
	fi
	[[ -f $panel_env ]] || install -m 600 /dev/null "$panel_env"
	ok "секреты в ${APP_DIR}/shared, права 600, в репозиторий не попадают"

	# Обязательные — из airlok.yml и compose.yml проекта. Без них приложение упало бы при
	# запуске, а узнать об этом лучше до сборки, чем через несколько минут.
	local missing waiting
	missing=$(missing_env $ENV_NAMES)
	if [[ -n $missing ]]; then
		die "не заданы обязательные переменные: ${missing}. Посмотрите в airlok.yml или compose.yml проекта, что в них должно быть, задайте их $(env_where "$APP_NAME" "${missing%% *}") и опубликуйте снова${ENV_BLANK:+. Если не нужны, задайте пустыми: ${ENV_BLANK}}"
	fi
	waiting=$(missing_env ${ENV_HINTS:-})
	if [[ -n $waiting ]]; then
		note "проект ждёт переменные из .env.example: ${waiting} — если приложение без них не запустится, задайте их $(env_where "$APP_NAME" "${waiting%% *}")"
	fi

	# Переменные сборки: NEXT_PUBLIC_*, VITE_* и отмеченные build: true в airlok.yml — их
	# встраивают в код. Остальные значения сборка не получает: в ней работают скрипты чужих пакетов.
	mapfile -d '' -t BUILD_ENV < <(python3 "$RECIPES_DIR/envkey.py" build-env "${ENV_BUILD:-}" "${ENV_NO_BUILD:-}" "$user_env" "$panel_env")
	BUILD_ENV_SUM=""
	if ((${#BUILD_ENV[@]})); then
		BUILD_ENV_SUM=$(printf '%s\0' "${BUILD_ENV[@]}" | sha256sum | cut -d' ' -f1)
	fi
}

# use_release ПАПКА — работать с этим выпуском. Папка и образы называются одинаково: ID, а у следующих сборок того же коммита — ID_ВРЕМЯ.
# shellcheck disable=SC2034 # IMAGE_TAG читает parts.sh
use_release() {
	RELEASE=$1
	case $APP_STACK in
	docker) RUN_IMAGE=$(release_image "$(basename "$1")") ;;
	compose) IMAGE_TAG=$(release_image "$(basename "$1")") ;;
	esac
}

# release_id ПАПКА — номер выпуска по имени его папки.
release_id() {
	local name
	name=$(basename "$1")
	echo "${name%%_*}"
}

prepare_release() {
	step "Релиз"
	local src=$1 id dir files=() again=0
	id=${AIRLOK_RELEASE_ID:-$(git -C "$src" rev-parse --short=12 HEAD 2>/dev/null || date +%Y%m%d-%H%M%S)}
	[[ $id =~ ^[A-Za-z0-9-]+$ ]] || die "некорректный id релиза: ${id}"
	RELEASE_ID=$id
	# compose читает .env проекта, и образцы переменных тоже нужны его службам.
	local env=(--exclude '.env*')
	[[ $APP_STACK != compose ]] || env=()
	# Релиз из GitHub однозначно задан коммитом и переменными сборки (их отпечаток лежит в
	# .built), поэтому уже собранный можно взять как есть: откат занимает секунды, а не новую сборку.
	REUSED=0
	for dir in "$APP_DIR/releases/$id" "$APP_DIR/releases/${id}"_*; do
		[[ -n ${AIRLOK_RELEASE_ID:-} && -d $dir && -f ${dir}.built ]] || continue
		use_release "$dir"
		if [[ $(<"${dir}.built") == "$BUILD_ENV_SUM" ]] && release_images; then
			REUSED=1
			# Адрес проверки — у каждого релиза свой: при откате проверяется то, что было в его airlok.yml.
			printf '%s' "$HEALTH_PATH" >"${RELEASE}.health"
			ok "релиз ${id} уже собран, используем его"
			return
		fi
		again=1
	done
	((!again)) || note "переменные сборки, версия среды или образ сборки изменились с прошлой сборки ${id} — собираем заново"
	drop_unfinished
	# Прежнюю сборку не трогаем: на ней может работать приложение, и к ней оно вернётся, если новая не удастся.
	use_release "$APP_DIR/releases/$id"
	[[ ! -e $RELEASE ]] || use_release "${RELEASE}_$(date +%s)"
	rm -rf "$RELEASE" "${RELEASE}.built"
	install -d -m 755 "$RELEASE"
	printf '%s' "$HEALTH_PATH" >"${RELEASE}.health"
	# Пока сборка не закончилась, релиз помечен: оборванный убирает drop_build или следующая публикация.
	touch "${RELEASE}.building"
	# --safe-links: ссылки за пределы проекта не копируются, если код пришёл не через github-deploy.sh.
	rsync -a --safe-links --exclude .git --exclude node_modules --exclude .next --exclude .venv --exclude __pycache__ \
		"${env[@]}" "$src/" "$RELEASE/"
	# rsync оставил папке время исходников, а clean_releases судит по нему, какие выпуски старые.
	touch "$RELEASE"
	chown -R "$BUILD_USER:$BUILD_USER" "$RELEASE"
	if ((${#env[@]})) && [[ -n $(find "$src" -maxdepth 1 -name '.env*' ! -name '*.example') ]]; then
		note ".env из проекта не копируется: секреты задаются в ${APP_DIR}/shared/user.env"
	fi
	case $APP_STACK in
	docker) git_history "$DOCKER_FILE" ;;
	compose)
		parts_same
		mapfile -t files < <(parts dockerfiles "$WORK")
		git_history "${files[@]}"
		;;
	esac
	ok "релиз ${id}"
}

# release_images — на месте ли образы, собранные по Dockerfile для этого релиза.
release_images() {
	case $APP_STACK in
	docker) docker image inspect "$RUN_IMAGE" >/dev/null 2>&1 ;;
	compose) parts_images ;;
	esac
}

# git_history DOCKERFILE… — .git для Dockerfile, который сам его просит: версию программы он берёт из git. Только этот коммит, без
# истории и без адреса репозитория; после сборки убирается.
git_history() {
	local name file wanted=0 tmp
	[[ -n ${AIRLOK_GIT_DIR:-} && ${AIRLOK_GIT_SHA:-} =~ ^[0-9a-f]{40,64}$ && -d $AIRLOK_GIT_DIR ]] || return 0
	for name in "$@"; do
		file=$(release_path "$name") && grep -qE '(^|[^[:alnum:]._])\.git([^[:alnum:]_]|$)|git (describe|rev-parse|log)' "$file" && wanted=1
	done
	((wanted)) || return 0
	tmp=$(mktemp -d)
	if git init -q --bare "$tmp/git" && git --git-dir="$tmp/git" fetch -q --depth 1 "file://$AIRLOK_GIT_DIR" "$AIRLOK_GIT_SHA" &&
		git --git-dir="$tmp/git" update-ref --no-deref HEAD "$AIRLOK_GIT_SHA" && git --git-dir="$tmp/git" read-tree HEAD &&
		git --git-dir="$tmp/git" config core.bare false; then
		rm -f "$tmp/git/FETCH_HEAD"
		mv "$tmp/git" "$RELEASE/.git"
		chown -R "$BUILD_USER:$BUILD_USER" "$RELEASE/.git"
	else
		note "не удалось приготовить .git для сборки: собираем без него"
	fi
	rm -rf "$tmp"
}

# drop_unfinished — релизы, сборку которых оборвали так, что убрать их было некому (KILL, выключение).
drop_unfinished() {
	local mark dir current
	current=$(readlink -f "$APP_DIR/current" 2>/dev/null) || current=""
	for mark in "$APP_DIR"/releases/*.building; do
		[[ -e $mark ]] || continue
		dir=${mark%.building}
		if [[ -z $current || $(readlink -f "$dir" 2>/dev/null) != "$current" ]]; then
			rm -rf "$dir" "${dir}.built"
			[[ ! ${APP_STACK:-} =~ ^(docker|compose)$ ]] || drop_images "$(basename "$dir")"
		fi
		rm -f "$mark"
	done
	return 0
}

# drop_build — сборку оборвали или она не удалась: контейнер сборки и недособранный релиз (сотни
# мегабайт node_modules) не должны пережить публикацию. Лог сборки остаётся.
drop_build() {
	docker rm -f "airlok-build-${APP_NAME}" >/dev/null 2>&1 || true
	[[ -n ${RELEASE:-} && -e ${RELEASE}.building ]] || return 0
	rm -f "${RELEASE}.Dockerfile" "${RELEASE}.Dockerfile.dockerignore"
	if [[ ! -L $APP_DIR/current || $(readlink -f "$RELEASE") != "$(readlink -f "$APP_DIR/current")" ]]; then
		rm -rf "$RELEASE" "${RELEASE}.built"
		# Часть служб могла собраться.
		[[ ! ${APP_STACK:-} =~ ^(docker|compose)$ ]] || drop_images "$(basename "$RELEASE")"
	fi
	rm -f "${RELEASE}.building"
}

# Образы сборки и запуска: версии только из списка, который проверил detect.py. Образ по
# Dockerfile появится при сборке.
images() {
	case $APP_STACK in
	python) BUILD_IMAGE=python:${PYTHON_VERSION}-slim-bookworm RUN_IMAGE=$BUILD_IMAGE ;;
	# Программа запускается в том же образе: он уже скачан для сборки, в нём корневые
	# сертификаты для HTTPS и та же glibc, с которой собиралась программа с cgo.
	go) BUILD_IMAGE=golang:${GO_VERSION}-bookworm RUN_IMAGE=$BUILD_IMAGE ;;
	static) BUILD_IMAGE=node:${NODE_VERSION}-bookworm-slim RUN_IMAGE=$STATIC_IMAGE ;;
	docker | compose) BUILD_IMAGE="" RUN_IMAGE="" ;;
	*) BUILD_IMAGE=node:${NODE_VERSION}-bookworm-slim RUN_IMAGE=$BUILD_IMAGE ;;
	esac
}

# pull_base ОБРАЗ — скачать базовый образ заново, если пора. Неудача публикацию не останавливает:
# если образ уже есть, сборка идёт на прежнем, а если нет — его попробует скачать сама сборка.
pull_base() {
	local image=$1 stamp
	stamp=$BASE_STAMPS/$(printf '%s' "$image" | tr -c 'A-Za-z0-9._-' '_')
	[[ -n $(find "$stamp" -mmin "-${BASE_PULL_MINUTES}" 2>/dev/null) ]] && return 0
	[[ -n $(find "${stamp}.failed" -mmin "-${BASE_RETRY_MINUTES}" 2>/dev/null) ]] && return 0
	install -d -m 755 "$BASE_STAMPS"
	if timeout 300 docker pull -q "$image" >/dev/null 2>&1; then
		touch "$stamp"
		rm -f "${stamp}.failed"
		return 0
	fi
	touch "${stamp}.failed"
	if docker image inspect "$image" >/dev/null 2>&1; then
		note "не удалось обновить базовый образ ${image}, собираю на прежнем"
	fi
	return 0
}

# base_images — свежие базовые образы до сборки. Node.js, Python, nginx и Postgres живут в образе
# запуска и обновляются при пересоздании контейнера, а Go вшит в собранную программу: для Go
# идентификатор образа сборки входит в отпечаток релиза, и после обновления Go релиз собирается
# заново. Образ по Dockerfile обновляет docker build --pull (build_image).
# Имя образа сборки тоже входит в отпечаток: node_modules с нативными модулями и .venv собраны под
# свою версию среды, а её меняет не только проект, но и обновление агента (правила выбора версии).
base_images() {
	local image id
	for image in $BUILD_IMAGE $RUN_IMAGE; do pull_base "$image"; done
	if ((DB_ENABLED)); then pull_base "$PG_IMAGE"; fi
	if [[ -n $BUILD_IMAGE ]]; then
		BUILD_ENV_SUM=$(printf '%s\n%s' "$BUILD_ENV_SUM" "$BUILD_IMAGE" | sha256sum | cut -d' ' -f1)
	fi
	if [[ $APP_STACK == go ]] && id=$(docker image inspect --format '{{.Id}}' "$BUILD_IMAGE" 2>/dev/null) && [[ -n $id ]]; then
		BUILD_ENV_SUM=$(printf '%s\n%s' "$BUILD_ENV_SUM" "$id" | sha256sum | cut -d' ' -f1)
	fi
	# Сменили папку проекта, а коммит тот же.
	if [[ -n ${AIRLOK_ROOT_DIR:-} ]]; then
		BUILD_ENV_SUM=$(printf '%s\n%s' "$BUILD_ENV_SUM" "$AIRLOK_ROOT_DIR" | sha256sum | cut -d' ' -f1)
	fi
	if [[ $APP_STACK == compose ]]; then
		BUILD_ENV_SUM=$({ printf '%s\0' "$BUILD_ENV_SUM" && parts builds "$WORK"; } | sha256sum | cut -d' ' -f1)
	fi
	return 0
}

# slice_stat ФАЙЛ ПОЛЕ — число из статистики общей cgroup сборок; её ещё нет — 0.
slice_stat() {
	local n
	n=$(awk -v name="$2" '$1 == name {print $2}' "$BUILD_CGROUP/$1" 2>/dev/null) || true
	echo "${n:-0}"
}

# build_limits — память сборки: три четверти памяти сервера, но не больше, чем сейчас свободно за
# вычетом запаса для сайтов и базы, и не меньше 1 ГБ — столько просит next build, и столько было
# всегда. Swap сверху — не больше самой памяти.
build_limits() {
	local total="" avail="" swap="" room
	read -r total avail swap < <(awk '/^MemTotal:/{t=int($2/1024)} /^MemAvailable:/{a=int($2/1024)} /^SwapTotal:/{s=int($2/1024)}
		END{print t+0, a+0, s+0}' /proc/meminfo 2>/dev/null) || true
	BUILD_MEM=$((${total:-0} * 3 / 4))
	((${avail:-0} - BUILD_MEM_RESERVE_MB >= BUILD_MEM)) || BUILD_MEM=$((${avail:-0} - BUILD_MEM_RESERVE_MB))
	((BUILD_MEM >= 1024)) || BUILD_MEM=1024
	# Предел slice общий для всех сборок: занятое теми, что уже идут, для него свободно, иначе новая сборка урезала бы его им.
	SLICE_MEM=$((${avail:-0} + $(slice_stat memory.stat anon) / 1048576 - BUILD_MEM_RESERVE_MB))
	((SLICE_MEM <= ${total:-0} * 3 / 4)) || SLICE_MEM=$((${total:-0} * 3 / 4))
	((SLICE_MEM >= BUILD_MEM)) || SLICE_MEM=$BUILD_MEM
	SLICE_KILLS=$(slice_stat memory.events oom_kill)
	swap=${swap:-0}
	SERVER_MEMORY="${total:-0} МБ и ${swap} МБ swap"
	room=$((${avail:-0} + swap - BUILD_MEM_RESERVE_MB))
	((swap <= BUILD_MEM)) || swap=$BUILD_MEM
	BUILD_MEM_SWAP=$((BUILD_MEM + swap))
	((room <= BUILD_MEM_SWAP)) || room=$BUILD_MEM_SWAP
	# Сам Node берёт под кучу не больше половины памяти: меньше этого предлагать незачем (heap_full).
	HEAP_MAX=$((room * 3 / 4))
	((HEAP_MAX > ${total:-0} / 2)) || HEAP_MAX=0
	NODE_HEAP=0 BUILD_STALLED=0
	if ((HEAP_MAX)) && [[ -e $BASE_STAMPS/app-${APP_NAME}.heap ]] && ! own_node_options; then NODE_HEAP=$HEAP_MAX; fi
}

HEAP_OUT='JavaScript heap out of memory'

# own_node_options — проект задаёт предел памяти Node сам: его значение не трогаем. Одного имени NODE_OPTIONS в Dockerfile
# мало: «ENV NODE_OPTIONS=$NODE_OPTIONS» только принимает чужое.
own_node_options() {
	[[ $'\n'$(printf '%s\n' "${BUILD_ENV[@]}" "${PART_ARGS[@]}")$'\n'$DOCKER_ARGS == *$'\n'NODE_OPTIONS=* ]] && return 0
	[[ $APP_STACK =~ ^(docker|compose)$ ]] && grep -qE 'max[-_]old[-_]space[-_]size' "$(release_path "$DOCKER_FILE")" 2>/dev/null
}

# heap_full ЛОГ — Node остановил сборку на своём пределе: это половина памяти сервера, а о swap он не знает. Памяти ещё
# хватает — соберём второй раз с большим пределом. Удалось — следующие сборки приложения сразу идут с ним.
heap_full() {
	((!BUILD_STALLED && !NODE_HEAP && HEAP_MAX)) && grep -q "$HEAP_OUT" "$1" && ! own_node_options || return 1
	NODE_HEAP=$HEAP_MAX
	note "Node занял всю память, которую сам себе отвёл, — собираем ещё раз и разрешаем ему ${NODE_HEAP} МБ, вместе со swap"
}

heap_works() {
	((NODE_HEAP)) || return 0
	install -d -m 755 "$BASE_STAMPS"
	touch "$BASE_STAMPS/app-${APP_NAME}.heap"
}

# memory_out ЛОГ — чем помочь сборке, которой не хватило памяти; ошибка — дело не в памяти.
memory_out() {
	if ((BUILD_STALLED)); then
		printf 'остановили сборку: ей не хватало памяти, и из-за подкачки с диска весь сервер почти не отвечал. На сервере %s. Добавьте серверу памяти или уберите из сборки тяжёлые пакеты' "$SERVER_MEMORY"
	elif grep -q "$HEAP_OUT" "$1" && own_node_options; then
		printf 'Node не хватило памяти, а предел ему задаёт сам проект в NODE_OPTIONS: увеличьте там --max-old-space-size'
	elif (($(slice_stat memory.events oom_kill) > SLICE_KILLS)) || grep -qE "$HEAP_OUT|signal: killed|exit code: 137|^Killed\$|Cannot allocate memory" "$1"; then
		printf 'сборке не хватило памяти: на сервере %s. Добавьте серверу памяти или уберите из сборки тяжёлые пакеты' "$SERVER_MEMORY"
	else
		return 1
	fi
}

# build_slice — slice всех сборок: вес CPU 20 против 100 у system.slice, где работают сайты, nginx и
# база, и общий предел памяти. Вес задаёт сам slice, а не --cpu-shares: как Docker пересчитывает доли
# в вес cgroup v2, зависит от его версии (в 29 — 512 → 59). Slice запускается заранее: каталог, который
# создал бы BuildKit для шагов RUN, сам по себе ни веса, ни предела не получает. Только при драйвере
# cgroup systemd. Docker, который однажды отказался от slice в docker build, — до его обновления без
# slice: иначе каждая публикация собиралась бы дважды. В имени slice нет дефиса: «airlok-build.slice»
# systemd вложил бы в «airlok.slice», и вес 20 сравнивался бы только внутри неё, а не с сайтами; к тому
# же BuildKit понимает --cgroup-parent как путь от корня cgroup — у slice без дефиса это он сам.
build_slice() {
	BUILD_PARENT=()
	BUILD_DOCKER=$(docker info -f '{{.CgroupDriver}} {{.ServerVersion}}' 2>/dev/null) || return 0
	[[ $BUILD_DOCKER == "systemd "* ]] || return 0
	[[ ! $APP_STACK =~ ^(docker|compose)$ || $(cat "$SLICE_REFUSED" 2>/dev/null) != "$BUILD_DOCKER" ]] || return 0
	if write_if_changed "/etc/systemd/system/${BUILD_SLICE}" 0644 <<EOF; then
[Unit]
Description=Сборки приложений Airlok

[Slice]
CPUWeight=20
IOWeight=20
MemoryMax=${SLICE_MEM}M
EOF
		if ! systemctl daemon-reload; then
			note "systemd не перечитал ${BUILD_SLICE} — сборка идёт без пониженного приоритета"
			return 0
		fi
	fi
	if ! systemctl start "$BUILD_SLICE"; then
		note "не запустился ${BUILD_SLICE} — сборка идёт без пониженного приоритета"
		return 0
	fi
	BUILD_PARENT=(--cgroup-parent "$BUILD_SLICE")
}

# slice_cleanup — пустые группы шагов, которые BuildKit оставляет в slice после сборки. rmdir не
# удаляет группу, где ещё есть процессы: сборка другого приложения не пострадает.
slice_cleanup() {
	local dir
	for dir in "/sys/fs/cgroup/${BUILD_SLICE}/buildkit"/*/; do
		[[ -d $dir ]] && rmdir "$dir" 2>/dev/null || true
	done
	return 0
}

# slice_refused ЛОГ — docker build упал, потому что не принял --cgroup-parent: ошибка самого Docker,
# а не вывод шага сборки (у BuildKit тот идёт строками #N, а упавший шаг — «did not complete»).
slice_refused() {
	((${#BUILD_PARENT[@]})) || return 1
	grep -E '^(ERROR|Error response from daemon|error)' "$1" | grep -i cgroup | grep -qv 'did not complete successfully'
}

# disk_free — свободно на диске с кэшами сборки, МБ; не узнать — 0.
disk_free() {
	local free
	free=$(df -Pm "$BUILD_CACHE_ROOT" 2>/dev/null | awk 'NR==2{print $4}') || free=0
	echo "${free:-0}"
}

# cache_limit — предел кэша одного приложения: десятая часть диска, от 1 до 3 ГБ. У крупного
# Next.js кэш npm и .next/cache вместе больше гигабайта, и на диске побольше предел в 1 ГБ стирал бы
# кэш через сборку; на 10–20 ГБ он остаётся 1–2 ГБ.
cache_limit() {
	local total limit
	total=$(df -Pm "$BUILD_CACHE_ROOT" 2>/dev/null | awk 'NR==2{print $2}') || total=0
	limit=$((${total:-0} / 10))
	((limit >= 1024)) || limit=1024
	((limit <= 3072)) || limit=3072
	echo "$limit"
}

# evict_caches — на диске мало места: стираем кэши сборки всех приложений вместе со снимками
# зависимостей, начиная с тех, чьи сборки шли давнее всего, пока места не станет достаточно. Кэш
# собираемого приложения — последним.
# Время сборки — в ИМЯ.used рядом с кэшем: сама сборка его не подделает.
evict_caches() {
	local dir name stamp order=()
	for dir in "$BUILD_CACHE_ROOT"/*/; do
		name=$(basename "$dir")
		if [[ ! -L ${dir%/} && $name =~ ^[a-z][a-z0-9-]{1,30}$ && $name != "$APP_NAME" && ! -e $BUILD_CACHE_ROOT/$name.used ]]; then
			order+=("$name")
		fi
	done
	while IFS= read -r stamp; do
		name=$(basename "$stamp" .used)
		if [[ $name =~ ^[a-z][a-z0-9-]{1,30}$ && $name != "$APP_NAME" ]]; then
			order+=("$name")
		fi
	done < <(cd "$BUILD_CACHE_ROOT" && ls -1tr -- *.used 2>/dev/null)
	order+=("$APP_NAME")
	for name in "${order[@]}"; do
		(($(disk_free) < BUILD_CACHE_MIN_FREE_MB)) || break
		dir=$BUILD_CACHE_ROOT/$name
		[[ -d $dir && ! -L $dir ]] || continue
		modules_drop "$name"
		rm -rf --one-file-system "$dir"
		note "кэш сборки ${name} стёрт: на диске мало места"
	done
	return 0
}

# deps_sum — отпечаток файлов зависимостей релиза.
deps_sum() {
	local f files=()
	for f in "${DEPS_FILES[@]}"; do
		if [[ -f $RELEASE/$f && ! -L $RELEASE/$f ]]; then files+=("$f"); fi
	done
	if ((${#files[@]} == 0)); then
		echo none
		return 0
	fi
	(cd "$RELEASE" && sha256sum -- "${files[@]}") | sha256sum | cut -d' ' -f1
}

# build_cache — постоянный кэш пакетов и сборки этого приложения, монтируется в контейнер сборки.
# Свой у каждого приложения: в него пишет код сборки, а соседнему приложению он не виден. Сверх
# предела кэш стирается целиком, а при нехватке места на диске сначала стираются чужие давние кэши;
# места всё равно мало — сборка идёт без кэша: медленнее, но не падает из-за него.
#
# Колёса pip, модули Go, .next/cache и распакованные npx-пакеты с lock-файлом никто не сверяет:
# вредная зависимость, однажды выполненная при сборке, жила бы в них и после удаления. Поэтому при
# смене файлов зависимостей остаются только архивы npm (_cacache) — npm сверяет их с хешами из lock-файла.
build_cache() {
	BUILD_CACHE=""
	local dir=$BUILD_CACHE_ROOT/$APP_NAME used sum
	install -d -m 700 -o root -g root "$BUILD_CACHE_ROOT"
	# Каталог кэша меняет только root, но не ссылкой ли он стал — проверить дешевле, чем довериться.
	if [[ -L $dir || (-e $dir && ! -d $dir) ]]; then
		rm -f "$dir"
	fi
	sum=$(deps_sum) || sum=unknown
	if [[ -d $dir ]]; then
		used=$(du -sxm "$dir" 2>/dev/null | cut -f1) || used=0
		if ((${used:-0} > $(cache_limit))); then
			rm -rf --one-file-system "$dir"
			modules_drop
			note "кэш сборки больше предела — очищен, эта сборка с нуля"
		elif [[ $(cat "$dir.deps" 2>/dev/null) != "$sum" ]]; then
			modules_drop
			find "$dir" -mindepth 1 -maxdepth 1 ! -name npm -exec rm -rf --one-file-system {} +
			if [[ -d $dir/npm && ! -L $dir/npm ]]; then
				find "$dir/npm" -mindepth 1 -maxdepth 1 ! -name _cacache -exec rm -rf --one-file-system {} +
			fi
			note "зависимости изменились — кэш сборки сброшен, кроме архивов npm"
		fi
	fi
	if (($(disk_free) < BUILD_CACHE_MIN_FREE_MB)); then
		evict_caches
		if (($(disk_free) < BUILD_CACHE_MIN_FREE_MB)); then
			note "на диске свободно $(disk_free) МБ — собираем без кэша"
			return 0
		fi
	fi
	install -d -m 700 -o "$BUILD_USER" -g "$BUILD_USER" "$dir"
	printf '%s\n' "$sum" >"$dir.deps"
	touch "$dir.used"
	BUILD_CACHE=$dir
}

# cache_spoiled ЛОГ — сборка упала на испорченном или переполненном кэше, а не на коде проекта.
cache_spoiled() {
	[[ -n $BUILD_CACHE ]] && grep -qE 'EINTEGRITY|ERR_PNPM_TARBALL_INTEGRITY|ENOSPC|No space left on device|[Cc]orrupt|checksum mismatch' "$1"
}

# Снимок зависимостей: node_modules или .venv после удачной установки лежат в ИМЯ.modules рядом с кэшем
# приложения, а ключ — в ИМЯ.modules.key. Пока не изменились файлы зависимостей, образ сборки, команда
# установки и переменные сборки, установку заменяет копия снимка: npm ci и pip install по тёплому кэшу
# пакетов всё равно распаковывают десятки тысяч файлов, а копия на диске — секунды. Снимок вне каталога,
# который монтируется в контейнер: код сборки не может подменить его для следующих сборок.

# modules_outputs — что оставляет в релизе установка зависимостей.
modules_outputs() {
	if [[ $APP_STACK == python ]]; then
		echo .venv
	else
		echo node_modules .airlok/bun .airlok/corepack
	fi
}

# plain_path ПУТЬ — путь внутри релиза без ссылок: root читает и пишет по нему, не выходя из релиза.
plain_path() {
	local part path=$RELEASE parts=()
	IFS=/ read -ra parts <<<"$1"
	for part in "${parts[@]}"; do
		path+=/$part
		[[ ! -L $path ]] || return 1
	done
}

# modules_key — ключ снимка для этой сборки. Ошибка — снимок не подходит: установка зависит не только
# от файлов зависимостей или берёт свежие версии (detect.py reusable-install), файл зависимостей —
# ссылка и не входит в отпечаток, или образа сборки ещё нет на сервере. Что ещё читает установка
# (схему Prisma), detect.py возвращает отпечатком.
modules_key() {
	local f id sum extra
	[[ -n $BUILD_INSTALL && -n $BUILD_CACHE ]] || return 1
	for f in "${DEPS_FILES[@]}"; do
		[[ ! -L $RELEASE/$f ]] || return 1
	done
	extra=$(python3 "$RECIPES_DIR/detect.py" reusable-install "$RELEASE" "$APP_STACK") || return 1
	id=$(docker image inspect --format '{{.Id}}' "$BUILD_IMAGE" 2>/dev/null) && [[ -n $id ]] || return 1
	sum=$(deps_sum) && [[ $sum != none ]] || return 1
	printf '%s\0' "$MODULES_REV" "$APP_STACK" "$sum" "$extra" "$BUILD_IMAGE" "$id" "$BUILD_INSTALL" "$BUILD_ENV_SUM" | sha256sum | cut -d' ' -f1
}

# modules_drop [ИМЯ] — убрать снимок зависимостей приложения вместе с недописанным.
modules_drop() {
	local snap=$BUILD_CACHE_ROOT/${1:-$APP_NAME}.modules
	rm -f "$snap.key"
	rm -rf --one-file-system "$snap" "$snap.tmp"
}

# modules_copy ОТКУДА КУДА — копия каталога: ссылки остаются ссылками, время изменения сохраняется —
# по нему Python решает, свежий ли .pyc, а npm — можно ли верить node_modules/.package-lock.json.
modules_copy() {
	cp -dR --preserve=mode,ownership,timestamps --reflink=auto "$1" "$2"
}

# modules_save КЛЮЧ — снимок того, что оставила удачная установка. Снимок больше предела кэша
# приложения не хранится.
modules_save() {
	local snap=$BUILD_CACHE_ROOT/$APP_NAME.modules name size saved=0
	local tmp=$snap.tmp
	modules_drop
	install -d -m 700 -o root -g root "$tmp" || return 1
	for name in $(modules_outputs); do
		plain_path "$name" || return 1
		[[ -d $RELEASE/$name ]] || continue
		if [[ $name == */* ]]; then install -d -m 700 "$tmp/${name%/*}" || return 1; fi
		modules_copy "$RELEASE/$name" "$tmp/$name" || return 1
		saved=1
	done
	if ((!saved)); then
		rm -rf --one-file-system "$tmp"
		return 0
	fi
	# Каналы и сокеты зависимостям не нужны, а setuid и setgid в них ставить незачем.
	find "$tmp" ! -type d ! -type f ! -type l -delete || return 1
	find "$tmp" ! -type l -perm /6000 -exec chmod ug-s {} + || return 1
	size=$(du -sxm "$tmp" | cut -f1) || return 1
	if ((${size:-0} > $(cache_limit))); then
		rm -rf --one-file-system "$tmp"
		note "зависимости занимают ${size} МБ — больше предела кэша, следующая сборка поставит их заново"
		return 0
	fi
	mv -T "$tmp" "$snap" && printf '%s\n' "$1" >"$snap.key"
}

# modules_restore КЛЮЧ — скопировать в релиз снимок с этим ключом, если он не старше
# MODULES_MAX_MINUTES (время сохранения — у файла ключа). Владелец копии — пользователь сборки: ей туда
# писать. Не вышло — недокопированное убирается, и зависимости ставятся как обычно.
modules_restore() {
	local snap=$BUILD_CACHE_ROOT/$APP_NAME.modules name names=() broken=0
	[[ -d $snap && ! -L $snap && $(cat "$snap.key" 2>/dev/null) == "$1" ]] || return 1
	[[ -n $(find "$snap.key" -mmin "-${MODULES_MAX_MINUTES}" 2>/dev/null) ]] || return 1
	for name in $(modules_outputs); do
		[[ -d $snap/$name && ! -L $snap/$name ]] || continue
		plain_path "$name" || return 1
		names+=("$name")
	done
	((${#names[@]})) || return 1
	for name in "${names[@]}"; do
		rm -rf --one-file-system "${RELEASE:?}/$name"
		if [[ $name == */* ]] && ! install -d -o "$BUILD_UID" -g "$BUILD_GID" "$RELEASE/${name%/*}"; then
			broken=1
			break
		fi
		if ! modules_copy "$snap/$name" "$RELEASE/$name" || ! chown -hR "$BUILD_UID:$BUILD_GID" "$RELEASE/$name"; then
			broken=1
			break
		fi
	done
	((broken)) || return 0
	for name in "${names[@]}"; do rm -rf --one-file-system "${RELEASE:?}/$name"; done
	return 1
}

# build_steps ЛОГ — установка зависимостей и сборка в контейнере. Если подходит снимок зависимостей,
# вместо установки — его копия и только тот шаг установки, что зависит от кода проекта (BUILD_COMPILE:
# байткод Python — код запуска не может писать в папку приложения); без него и без команды сборки
# контейнер не нужен вовсе. Если снимок подойдёт следующей сборке, установка и сборка идут разными
# запусками: снимок делается между ними, пока сборка не тронула зависимости.
build_steps() {
	local log=$1 key="" build=$BUILD_CMD script
	MODULES_RESTORED=0
	: >"$log"
	if [[ -n $BUILD_INSTALL ]]; then key=$(modules_key) || key=""; fi
	if [[ -z $key ]]; then
		script=$BUILD_INSTALL
		[[ -n $script && -n $build ]] && script+=" && "
		script+=$build
		[[ $APP_STACK == nextjs ]] && script=$(next_cache_script "$script")
		build_container "$script" "$log"
		return
	fi
	if [[ -n $build ]]; then
		[[ -n $BUILD_PREFIX ]] && build="${BUILD_PREFIX} && ${build}"
		[[ $APP_STACK == nextjs ]] && build=$(next_cache_script "$build")
	fi
	if modules_restore "$key"; then
		MODULES_RESTORED=1
		note "зависимости не менялись — взяты из прошлой сборки"
		echo "зависимости не менялись — взяты из прошлой сборки, без установки" >>"$log"
		script=$BUILD_COMPILE
		[[ -n $script && -n $build ]] && script+=" && "
		script+=$build
		[[ -z $script ]] || build_container "$script" "$log"
		return
	fi
	build_container "$BUILD_INSTALL" "$log" || return 1
	if ! modules_save "$key"; then
		modules_drop
		note "не удалось сохранить зависимости для следующих сборок — они поставят их заново"
	fi
	[[ -z $build ]] || build_container "$build" "$log"
}

# build_container СКРИПТ ЛОГ — установка зависимостей и сборка в контейнере, вывод дописывается в ЛОГ. Значения
# переменных сборки идут через окружение docker, а не аргументами: в ps их не видно. Агенту вывод
# нужен и в общем логе: дашборд показывает его по ходу выкатки. sh -x печатает каждую команду
# перед запуском: go build и go mod download молчат минутами, а так видно, какой шаг идёт.
# build_wait PID — дождаться сборки, которая идёт в фоне; за памятью сервера всё это время следит stall_watch.
build_wait() {
	local pid=$1 watch code=0
	stall_watch "$pid" >/dev/null 2>&1 </dev/null &
	watch=$!
	wait "$pid" || code=$?
	kill "$watch" 2>/dev/null || true
	if wait "$watch" 2>/dev/null; then BUILD_STALLED=1; fi
	return "$code"
}

# stall_watch PID — остановить сборки, если сервер несколько минут подряд почти всё время только ждёт память: сборка в swap
# сама уже не движется, а вместе с ней стоят сайты, база и SSH. Успех — остановил, иначе сборка кончилась раньше.
stall_watch() {
	local was now since=$EPOCHSECONDS bad=0
	[[ -w $BUILD_CGROUP/cgroup.kill ]] && was=$(memory_stall) || return 1
	while sleep "$STALL_STEP" && kill -0 "$1"; do
		now=$(memory_stall) || return 1
		if ((now - was > (EPOCHSECONDS - since) * 10000 * STALL_PERCENT)); then bad=$((bad + 1)); else bad=0; fi
		was=$now since=$EPOCHSECONDS
		((bad >= STALL_TIMES)) || continue
		trap '' TERM
		echo 1 >"$BUILD_CGROUP/cgroup.kill"
		return
	done
	return 1
}

# memory_stall — сколько микросекунд с запуска сервера все его процессы сразу ждали память.
memory_stall() {
	local kind total
	while read -r kind _ _ _ total; do
		[[ $kind != full ]] || { echo "${total#total=}"; return; }
	done <"$PRESSURE"
	return 1
}

build_container() {
	# Установка зависимостей выполняет скрипты чужих пакетов, поэтому у сборки нет ни
	# секретов, ни базы, ни прав: только папка релиза и доступ к реестрам пакетов.
	local pair passed=() cache=/tmp/airlok-cache mount=()
	((NODE_HEAP)) && passed+=(-e "NODE_OPTIONS=--max-old-space-size=${NODE_HEAP}")
	for pair in "${BUILD_ENV[@]}"; do passed+=(-e "${pair%%=*}"); done
	if [[ -n $BUILD_CACHE ]]; then
		cache=/cache
		mount=(-v "${BUILD_CACHE}:${cache}")
	fi
	# Приоритет CPU — у slice (build_slice); без него — доля 512 из 1024 у сайтов, вес которой зависит от
	# версии Docker. Меньше нельзя: если сайт завис и держит процессор, сборка исправления растянулась
	# бы до таймаута публикации. При нехватке памяти ядро первой убивает сборку, а не сайт.
	local priority=(--cpu-shares 512)
	((${#BUILD_PARENT[@]})) && priority=("${BUILD_PARENT[@]}")
	local run=(env "${BUILD_ENV[@]}" docker run --rm --name "airlok-build-${APP_NAME}"
		--user "${BUILD_UID}:${BUILD_GID}" --cap-drop ALL --security-opt no-new-privileges
		"${priority[@]}" --memory "${BUILD_MEM}m" --memory-swap "${BUILD_MEM_SWAP}m" --oom-score-adj 500 --pids-limit 512
		-e HOME=/tmp -e NEXT_TELEMETRY_DISABLED=1 -e PYTHONDONTWRITEBYTECODE=1
		-e "AIRLOK_CACHE=${cache}" -e "npm_config_cache=${cache}/npm" -e "PIP_CACHE_DIR=${cache}/pip"
		-e "XDG_CACHE_HOME=${cache}/xdg" -e "YARN_GLOBAL_FOLDER=${cache}/yarn-berry"
		-e "GOCACHE=${cache}/go-build" -e "GOMODCACHE=${cache}/go-mod" "${passed[@]}"
		"${mount[@]}" -v "${RELEASE}:/app" -w /app "$BUILD_IMAGE" sh -xc "$1")
	# Контейнер прошлой сборки, которую оборвали: с тем же именем новый не запустится.
	docker rm -f "airlok-build-${APP_NAME}" >/dev/null 2>&1 || true
	# В фоне и через wait: сигнал остановки ждёт конца обычной команды, а docker run пересылает его
	# контейнеру, где sh с PID 1 его не замечает, — сборка шла бы ещё минуты. wait сигнал прерывает,
	# и контейнер сразу убирает drop_build.
	if [[ ${AIRLOK_BUILD_OUTPUT:-} == 1 ]]; then
		("${run[@]}" 2>&1 | tee -a "$2") &
	else
		"${run[@]}" >>"$2" 2>&1 &
	fi
	build_wait $!
}

# release_path ПУТЬ — путь внутри релиза с развёрнутыми ссылками; ошибка, если он выходит наружу.
# Docker разворачивает ссылку в корне контекста и читает Dockerfile по ссылке от root.
release_path() {
	local root path
	root=$(realpath -e "$RELEASE") && path=$(realpath -e "${RELEASE}/$1") || return 1
	[[ $path == "$root" || $path == "$root"/* ]] || return 1
	printf '%s' "$path"
}

# client_safe ИМЯ — можно ли отдать переменную с таким именем программе docker: имена аргументов сборки выбирает проект.
client_safe() {
	[[ $1 =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] && { [[ ${1^^} =~ _(TOKEN|PASSWORD|PASS|SECRET|KEY|PAT)$ ]] || [[ ! ${1^^} =~ $CLIENT_ENV ]]; }
}

# build_image ЛОГ — сборка образа по Dockerfile проекта. Значения переменных сборки docker берёт из
# окружения: в ps их не видно. Шаги RUN идут в обычном контейнере сборки, а не на самом сервере.
# Всегда с --pull: без него FROM и COPY --from взяли бы образ самого сервера, который владелец или сосед собрали
# для себя. Скачанные слои Docker заново не качает.
build_image() {
	local args=(--progress plain) client=("${BUILD_ENV[@]}") pair line
	docker buildx version >/dev/null 2>&1 || args=()
	args+=(--pull)
	for pair in "${BUILD_ENV[@]}"; do args+=(--build-arg "${pair%%=*}"); done
	while IFS= read -r line; do
		# Этим аргументом проект выбрал бы свой сборщик в обход проверки ниже.
		[[ -n $line && $line != BUILDKIT_SYNTAX=* ]] && args+=(--build-arg "$line")
	done <<<"$DOCKER_ARGS"
	for pair in "${PART_ARGS[@]}"; do
		# Значение человека — через окружение: аргументы команды видны в ps всем пользователям сервера.
		if [[ " $PART_PRIVATE " == *" ${pair%%=*} "* ]] && client_safe "${pair%%=*}"; then
			args+=(--build-arg "${pair%%=*}")
			client+=("$pair")
		else
			args+=(--build-arg "$pair")
		fi
	done
	# Кэш RUN --mount=type=cache у BuildKit общий на весь сервер: через него одно приложение подложило бы файлы в
	# сборку другого. Последним: из двух одинаковых --build-arg действует последний, а прежние называет сам проект.
	args+=(--build-arg "BUILDKIT_CACHE_MOUNT_NS=${APP_NAME}")
	[[ -n $DOCKER_TARGET ]] && args+=(--target "$DOCKER_TARGET")
	local context file ignore
	context=$(release_path "$DOCKER_CONTEXT") || die "каталог сборки ${DOCKER_CONTEXT} — ссылка за пределы проекта, так нельзя"
	file=$(release_path "$DOCKER_FILE") || die "${DOCKER_FILE} — ссылка за пределы проекта, так нельзя"
	python3 "$RECIPES_DIR/dockerfile.py" frontend "$file" || die "${DOCKER_FILE} просит собирать его своей программой (# syntax=…): так можно только с docker/dockerfile"
	if ((NODE_HEAP)); then
		# Переменная попадает в шаг RUN, только если её назвал сам Dockerfile, поэтому собираем по копии с ARG.
		if python3 "$RECIPES_DIR/dockerfile.py" node-options "$file" "--max-old-space-size=${NODE_HEAP}" >"${RELEASE}.Dockerfile"; then
			ignore=$(release_path "${DOCKER_FILE}.dockerignore" 2>/dev/null) && cp "$ignore" "${RELEASE}.Dockerfile.dockerignore"
			file=${RELEASE}.Dockerfile
		fi
	fi
	local run=(env "${client[@]}" docker build "${BUILD_PARENT[@]}" "${args[@]}" -t "$RUN_IMAGE" -f "$file" "$context")
	# В фоне — как build_container: остановка не ждёт конца сборки. Клиент docker build, получив
	# сигнал, отменяет сборку, и BuildKit останавливает шаг RUN.
	if [[ ${AIRLOK_BUILD_OUTPUT:-} == 1 ]]; then
		("${run[@]}" 2>&1 | tee "$1") &
	else
		"${run[@]}" >"$1" 2>&1 &
	fi
	build_wait $! && return 0
	if slice_refused "$1"; then
		note "сборщик Docker не принял ${BUILD_SLICE}, собираем без пониженного приоритета"
		install -d -m 755 "$BASE_STAMPS"
		printf '%s\n' "$BUILD_DOCKER" >"$SLICE_REFUSED"
		BUILD_PARENT=()
		build_image "$@"
		return
	fi
	heap_full "$1" || return 1
	build_image "$@"
}

# next_cache — точка монтирования кэша Next.js. Каталог создаёт root, а .next писала сборка:
# ссылкой она направила бы его в любое место сервера.
next_cache() {
	if [[ -L ${RELEASE}/.next || -L ${RELEASE}/.next/cache ]]; then
		die "сборка оставила .next ссылкой — так нельзя, .next должен быть обычным каталогом"
	fi
	install -d "${RELEASE}/.next/cache"
}

# next_cache_script СКРИПТ — сборка Next.js с кэшем .next/cache от прошлой сборки. После удачной
# сборки кэш уходит из релиза обратно в кэш приложения: в работающем приложении на его месте
# tmpfs, и в релизе он только занимал бы диск. Переносит его сама сборка, от своего пользователя, —
# root по содержимому кэша не ходит. Неудача с кэшем сборку не роняет.
next_cache_script() {
	# shellcheck disable=SC2016 # переменные раскрывает sh в контейнере сборки
	printf '%s\n' \
		'if [ -d "$AIRLOK_CACHE/next" ]; then mkdir -p .next && cp -a "$AIRLOK_CACHE/next" .next/cache || true; fi' \
		'{' "$1" '} && { [ ! -d .next/cache ] || { rm -rf "$AIRLOK_CACHE/next" && mv .next/cache "$AIRLOK_CACHE/next"; } || true; }'
}

build() {
	if ((REUSED)); then
		stage_skip build "версия уже собрана"
		return 0
	fi
	step "Сборка: ${APP_FRAMEWORK}"
	stage build "$APP_FRAMEWORK"
	local log=${RELEASE}.build.log pair names=() line why built
	for pair in "${BUILD_ENV[@]}"; do names+=("${pair%%=*}"); done
	((${#names[@]})) && note "переменные сборки: ${names[*]}"
	private_log "$log"
	build_limits
	build_slice
	if [[ $APP_STACK == compose ]]; then
		built=1 FAILED=""
		parts_build || built=0
		slice_cleanup
		docker_cache
		rm -rf "${RELEASE}.Dockerfile" "${RELEASE}.Dockerfile.dockerignore" "$RELEASE/.git"
		((built)) || die "$FAILED"
		heap_works
		close_release
		return 0
	fi
	if [[ $APP_STACK == docker ]]; then
		while IFS= read -r line; do
			[[ -n $line ]] && note "внимание: $line"
		done <<<"$DOCKER_WARNINGS"
		built=0
		build_image "$log" && built=1
		slice_cleanup
		# И после неудачи: проект, который не собирается, занимает кэшем не меньше места.
		docker_cache
		rm -rf "${RELEASE}.Dockerfile" "${RELEASE}.Dockerfile.dockerignore" "$RELEASE/.git"
		if ((!built)); then
			[[ ${AIRLOK_BUILD_OUTPUT:-} == 1 ]] || tail -30 "$log" >&2
			why=$(memory_out "$log") && die "${why}. Полный лог: ${log}"
			die "сборка по ${DOCKER_FILE} не удалась, полный лог: ${log}$(hub_hint "$log")"
		fi
		heap_works
		close_release
		ok "образ собран по ${DOCKER_FILE}"
		return 0
	fi
	built=1
	if [[ -n $BUILD_INSTALL || -n $BUILD_CMD ]]; then
		build_cache
		build_steps "$log" || built=0
		if ((!built)) && heap_full "$log"; then
			prepare_release "$SOURCE_DIR"
			build_steps "$log" && built=1
		fi
		if ((!built)); then
			# Дело могло быть в самих зависимостях: следующая сборка поставит их заново.
			((MODULES_RESTORED)) && modules_drop
			# Только при признаках порчи кэша: ошибку в коде повтор лишь отодвинул бы на вторую сборку.
			if cache_spoiled "$log"; then
				note "сборка упала на испорченном кэше — стираем его и собираем ещё раз"
				rm -rf --one-file-system "$BUILD_CACHE"
				modules_drop
				install -d -m 700 -o "$BUILD_USER" -g "$BUILD_USER" "$BUILD_CACHE"
				prepare_release "$SOURCE_DIR"
				build_steps "$log" && built=1
			fi
		fi
	fi
	if ((!built)); then
		[[ ${AIRLOK_BUILD_OUTPUT:-} == 1 ]] || tail -30 "$log" >&2
		local outside
		# Без совпадений grep возвращает 1, и под pipefail рецепт оборвался бы, не назвав причину.
		outside=$(grep -oE "EACCES: permission denied, [a-z]+ '/[^']*'" "$log" | grep -vE "'/(app|tmp|cache)(/|')" | head -1) || true
		if [[ -n $outside ]]; then
			die "сборка пишет за пределы папки проекта (${outside#*, }): так бывает в монорепозитории, где фронтенд собирается в каталог бэкенда. Публикуйте каталог, в котором собирается всё приложение, или поправьте путь сборки. Полный лог: ${log}"
		fi
		why=$(memory_out "$log") && die "${why}. Полный лог: ${log}"
		die "сборка не удалась, полный лог: ${log}$(hub_hint "$log")"
	fi
	heap_works
	[[ $APP_STACK == nextjs ]] && next_cache
	# Каталог сайта проверяем сразу: без index.html выкатывать нечего.
	[[ $APP_STACK == static ]] && { static_root >/dev/null || exit 1; }
	close_release
	ok "собрано в изолированном контейнере, код передан root и закрыт на запись"
}

# close_release — сборка закончена: код передаём root и закрываем на запись. Права задаём явно, а не наследуем от
# исходников: временный каталог из mktemp имеет 700, и приложение не смогло бы прочитать собственный код.
close_release() {
	chown -R root:root "$RELEASE"
	chmod -R u+rwX,go+rX,go-w "$RELEASE"
	printf '%s' "$BUILD_ENV_SUM" >"${RELEASE}.built"
	# Собрался, но ещё не работал: запаса для отката такой не занимает (clean_releases).
	touch "${RELEASE}.untried"
	rm -f "${RELEASE}.building"
}

static_root() {
	local built=()
	[[ -n $BUILD_CMD ]] && built=(built)
	python3 "$RECIPES_DIR/detect.py" static-output "$RELEASE" "$BUILD_OUTPUT" "${built[@]}"
}

# static_conf — сайт для nginx внутри контейнера. Есть 404.html — сайт многостраничный и
# свою страницу ошибки отдаёт сам; нет — это SPA, и любой путь ведёт на index.html.
#
# Год и immutable — только файлам, которые целиком пишет сборка и имя которых она меняет: каталоги
# _astro, _next/static, _app/immutable и _nuxt (кроме builds — там манифест версии), а в assets — только
# JS и CSS с хешем в имени (index-BxYz12ab.js, main.3f9a1c2e.css). Остальное в assets могло прийти из
# public/assets как есть: картинку под тем же именем человек заменит, и посетители должны увидеть новую.
# Поэтому всё остальное, и HTML тоже, — с перепроверкой (no-cache). Хешированного файла нет — 404, а не
# SPA-запасной index.html: страница с кэшем на год сломала бы сайт до очистки кэша браузера.
#
# Новый конфиг проверяет nginx того же образа: конфиг, который он не примет, положил бы сайт.
#
# static_conf [ФАЙЛ]
static_conf() {
	local root fallback="/index.html" conf=${1:-$APP_DIR/shared/static.conf} new out
	root=$(static_root) || exit 1
	[[ -f $RELEASE/$root/404.html ]] && fallback="=404"
	new=$conf.new
	install -m 644 /dev/null "$new"
	cat >"$new" <<EOF
server {
    listen ${CONTAINER_PORT};
    server_tokens off;
    root /app/${root};
    index index.html;
    error_page 404 /404.html;
    add_header Cache-Control no-cache always;
    location ~ "^/(?:_astro/|_next/static/|_app/immutable/|_nuxt/(?!builds/))" {
        try_files \$uri =404;
        add_header Cache-Control "public, max-age=31536000, immutable";
    }
    location ~ "^/assets/(?:[^/]+/)*[^/]*[.-](?:(?=[A-Za-z0-9_-]{0,7}[0-9])(?=[A-Za-z0-9_-]{0,7}[a-z])(?=[A-Za-z0-9_-]{0,7}[A-Z])[A-Za-z0-9_-]{8}|(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{8,})\.(?:m?js|css)\$" {
        try_files \$uri =404;
        add_header Cache-Control "public, max-age=31536000, immutable";
    }
    location / { try_files \$uri \$uri/ \$uri.html ${fallback}; }
}
EOF
	if [[ -f $conf ]] && cmp -s "$new" "$conf"; then
		rm -f "$new"
		return 0
	fi
	if ! out=$(docker run --rm --network none --entrypoint nginx \
		-v "${new}:/etc/nginx/conf.d/default.conf:ro" "$STATIC_IMAGE" -t -q 2>&1); then
		rm -f "$new"
		die "nginx образа ${STATIC_IMAGE} не принял новый конфиг сайта — публикация остановлена, конфиг и контейнер сайта остались прежними: $(tail -3 <<<"$out")"
	fi
	sync "$new"
	mv -f "$new" "$conf"
}

# compose_command — команда запуска в compose.yml. JSON — это YAML, а $ удваиваем: иначе
# compose подставил бы вместо него переменные своего окружения.
compose_command() {
	case $APP_STACK in
	nextjs) echo '["node", "node_modules/next/dist/bin/next", "start", "-p", "'"$CONTAINER_PORT"'", "-H", "0.0.0.0"]' ;;
	static) echo '["nginx", "-g", "daemon off;"]' ;;
	*) python3 -I -c 'import json, sys; print(json.dumps(["sh", "-c", sys.argv[1]]).replace("$", "$$"))' "$RUN_CMD" ;;
	esac
}

write_compose() {
	COMPOSE_NEW=1
	{
		cat <<EOF
name: ${APP_NAME}
services:
  app:
    image: ${RUN_IMAGE}
EOF
		if [[ $APP_STACK != docker ]]; then
			echo "    working_dir: /app"
			echo "    command: $(compose_command)"
			# Приложение без обработчика SIGTERM с PID 1 сигнал не замечает, и сайт лежал бы все
			# 10 секунд до SIGKILL. В образах из Dockerfile PID 1 может быть нужен им самим.
			if command -v docker-init >/dev/null; then echo "    init: true"; fi
		elif [[ -n $RUN_CMD ]]; then
			echo "    entrypoint: []"
			echo "    command: $(compose_command)"
		fi
		cat <<EOF
    user: "${APP_UID}:${APP_GID}"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs:
      - /tmp:size=64m,noexec,nosuid,nodev
EOF
		local dir item mounts=()
		while IFS= read -r dir; do
			[[ -z $dir ]] || over_data "$dir" || echo "      - ${dir}:size=32m,mode=0755,noexec,nosuid,nodev,uid=${APP_UID},gid=${APP_GID}"
		done <<<"${WRITABLE_DIRS:-}"
		if [[ $APP_STACK == nextjs ]]; then
			echo "      - /app/.next/cache:size=128m,noexec,nosuid,nodev,uid=${APP_UID},gid=${APP_GID}"
		fi
		if [[ $APP_STACK == python ]]; then
			cat <<EOF
    environment:
      PATH: /app/.venv/bin:/usr/local/bin:/usr/bin:/bin
      PYTHONUNBUFFERED: "1"
      PYTHONDONTWRITEBYTECODE: "1"
      GRADIO_SERVER_NAME: 0.0.0.0
      GRADIO_SERVER_PORT: "${CONTAINER_PORT}"
EOF
		fi
		if [[ $APP_STACK == node ]]; then
			# node_modules/.bin — как у npm: скрипт из package.json запускается без него.
			local bun_path=""
			((APP_BUN)) && bun_path=/app/.airlok/bun/node_modules/.bin:
			cat <<EOF
    environment:
      PATH: ${bun_path}/app/node_modules/.bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
EOF
		fi
		if [[ $APP_STACK == docker && $APP_KIND == web ]]; then
			cat <<EOF
    environment:
      PORT: "${LISTEN_PORT}"
EOF
		fi
		echo "    env_file:"
		if [[ -f $APP_DIR/shared/defaults.env ]]; then
			echo "      - path: shared/defaults.env"
			echo "        required: false"
		fi
		cat <<EOF
      - path: shared/app.env
      - path: shared/user.env
        required: false
      - path: shared/panel.env
        required: false
EOF
		if [[ $APP_STACK != docker ]]; then mounts+=("${RELEASE}:/app:ro"); fi
		if [[ $APP_STACK == static ]]; then mounts+=("${APP_DIR}/shared/static.conf:/etc/nginx/conf.d/default.conf:ro"); fi
		for dir in $DATA_PATHS; do mounts+=("${APP_DIR}/shared/data:$dir"); done
		if ((UPLOADS_ENABLED)); then mounts+=("${APP_DIR}/shared/uploads:/data/uploads"); fi
		for item in "${DATA_GONE[@]}"; do mounts+=("${item/ /:}"); done
		if ((${#mounts[@]})); then
			echo "    volumes:"
			printf '      - %s\n' "${mounts[@]}"
		fi
		if [[ $APP_KIND == web ]]; then echo "    ports: [\"127.0.0.1:${APP_PORT}:${LISTEN_PORT}\"]"; fi
		cat <<EOF
    mem_limit: ${MEMORY_MB}m
    pids_limit: 200
    restart: unless-stopped
EOF
		if ((DB_ENABLED)); then
			cat <<EOF
    depends_on:
      db:
        condition: service_healthy
  db:
    image: ${PG_IMAGE}
    env_file: [shared/db.env]
    volumes: ["pgdata:/var/lib/postgresql/data"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 256m
    restart: unless-stopped
EOF
			# По имени базы из compose.yml проекта приложение ищет её и тогда, когда адрес записан прямо в коде.
			if [[ -n $DOCKER_DB_NAMES ]]; then printf '    networks: {default: {aliases: ["%s"]}}\n' "${DOCKER_DB_NAMES// /\", \"}"; fi
			cat <<EOF
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U app -d app"]
      interval: 5s
      retries: 30
EOF
		fi
		if ((DB_ENABLED || ${#DATA_GONE[@]})); then echo "volumes:"; fi
		if ((DB_ENABLED)); then echo "  pgdata:"; fi
		for item in "${DATA_GONE[@]}"; do printf '  %s:\n    external: true\n    name: %s\n' "${item%% *}" "${item%% *}"; done
	} | write_if_changed "$APP_DIR/compose.yml" 0600 || (($? == 1)) || die "настройки запуска не записались в ${APP_DIR}/compose.yml: проверьте, есть ли место на сервере"
}

# </dev/null: compose exec читает stdin и съел бы команды скрипта, который вызвал деплой.
compose() { docker compose -f "$APP_DIR/compose.yml" --project-directory "$APP_DIR" "$@" </dev/null; }

backup_setup() {
	((DB_ENABLED || DATA_ENABLED)) || { has_parts && [[ -n $(parts get "$APP_DIR/shared/parts.json" volumes) ]]; } || return 0
	step "Бэкапы"
	"$RECIPES_DIR/app-backup.sh" --install
	if ! systemctl enable --now "airlok-backup@${APP_NAME}.timer" >/dev/null 2>&1; then
		has_parts || return 1
		# Приложение из compose к этому времени уже работает.
		note "внимание: ночные копии не включились. Включить: sudo systemctl enable --now airlok-backup@${APP_NAME}.timer"
		return
	fi
	if has_parts; then
		ok "ежедневная копия в ${APP_DIR}/shared/backups: до 7 ночных, а все копии вместе — не больше четверти диска"
	else
		ok "ежедневная копия в ${APP_DIR}/shared/backups, хранится 7 копий; копии перед публикацией — отдельно"
	fi
	note "копии лежат на этом же сервере: если пропадёт сервер, пропадут и они"
}

# crashing — контейнер приложения упал: остановился, перезапускается или уже
# перезапускался. Так бывает, когда программа завершается при старте, например без
# нужных переменных окружения.
crashing() {
	local running restarting restarts
	read -r running restarting restarts < <(docker inspect -f '{{.State.Running}} {{.State.Restarting}} {{.RestartCount}}' \
		"$(compose ps -aq app)" 2>/dev/null)
	[[ $running != true || $restarting == true || ${restarts:-0} -gt 0 ]]
}

# wait_running — фоновое приложение запустилось и не упало в первые секунды: порта у
# него нет, и «работает» значит только, что контейнер жив.
wait_running() {
	sleep 10
	! crashing
}

# wait_healthy ждёт ответа приложения до 2 минут. Если контейнер падает раз за разом,
# ждать дальше незачем: ответа не будет.
wait_healthy() {
	[[ $APP_KIND == worker ]] && { wait_running; return; }
	local i code path until=$((SECONDS + HEALTH_WAIT))
	path=$(release_health "$RELEASE")
	# По часам, а не по числу попыток: приложение, которое держит соединение без ответа, тянуло бы каждую по 5 секунд.
	for ((i = 0; SECONDS < until; i++)); do
		code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${APP_PORT}${path:-/}" || true)
		LAST_HEALTH_CODE=$code
		health_ok "$code" "$path" && return 0
		((i >= 10 && i % 5 == 0)) && crashing && return 1
		if ((i >= 5 && i % 5 == 0)) && [[ $code == 000 && $APP_STACK != static ]] && find_port; then
			write_compose
			compose up -d --force-recreate --no-deps app >>"$APP_DIR/shared/deploy.log" 2>&1 || return 1
			until=$((SECONDS + HEALTH_WAIT))
		fi
		sleep 2
	done
	return 1
}

# of_current ФАЙЛ — настройки запуска от версии, на которую указывает current.
of_current() {
	[[ -L $APP_DIR/current && -f $1 ]] &&
		grep -qE "(/releases/|airlok-${APP_NAME}:)$(basename "$(readlink -f "$APP_DIR/current")")([^A-Za-z0-9_-]|\$)" "$1"
}

# previous_static ФАЙЛ — настройки nginx работающей версии, собранные по ней самой: прежний агент их не откладывал, и static.conf мог остаться от
# публикации, которую оборвали. Звать в подоболочке: меняет RELEASE и настройки приложения.
previous_static() {
	RELEASE=$(readlink -e "$APP_DIR/current") || return 1
	load_manifest "$RELEASE"
	[[ $APP_STACK == static ]] || return 1
	static_conf "$1"
}

# last_undone ЛОГ — прошлую публикацию оборвали, или вернуть настройки прежней версии ей не удалось. Делаем это сначала: без них не понять, что сейчас
# главное, том или постоянная папка.
last_undone() {
	[[ $(NAME=$APP_NAME unfinished phase) == publish ]] && ! has_parts || return 0
	if [[ -L $APP_DIR/current ]]; then
		[[ ! -s $APP_DIR/shared/compose.prev.yml ]] || publish_back "$1"
	else
		first_back "$1" settings
	fi || die "прошлая публикация оборвалась, а настройки прежней версии вернуть не удалось: проверьте, работает ли Docker и есть ли место на диске сервера. Новая версия не запущена"
}

# save_compose — откат возвращает прежний compose.yml как есть (publish_back): новая версия могла собираться иначе, и по её настройкам прежнюю уже не
# запустить.
save_compose() {
	local shared=$APP_DIR/shared cut=0
	# Прошлую публикацию оборвали, а настройки не вернули: compose.yml ещё от неё, а отложены нужные.
	if ! of_current "$APP_DIR/compose.yml" && of_current "$shared/compose.prev.yml"; then cut=1; fi
	if [[ ! -f $shared/static.conf ]]; then
		rm -f "$shared/static.prev.conf"
	elif [[ -s $shared/static.prev.conf ]] || ! (previous_static "$shared/static.prev.conf") >/dev/null 2>&1; then
		((cut)) || replace_file "$shared/static.conf" "$shared/static.prev.conf" || return 1
	fi
	((!cut)) || return 0
	rm -f "$shared/app.prev.env"
	[[ -f $APP_DIR/compose.yml ]] || rm -f "$shared/compose.prev.yml"
	[[ ! -f $shared/app.env ]] || replace_file "$shared/app.env" "$shared/app.prev.env" || return 1
	[[ ! -f $APP_DIR/compose.yml ]] || replace_file "$APP_DIR/compose.yml" "$shared/compose.prev.yml"
}

# app_up ЛОГ — новый контейнер по compose.yml. Пересоздаём всегда: папка релиза могла быть пересобрана под тем же коммитом.
app_up() { compose up -d --force-recreate --no-deps app >>"$1" 2>&1; }

# app_back ЛОГ — снова запустить прежнюю версию. Оборванный docker compose оставляет два контейнера, прежний и новый, и первый запуск бывает занят только ими.
app_back() { app_up "$1" || { ((${CUT:-0})) && app_up "$1"; }; }

# previous_answers — прежняя версия отвечает. Что проверять, берём у неё самой: у новой могли быть другой адрес проверки и другой вид приложения.
previous_answers() {
	local i code port path until=$((SECONDS + BACK_WAIT))
	grep -q '^    ports:' "$APP_DIR/compose.yml" || { wait_running; return; }
	port=$(<"$APP_DIR/shared/port")
	path=$(release_health "$RELEASE")
	for ((i = 1; ; i++)); do
		code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${port}${path:-/}" || true)
		! health_ok "$code" "$path" || return 0
		((SECONDS < until)) && { ((i % 5)) || ! crashing; } || return 1
		sleep 2
	done
}

# previous_back ВЕРСИЯ ЛОГ — вернуть прежнюю версию и узнать, отвечает ли она. Чем кончилось — в BACK, продолжением фразы «новая версия не запустилась».
# Не отвечает — причина в BACK_TROUBLE, а ROLLED_BACK пуст: по нему человеку говорят, что сайт работает.
previous_back() {
	local name same=0
	name=$(release_id "$1")
	# Ту же версию публикуют снова, например с другими переменными.
	[[ $name != "$RELEASE_ID" ]] || same=1
	RELEASE=$1 BACK_TROUBLE=""
	data_unused
	if ! publish_back "$2"; then
		PUBLISHING=0 BACK_TROUBLE="не вернулась: не удалось записать её настройки. Сервер попробует ещё раз через минуту"
	elif data_undo; ! app_back "$2"; then
		publish_retry
		BACK_TROUBLE="тоже не запустилась. Сервер будет пробовать запустить её раз в минуту"
	else
		cron_back
		publish_undone
		previous_answers || BACK_TROUBLE="после возврата не отвечает"
	fi
	if ((same)); then
		BACK=${BACK_TROUBLE:+"и прежние настройки не помогли: версия ${name} ${BACK_TROUBLE}"}
		BACK=${BACK:-вернули прежние настройки запуска}
	elif [[ -n $BACK_TROUBLE ]]; then
		BACK="а предыдущая (${name}) ${BACK_TROUBLE}"
	else
		ROLLED_BACK=$name BACK="вернули предыдущую (${name})"
	fi
}

# listen_port — порт приложения внутри контейнера. Образ из Dockerfile сам решает, где слушать.
listen_port() {
	LISTEN_PORT=$CONTAINER_PORT
	WRITABLE_DIRS=""
	if [[ $APP_STACK != docker ]]; then
		known_port
		return 0
	fi
	writable_dirs
	LISTEN_PORT=$DOCKER_PORT
	((LISTEN_PORT)) || LISTEN_PORT=$(docker image inspect -f '{{json .Config}}' "$RUN_IMAGE" | python3 "$RECIPES_DIR/dockerfile.py" guess-port)
	known_port
	[[ $APP_KIND == web ]] && note "приложение слушает порт ${LISTEN_PORT}"
	return 0
}

# over_data ПАПКА — временная папка закрыла бы собой постоянную: то, что пишет туда приложение, пропадало бы при перезапуске. А на место тома Compose
# вторую папку не подключает и не запускает приложение совсем.
over_data() {
	local dir
	for dir in $DATA_PATHS; do [[ $1/ != "$dir"/* ]] || return 0; done
	[[ " ${DATA_GONE[*]#* } " == *" $1 "* ]]
}

# run_report — как запущено приложение: порт, постоянная папка и служба-сайт, что из этого задал человек, а что — airlok.yml. Одной строкой JSON.
run_report() {
	local args=("file_port=$FILE_PORT" "file_data=$FILE_DATA" "file_service=$FILE_SERVICE") paths=$DATA_PATHS
	((!UPLOADS_ENABLED)) || paths+=" /data/uploads"
	[[ $APP_KIND != web ]] || args+=("port=$LISTEN_PORT")
	case $APP_STACK in
	compose) args+=(build=compose "service=$SITE_SERVICE" "services=$(parts services "$WORK")") ;;
	docker) args+=(build=docker "volumes=$RUN_VOLUMES" "covers=${RUN_COVERS:-}") ;;
	static) args+=(build=static) ;;
	*) args+=(build=files) ;;
	esac
	[[ -z ${DATA_FROM:-} ]] || args+=("since=$(date -u +%FT%TZ)")
	python3 "$RECIPES_DIR/runset.py" report "$RUN_SETTINGS" "${args[@]}" "paths=$paths" "works=$APP_DIR/shared/run.json"
}

# run_known — запомнить, как запускаем: об этом дашборд узнает и тогда, когда публикация не удастся.
run_known() {
	local loose stuck
	RUN_VOLUMES=null RUN_COVERS=""
	if [[ $APP_STACK == docker ]]; then
		RUN_VOLUMES=$(docker image inspect -f '{{json .Config.Volumes}}' "$RUN_IMAGE") || RUN_VOLUMES=null
		RUN_COVERS=$(code_covered) || RUN_COVERS=""
	fi
	[[ -z $RUN_COVERS ]] || note "внимание: VOLUME ${RUN_COVERS} в Dockerfile закрывает код приложения. Том с первым кодом Docker подключит и к новым версиям, и правки на сайт не попадут. Уберите эту строку из Dockerfile, а для данных возьмите отдельную папку, например /app/data"
	RUN_REPORT=$(run_report) || RUN_REPORT=""
	loose=$(python3 "$RECIPES_DIR/runset.py" loose "$RUN_REPORT") || loose=""
	if [[ -n $loose ]] && ((DATA_ENABLED)); then
		note "внимание: данные из ${loose} в копии не попадают. Постоянная папка у приложения одна, сейчас это ${DATA_PATHS// /, }"
	elif [[ -n $loose ]]; then
		note "внимание: данные из ${loose} в копии не попадают, а записать их туда приложение сможет, только если это разрешает образ. Сделайте папку постоянной: в дашборде «Настройки» → «Запуск» или на сервере sudo airlokctl settings ${APP_NAME}"
	fi
	stuck=$(python3 "$RECIPES_DIR/runset.py" stuck "$RUN_REPORT") || stuck=""
	[[ -z $stuck ]] || note "внимание: данные из ${stuck} в копии не попадают, и постоянной папкой это место не сделать: оно общее или системное. Если приложение умеет хранить данные в другом месте, укажите ему отдельную папку, например /app/data, и сделайте её постоянной"
}

# code_covered — папка образа, где лежит его код, если Dockerfile объявил её томом. У WordPress и Nextcloud она в образе пустая: код туда кладёт запуск.
code_covered() {
	local workdir path dir
	workdir=$(docker image inspect -f '{{.Config.WorkingDir}}' "$RUN_IMAGE") && path=$(python3 "$RECIPES_DIR/runset.py" covers "$RUN_VOLUMES" "$workdir") || return 1
	[[ -n $path ]] || return 0
	dir=$(image_files "$path" "$RUN_IMAGE") || return 1
	[[ -z $(python3 "$RECIPES_DIR/runset.py" code "$dir" "$path" null "$workdir") ]] || echo "$path"
}

# run_told КОД — рассказ о запуске: агенту в файл, а дашборду — в RUN_TOLD, с событием о публикации: её могли сделать и на самом сервере.
# Публикация не удалась, а прежняя версия работает — действуют её настройки. Удачной могло ещё и не быть: чей остался контейнер, видно по compose.yml.
run_told() {
	local shared=$APP_DIR/shared
	RUN_TOLD=""
	[[ -n ${RUN_REPORT:-} ]] || return 0
	RUN_TOLD=$RUN_REPORT
	if (($1)) && { [[ -L $APP_DIR/current ]] || { [[ $APP_STACK != compose && -s $APP_DIR/compose.yml ]] && { ((!${COMPOSE_NEW:-0})) || cmp -s "$APP_DIR/compose.yml" "$shared/compose.prev.yml"; }; }; }; then
		RUN_TOLD=$(python3 "$RECIPES_DIR/runset.py" failed "$APP_DIR/shared/run.json" "$RUN_REPORT" "$RUN_VOLUMES" "$APP_DIR/compose.yml" "${RUN_COVERS:-}") || RUN_TOLD=""
	fi
	[[ -z ${AIRLOK_RUN_FILE:-} ]] || printf '%s\n' "$RUN_TOLD" >"$AIRLOK_RUN_FILE" || true
}

# app_container — контейнер приложения. По меткам, а не по compose.yml: тот мог остаться от оборванной публикации.
app_container() {
	local ids
	ids=$(app_ids -a --filter label=com.docker.compose.oneoff=False) || return 1
	echo "${ids%%$'\n'*}"
}

# has_files ПАПКА — есть ли в ней данные. Пустые папки не в счёт: Docker сам заводит их под вложенные подключения.
has_files() {
	local found
	[[ -d $1 ]] || return 1
	found=$(find "$1" -mindepth 1 ! -type d -print -quit) || return 2
	[[ -n $found ]]
}

# filled ПАПКА — то же, но не посмотрели — это не «файлов нет»: новая версия начала бы с пустой папки.
filled() {
	local rc
	has_files "$1" && rc=0 || rc=$?
	((rc < 2)) || die "не удалось посмотреть, что лежит в ${1}: новая версия не запущена"
	return "$rc"
}

# image_files ПУТЬ ОБРАЗ — что лежит по этому пути в самом образе: папка временного тома (его уберёт deploy_finished).
image_files() {
	# Без «_»: в именах томов compose он есть всегда, и чужой том под это имя не попадёт.
	local seed=airlok-seed-$APP_NAME
	docker volume rm "$seed" >/dev/null 2>&1 || true
	docker volume create "$seed" >/dev/null && volume_from "$seed" "$1" "$2" && volume_path "$seed"
}

# untouched ПАПКА ПУТЬ КОНТЕЙНЕР — приложение сюда ничего не записало: в томе только то, что положил образ.
untouched() {
	local image dir
	image=$(docker inspect -f '{{.Image}}' "$3") && dir=$(image_files "$2" "$image") && diff -rq --no-dereference "$dir" "$1" >/dev/null 2>&1
}

# data_plan — откуда взять файлы для постоянной папки. Включают её и приложению, которое давно пишет в свой том Docker: молча потерять эти
# файлы нельзя. Работающего приложения здесь ещё не касаемся, поэтому отказ оставит всё как было.
#
# shared/data.from — отметка, что всё в папке положила туда эта же публикация: «ТОМ ПУТЬ», откуда перенесли файлы, или «- -», если своих у
# приложения не было. Пока новая версия не заработала, главный — том, и после неудачи папку очищает data_undo (lib.sh). Приложение уже пишет в
# саму папку — главная она: compose.yml указывает на неё только после переноса.
data_plan() {
	local data=$APP_DIR/shared/data uploads=$APP_DIR/shared/uploads id mounted="" volumes=null workdir=/app what name path dir copied=() lines own gone paths=$DATA_PATHS
	DATA_FROM="" DATA_SEED="" DATA_WAS="" DATA_KEPT=() DATA_GONE=() DATA_LOST=() DATA_SPARE=0 DATA_HOME=0
	[[ $APP_STACK != static ]] || paths=""
	id=$(app_container) || die "Docker не ответил, работает ли приложение: новая версия не запущена"
	[[ -z $id ]] || mounted=$(docker inspect -f '{{json .Mounts}}' "$id") || die "Docker не ответил, где приложение хранит данные: новая версия не запущена"
	if [[ -z $id ]] || folder_stale "$mounted"; then
		# Контейнер убрали или он не от работающей версии: где лежат данные, помнят compose.yml и app.mounts (data_known).
		id=""
		mounted=$(python3 "$RECIPES_DIR/runset.py" mounts "$APP_DIR/compose.yml" "$APP_DIR/shared/app.mounts") || die "не прочитать, где приложение хранит данные: новая версия не запущена"
		[[ -e $APP_DIR/shared/app.mounts || ! -L $APP_DIR/current || $APP_STACK != docker ]] ||
			note "контейнера приложения на сервере нет. Если оно хранило данные в своём томе, новая версия их не увидит: тома показывает docker volume ls"
	fi
	if [[ $mounted == *"\"Source\":\"$data\""* ]]; then
		DATA_HOME=1
		data_settled
	fi
	if ((!DATA_HOME)) && [[ -s $data.from ]]; then
		data_orphan && gone=0 || gone=$?
		case $gone in
		0) data_settled ;;
		1)
			DATA_SPARE=1
			mapfile -t copied <"$data.from"
			[[ ${copied[0]} != -* ]] || copied=()
			;;
		*) die "Docker не ответил, цел ли том с файлами приложения: новая версия не запущена" ;;
		esac
	fi
	if [[ $APP_STACK == docker ]]; then
		volumes=$(docker image inspect -f '{{json .Config.Volumes}}' "$RUN_IMAGE")
		workdir=$(docker image inspect -f '{{.Config.WorkingDir}}' "$RUN_IMAGE")
	fi
	lines=$(python3 "$RECIPES_DIR/runset.py" plan "$paths" "$volumes" "$mounted" "$workdir" "$data" "$( ((!UPLOADS_ENABLED)) || echo /data/uploads)" "${copied[@]}" 2>&1) || die "$lines"
	while read -r what name path; do
		if [[ -z $id || $mounted != *"\"$name\""* ]] && [[ $what =~ ^(from|keep|under|cover)$ && $name != - ]]; then
			volume_gone "$name" && gone=0 || gone=$?
			((gone < 2)) || die "Docker не ответил, цел ли том ${name} с файлами приложения: новая версия не запущена"
			((gone)) || { note "тома Docker ${name}, где приложение хранило данные, на сервере больше нет"; continue; }
		fi
		case $what in
		under)
			dir=$data
			[[ $name == - ]] || dir=$(volume_path "$name") || die "том Docker ${name}, где приложение хранит данные, не открыть: новая версия не запущена"
			filled "$dir${path#* }" || continue
			what="Выберите ${path%% *} целиком"
			python3 "$RECIPES_DIR/runset.py" clean <<<"{\"data\":\"${path%% *}\"}" >/dev/null 2>&1 || what="Саму ${path%% *} постоянной сделать нельзя, поэтому этому приложению постоянная папка не подойдёт: уберите её из настроек запуска"
			die "постоянная папка: файлы приложения уже лежат внутри ${path%% *}, и новая папка закрыла бы часть из них. ${what}"
			;;
		cover)
			dir=$data
			[[ $name == - ]] || dir=$(volume_path "$name") || die "том Docker ${name}, где приложение хранит данные, не открыть: новая версия не запущена"
			dir+=${path#* }
			filled "$dir" && ! filled "$uploads" || continue
			[[ -z $id || $path != *" /." ]] || ! untouched "$dir" "${path%% *}" "$id" || continue
			die "загрузки (capabilities.uploads) подключаются как /data/uploads, а там у приложения уже лежат файлы, и новая версия их не увидела бы. Скопируйте их: sudo cp -r ${dir}/. ${uploads}/ && sudo chown -R --reference=${uploads} ${uploads} — и опубликуйте снова"
			;;
		bound)
			[[ " $paths " != *" $name "* ]] || die "к ${name} приложения сейчас подключена папка сервера ${path}: её подключили руками, и постоянная папка закрыла бы её файлы. Уберите постоянную папку из настроек запуска или airlok.yml, и всё останется как есть. Или скопируйте файлы из ${path} в ${data}, удалите контейнер — sudo docker rm -f ${id:0:12} — и опубликуйте снова"
			note "внимание: к ${name} приложения руками подключена папка сервера ${path}. Новая версия её не увидит, а файлы в ней целы"
			;;
		moved)
			DATA_WAS=$name
			note "внимание: постоянная папка была подключена как ${name}, а теперь — как ${paths// /, }. Её файлы приложение увидит на новом месте, а в ${name} начнёт с пустого"
			;;
		from)
			# Такой том Docker отключает вместе с контейнером, и папка на его месте выглядит пустой.
			what=$(docker volume inspect -f '{{.Driver}}{{range $k, $v := .Options}} {{$k}}{{end}}' "$name") || die "том Docker ${name}, где приложение хранит ${path}, не открыть: новая версия не запущена"
			[[ $what == local ]] || die "в ${path} приложения подключён том Docker ${name} с другого диска или по сети: сам Airlok его файлы не перенесёт. Уберите постоянную папку из настроек запуска или airlok.yml, и приложение продолжит работать с этим томом"
			DATA_KEPT+=("$name $path")
			;;
		keep) DATA_GONE+=("$name $path") ;;
		lost)
			dir=$(volume_path "$name" 2>/dev/null) && has_files "$dir" || continue
			[[ -z $id ]] || ! untouched "$dir" "$path" "$id" || continue
			DATA_LOST+=("$name $path")
			note "внимание: новая версия не просит сохранять ${path}, где у приложения лежат файлы, и не увидит их. Они целы, том Docker — ${name}$( ((DATA_ENABLED)) || echo ". Если нужны, укажите ${path} как постоянную папку")"
			;;
		fresh) DATA_GONE+=("${APP_NAME}_data-$(date +%s)$RANDOM $name") ;;
		esac
	done <<<"$lines"
	data_source "$id"
	# Папка новая, но в образе или проекте по этому пути уже что-то лежит: без этих файлов приложение может и не запуститься.
	own=$(python3 "$RECIPES_DIR/runset.py" data "$RUN_SETTINGS")
	[[ -n $own && $APP_STACK != static ]] || return 0
	# Образ сам называет папку внутри постоянной или другой свой том: с путём до постоянной он не нашёл бы своих файлов.
	dir=$([[ $APP_STACK != docker ]] || docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$RUN_IMAGE" | sed -n 's/^DATA_DIR=//p')
	[[ -z $dir || $dir != "$own"/* && ($dir == "$own" || $volumes != *"\"$dir\""*) ]] || sed -i '/^DATA_DIR=/d' "$APP_DIR/shared/app.env.new"
	if [[ $APP_STACK != docker ]]; then
		[[ $own == /app/* ]] || return 0
		lines=$(python3 "$RECIPES_DIR/runset.py" place "$RELEASE" "${own#/app/}" 2>&1) || die "$lines"
		dir=$RELEASE/${own#/app/}
	elif [[ $mounted == *"\"Source\":\"$data\",\"Destination\":\"$own\""* ]] && filled "$data"; then
		return 0
	else
		dir=$(image_files "$own" "$RUN_IMAGE") ||
			die "не удалось посмотреть, что лежит в ${own} у образа: новая версия не запущена"
	fi
	what=$(python3 "$RECIPES_DIR/runset.py" code "$dir" "$own" "$volumes" "$workdir")
	[[ -z $what ]] || die "в папке ${own} лежит код приложения (${what}), и постоянная папка закрыла бы его. Выберите для данных отдельную папку"
	[[ -z $DATA_FROM ]] && { ((DATA_SPARE)) || ! filled "$data"; } || return 0
	what=$(ls -A "$dir") || die "не удалось посмотреть, что лежит в ${own} у образа: новая версия не запущена"
	[[ -z $what ]] || DATA_SEED=$dir
}

# data_source КОНТЕЙНЕР — какие файлы приложения перенести в постоянную папку: DATA_FROM, пусто — никаких.
data_source() {
	local data=$APP_DIR/shared/data item name path dir used=""
	DATA_FROM=""
	for item in "${DATA_KEPT[@]}"; do
		name=${item%% *} path=${item#* }
		dir=$(volume_path "$name") || die "том Docker ${name}, где приложение хранит ${path}, не открыть: новая версия не запущена"
		filled "$dir" || continue
		# В папке файлы есть, а в томе — только начальные: переносить нечего.
		if ((!DATA_SPARE)) && [[ -n $1 ]] && filled "$data" && untouched "$dir" "$path" "$1"; then continue; fi
		[[ -z $DATA_FROM || $DATA_FROM == "$dir" ]] || die "постоянная папка одна, а файлы у приложения сейчас в двух: ${used} и ${path}. /data просит airlok.yml, другую — настройки запуска. Если главное в /data, очистите путь в настройках, а если в другой — уберите capabilities.data из airlok.yml"
		DATA_FROM=$dir used=$path
	done
	[[ -n $DATA_FROM ]] && ((!DATA_SPARE)) && filled "$data" || return 0
	[[ -z $DATA_WAS ]] || die "постоянная папка одна, и сейчас это ${DATA_WAS}: с её файлами приложение работает. А в ${used} у него лежат другие, и папка закрыла бы их. Чтобы всё осталось как есть, верните в настройках запуска ${DATA_WAS}"
	die "в постоянной папке уже есть файлы, а в ${used} у приложения сейчас лежат другие. Чтобы ничего не потерять, новую версию не запускаем. Файлы папки: ${data}, файлы приложения: ${DATA_FROM}. $([[ -z $1 ]] || echo "Остановите приложение, чтобы оно не писало дальше: sudo docker stop ${1:0:12}. ")Оставьте нужные в одном из этих мест, другое очистите и опубликуйте снова"
}

# data_keep — запомнить, где файлы прежней версии. До смены: после возврата она должна найти свои.
data_keep() {
	local item name file=$APP_DIR/shared/compose.prev.yml list=$APP_DIR/shared/app.volumes
	for item in "${DATA_KEPT[@]}"; do
		[[ ! -s $file ]] || name=$(python3 "$RECIPES_DIR/runset.py" attach "$file" "${item%% *}" "${item#* }" 2>&1) ||
			die "${name:-настройки прежней версии не записать}. После неудачи она осталась бы без своих файлов, поэтому новую версию не запускаем"
	done
	# Приложению без своих настроек запуска правленный руками compose.yml публиковаться не мешал, не мешает и здесь.
	for item in "${DATA_LOST[@]}" "${DATA_GONE[@]}"; do
		[[ ! -s $file ]] || name=$(python3 "$RECIPES_DIR/runset.py" attach "$file" "${item%% *}" "${item#* }" 2>&1) || note "внимание: ${name}. Если вернётся прежняя версия, том ${item%% *} придётся подключить руками"
	done
	for item in "${DATA_KEPT[@]}" "${DATA_GONE[@]}" "${DATA_LOST[@]}"; do
		name=${item%% *}
		grep -qxF -- "$name" "$list" 2>/dev/null || printf '%s\n' "$name" >>"$list" || return 1
	done
	for item in "${DATA_GONE[@]}"; do
		docker volume create --label "com.docker.compose.project=$APP_NAME" "${item%% *}" >/dev/null || return 1
	done
}

# data_mark — записать, что главное сейчас не папка (см. data_plan).
data_mark() {
	rm -f "$APP_DIR/shared/data.used"
	if ((${#DATA_KEPT[@]})); then printf '%s\n' "${DATA_KEPT[@]}"; else echo "- -"; fi | write_if_changed "$APP_DIR/shared/data.from" 0600 || true
	sync "$APP_DIR/shared/data.from"
}

# data_switch ЛОГ — перенести файлы в постоянную папку. Приложение стоит, пока они копируются: файл базы, снятый на ходу, бывает битым.
# Звать до write_compose: оборвётся перенос — compose.yml не должен указывать на папку, где файлов только часть.
data_switch() {
	local data=$APP_DIR/shared/data id from=${DATA_FROM:-$DATA_SEED} size jobs
	((DATA_ENABLED || DATA_SPARE)) || return 0
	id=$(app_container) || die "Docker не ответил, работает ли приложение: файлы не переносим"
	if [[ -z $from ]] && { [[ -z $id ]] || ((!${#DATA_KEPT[@]})) || { ((!DATA_SPARE)) && filled "$data"; }; }; then
		((!DATA_SPARE)) || { data_drop && data_settled; } || die "не удалось освободить постоянную папку — причина выше"
		# Файлов пока нет, но прежняя версия после возврата запишет в своё место, а новая до этого — в папку.
		((!DATA_ENABLED || DATA_HOME)) || [[ -z $id && -z ${DATA_KEPT[*]} ]] || filled "$data" || data_mark
		return 0
	fi
	# Файлы работающего приложения исчезают на ходу, и du на это жалуется.
	size=$(du -sB1 "$from" 2>/dev/null | cut -f1) || true
	((${size:-0} <= $(disk_room "$APP_DIR"))) ||
		die "не хватает места на диске, чтобы перенести файлы приложения в постоянную папку: нужно $((size / 1048576 + 1)) МБ$([[ ! -d $data.undone ]] || echo ". Место занимают и файлы неудачных публикаций: ${data}.undone")"
	stage start "переносим файлы в постоянную папку"
	CRON_OFF=1
	stop_cron "$APP_NAME"
	jobs=$(app_ids --filter label=com.docker.compose.oneoff=True) || die "Docker не ответил, идут ли задачи по расписанию: файлы не переносим"
	# shellcheck disable=SC2086 # id без пробелов
	[[ -z $jobs ]] || docker stop $jobs >>"$1" 2>&1 || die "задача по расписанию не остановилась, поэтому файлы не переносим"
	if [[ -n $id ]]; then
		SWAPPED=1
		publish_stopped "$id" || die "не удалось записать шаг публикации на диск: проверьте, есть ли место на сервере"
		docker stop "$id" >>"$1" 2>&1 || die "приложение не остановилось, поэтому файлы не переносим"
	fi
	((!DATA_SPARE)) || { data_drop && data_settled; } || die "не удалось освободить постоянную папку — причина выше"
	# Первые файлы приложение могло записать, пока его останавливали. Легли они в саму папку — начальные туда уже нельзя.
	data_source "$id"
	[[ -n $DATA_FROM ]] || ! filled "$data" || return 0
	data_mark
	from=${DATA_FROM:-$DATA_SEED}
	[[ -n $from ]] || return 0
	cp -a -- "$from/." "$data/" && chown -hR "$APP_UID:$APP_GID" "$data" && chmod 750 "$data" && sync -f "$data" ||
		die "файлы приложения не скопировались в постоянную папку — причина выше"
	if [[ -n $DATA_FROM ]]; then
		ok "файлы приложения перенесены в постоянную папку; прежние остались в томе Docker"
	else
		((!DATA_HOME)) && [[ -n $id || -n ${DATA_KEPT[*]} ]] || data_settled
		ok "в постоянную папку скопированы начальные файлы"
	fi
}

# data_settled — с этой минуты главная постоянная папка, а не том, из которого её заполнили.
data_settled() { rm -f "$APP_DIR/shared/data.from" "$APP_DIR/shared/data.used"; }

# data_used — сейчас с папкой начнёт работать новая версия: с этой минуты там не только копия.
data_used() { [[ ! -e $APP_DIR/shared/data.from ]] || { touch "$APP_DIR/shared/data.used" && sync "$APP_DIR/shared/data.used"; }; }

# cron_back — снова запустить задачи по расписанию, которые остановил data_switch.
cron_back() {
	((${CRON_OFF:-0})) || return 0
	CRON_OFF=0
	start_cron_timers "$APP_NAME" || note "внимание: задачи по расписанию не запустились. Запустить: sudo airlokctl restart ${APP_NAME}"
}

# data_known — запомнить, в каких томах приложение хранит данные. Уберут контейнер — имя безымянного тома больше взять неоткуда. А названный в
# compose.yml том найдут и перезапуск, и служба возврата, и сам человек.
data_known() {
	local id mounted moved="" name path by dir list=$APP_DIR/shared/app.volumes
	id=$(app_container) && [[ -n $id ]] && mounted=$(docker inspect -f '{{json .Mounts}}' "$id") &&
		moved=$(python3 "$RECIPES_DIR/runset.py" remember "$APP_DIR/shared/app.mounts" "$mounted") &&
		python3 "$RECIPES_DIR/runset.py" attach "$APP_DIR/compose.yml" "$mounted" || note "внимание: не удалось записать, в каких томах приложение хранит данные"
	while read -r name path by; do
		[[ -n $name ]] || continue
		grep -qxF -- "$name" "$list" 2>/dev/null || printf '%s\n' "$name" >>"$list" || true
		[[ $by == volume ]] && dir=$(volume_path "$name" 2>/dev/null) && has_files "$dir" || continue
		note "внимание: раньше ${path} приложения лежала в томе Docker ${name}, а сейчас там другой том. Прежние файлы целы"
	done <<<"$moved"
	[[ ! -d $APP_DIR/shared/data.undone ]] || ! has_files "$APP_DIR/shared/data.undone" ||
		note "в ${APP_DIR}/shared/data.undone лежат файлы неудачных публикаций. Если они не нужны, удалите их"
}

# release_command ПРЕДЫДУЩИЙ_РЕЛИЗ — run.release из airlok.yml (миграции базы): после бэкапа базы
# и до запуска новой версии, один раз на сборку, как на хостинге. Повторная выкатка того же
# собранного релиза её не повторяет. Если команда не прошла, прежняя версия продолжает работать.
release_command() {
	local prev=$1 done=$APP_DIR/shared/released
	[[ -n $RELEASE_CMD ]] || return 0
	if ((REUSED)) && [[ $(cat "$done" 2>/dev/null) == "$RELEASE_ID" ]]; then
		note "команда перед запуском для ${RELEASE_ID} уже выполнялась"
		return 0
	fi
	step "Перед запуском: ${RELEASE_CMD}"
	stage start "команда перед запуском"
	if ! python3 "$RECIPES_DIR/cron.py" release "$APP_NAME" "$RELEASE_CMD"; then
		# compose.yml уже указывает на новую версию: перезапуск из дашборда поднял бы именно её.
		if [[ -n $prev ]] && { ((${SWAPPED:-0})) || [[ -z $(app_ids --filter label=com.docker.compose.oneoff=False) ]]; }; then
			# Прежнюю версию останавливали ради переноса файлов, или её контейнера не было и до публикации.
			previous_back "$prev" "$APP_DIR/shared/deploy.log"
			die "команда перед запуском (run.release) не прошла — новая версия не запущена, ${BACK}. Причина в выводе выше"
		elif [[ -n $prev ]]; then
			RELEASE=$prev
			# Прежний контейнер не останавливали, и трогать его не надо: с новыми переменными он пересоздался бы.
			if publish_back "$APP_DIR/shared/deploy.log"; then
				data_undo
				publish_undone
			else
				PUBLISHING=0
			fi
		fi
		die "команда перед запуском (run.release) не прошла — новая версия не запущена${prev:+, работает прежняя}. Причина в выводе выше"
	fi
	printf '%s\n' "$RELEASE_ID" >"$done"
}

# cron_setup — таймеры задач по расписанию из airlok.yml выкаченной версии; убранные из него
# задачи выключаются. Версия уже работает, поэтому неудача здесь выкатку не роняет.
cron_setup() {
	local n
	# С отметкой о переезде задачи не выполняются, а приложение здесь снова работает.
	rm -f "$APP_DIR/shared/moved-out"
	printf '%s\n' "$CRON_JOBS" | write_if_changed "$APP_DIR/shared/cron.json" 0600 || true
	if ! n=$(python3 "$RECIPES_DIR/cron.py" sync "$APP_NAME"); then
		note "задачи по расписанию не настроены — причина выше, опубликуйте приложение снова"
		return 0
	fi
	((n)) || return 0
	step "Задачи по расписанию"
	ok "задач: ${n}, время московское, вывод — в логах приложения и в journalctl -u 'airlok-cron@${APP_NAME}_*'"
}

# copy_before — копия базы и постоянной папки перед публикацией.
copy_before() {
	local copy
	if ! copy=$("$RECIPES_DIR/app-backup.sh" "$APP_NAME" --before-deploy 2>&1); then
		printf '%s\n' "$copy"
		die "копия данных перед публикацией не удалась, деплой остановлен: $(sed -n 's/^.*Ошибка:[^ ]* //p' <<<"$copy" | tail -1)"
	fi
	if [[ -z $copy ]]; then
		note "копии данных перед публикацией нет: у прежней версии нет ни базы, ни постоянной папки"
		return 0
	fi
	printf '%s\n' "$copy"
	ok "копия данных перед публикацией"
}

deploy() {
	if [[ $APP_STACK == compose ]]; then
		parts_deploy
		return
	fi
	step "Запуск"
	stage start
	# Дальше копия базы, миграции и смена контейнера: оборванные посередине, они оставили бы сайт
	# лежать. Отсюда остановку публикации on_term не выполняет, а доводит её до конца.
	job_phase "$PUBLISH_UNIT" finish
	local prev="" was="" log=$APP_DIR/shared/deploy.log
	[[ -L $APP_DIR/current ]] && prev=$(readlink -f "$APP_DIR/current")

	((!DB_ENABLED && !DATA_ENABLED)) || [[ -z $prev ]] || copy_before

	private_log "$log"
	listen_port
	run_known
	last_undone "$log"
	data_plan
	publish_ready
	# Ни одна версия ещё не признана рабочей, а приложение работает: после неудачи останется тем же.
	[[ -n $prev ]] || was=$(app_ids --filter label=com.docker.compose.oneoff=False) || die "Docker не ответил, работает ли приложение: новая версия не запущена"
	save_compose || die "не удалось записать шаг публикации на диск: проверьте, есть ли место на сервере"
	data_keep || die "не удалось записать, где прежняя версия хранит файлы, поэтому новую не запускаем — причина выше"
	publish_begin "$prev" "${was%%$'\n'*}" || die "не удалось записать шаг публикации на диск: проверьте, есть ли место на сервере"
	data_switch "$log"
	[[ $APP_STACK == static ]] && static_conf
	[[ ! -f $APP_DIR/shared/app.env.new ]] || mv -f "$APP_DIR/shared/app.env.new" "$APP_DIR/shared/app.env"
	write_compose
	if ((DB_ENABLED)); then
		compose up -d --wait db >"$log" 2>&1 || die "база не запустилась, лог: ${log}$(hub_hint "$log")"
	fi
	data_used || die "не удалось записать шаг публикации на диск: проверьте, есть ли место на сервере"
	release_command "$prev"
	# Без базы лог копится от публикации к публикации: про Docker Hub смотрим только этот запуск.
	local mark
	mark=$({ wc -c <"$log"; } 2>/dev/null || echo 0)
	SWAPPED=1
	if ! app_up "$log"; then
		local why what="новая версия не запустилась"
		why="лог: ${log}$(hub_hint <(tail -c +$((mark + 1)) "$log"))"
		[[ -n $prev ]] || die "приложение не запустилось, ${why}"
		[[ $(release_id "$prev") != "$RELEASE_ID" ]] || what="приложение не запустилось"
		previous_back "$prev" "$log"
		die "${what}, ${BACK}. Подробности: ${why}"
	fi

	stage start "ждём, что приложение заработает"
	if ! wait_healthy; then
		local where
		where=$(app_tail "$log")
		local crashed=0 reason
		reason=$(app_reason)
		crashing && crashed=1
		if [[ -n $prev && $prev != "$RELEASE" ]]; then
			previous_back "$prev" "$log"
			((crashed)) && die "новая версия падает при запуске (${reason:-причина ${where}}), ${BACK}"
			die "новая версия не запустилась${reason:+ (${reason})}, ${BACK}"
		fi
		if [[ -n $prev ]] && settings_new; then
			[[ -n $reason || ${LAST_HEALTH_CODE:-000} != 000 || $APP_KIND == worker ]] || ((crashed)) || reason="на порту ${LISTEN_PORT} никто не ответил"
			previous_back "$prev" "$log"
			die "с новыми настройками запуска приложение не заработало (${reason:-причина ${where}}), ${BACK}"
		fi
		# Возвращаться не к чему: приложение остаётся как есть и может ещё подняться.
		publish_undone
		data_settled
		data_known
		[[ -z $reason ]] || die "$reason"
		if ((crashed)) || [[ $APP_KIND == worker ]]; then
			die "приложение падает при запуске — причина ${where}. Если ему не хватает переменных окружения, задайте их $(env_where "$APP_NAME") и опубликуйте снова"
		fi
		local path
		path=$(release_health "$RELEASE")
		if [[ -n $path && ${LAST_HEALTH_CODE:-000} != 000 ]]; then
			die "проверка ${path} из airlok.yml (run.health) ответила ${LAST_HEALTH_CODE}, а нужен 2xx или 3xx: поправьте этот адрес в приложении или в airlok.yml"
		fi
		[[ -z ${LOCAL_PORT:-} ]] || die "приложение слушает порт ${LOCAL_PORT} только на 127.0.0.1 внутри контейнера, и снаружи его не видно: запускайте его на 0.0.0.0"
		die "приложение не ответило за 2 минуты: оно должно слушать порт из переменной PORT на 0.0.0.0"
	fi
	release_works
	data_settled
	data_known
	cron_back
	# Журнал — последним: оборвут раньше, и служба возврата снимет отметки о переносе и включит задачи по расписанию.
	publish_end
	if [[ $APP_KIND == worker ]]; then
		ok "фоновое приложение работает"
	else
		ok "приложение отвечает на 127.0.0.1:${APP_PORT}"
		unknown_host
	fi
	# Версия уже работает: неудачная уборка не делает публикацию неудачной.
	clean_releases || true
}

# unknown_host — предупредить, если сайт отвечает на проверку, а посетителю, который пришёл по домену, отказывает: Django, Vite и другие пускают
# только на адреса из своего списка.
unknown_host() {
	local plain named path
	[[ $APP_KIND == web && -n ${APP_DOMAIN:-} ]] || return 0
	path=http://127.0.0.1:${APP_PORT}$(release_health "$RELEASE")
	plain=$(curl -s --max-time 5 -w '\n%{http_code}' "$path" | tr -d '\0' | tail -c 20000) || return 0
	named=$(curl -s --max-time 5 -w '\n%{http_code}' -H "Host: $APP_DOMAIN" -H 'X-Forwarded-Proto: https' "$path" | tr -d '\0' | tail -c 20000) || return 0
	# Django без DEBUG отвечает так на любой чужой адрес, и на 127.0.0.1 тоже.
	[[ ${plain##*$'\n'} == [23]?? && ${named##*$'\n'} == 40[03] || $plain != *"Invalid Host header"* && $named == *"Invalid Host header"* ||
		${named##*$'\n'} == 400 && ($named == *"<h1>Bad Request (400)</h1>"* || $named == *DisallowedHost*) ]] || return 0
	note "внимание: сайт не принимает адрес https://${APP_DOMAIN}, и посетители увидят ошибку. Добавьте его в разрешённые: ALLOWED_HOSTS у Django, allowedHosts у Vite, webpack и Angular"
}

# release_works — новая версия работает: с этой минуты приложение на ней. По built_as узнаем способ запуска, когда приложение уберут, оставив данные.
release_works() {
	# Остановка службы публикации отсюда уже ничего не отменяет, а шаг, оборванный вместе с ней, назвал бы удачную публикацию неудачной.
	trap '' TERM INT HUP
	WORKS=1
	ln -sfn "$RELEASE" "$APP_DIR/current"
	RUN_REPORT=$(run_report) || RUN_REPORT=""
	[[ -z $RUN_REPORT ]] || printf '%s\n' "$RUN_REPORT" | write_if_changed "$APP_DIR/shared/run.json" 0600 || true
	rm -f "${RELEASE}.untried"
	case $APP_STACK in
	compose) rm -f "$APP_DIR/shared/built_as" ;;
	docker) echo docker >"$APP_DIR/shared/built_as" ;;
	*) echo files >"$APP_DIR/shared/built_as" ;;
	esac
}

# clean_releases — убрать давние релизы вместе с их образами: храним последние KEEP_RELEASES коммитов, у каждого — последнюю сборку. Из тех, что ни
# разу не заработали, оставляем только один: его готовую сборку возьмёт повторная публикация. От неудачных сборок остаются логи, и их храним столько же.
clean_releases() {
	local dir file id used keep current="" works=0 untried=0 failed=" " seen=" "
	[[ -d $APP_DIR/releases ]] || return 0
	[[ ! -L $APP_DIR/current ]] || current=$(readlink -f "$APP_DIR/current")
	# Смену версии могли оборвать, и тогда контейнеры работают не на current.
	used=$(cat "$APP_DIR/compose.yml" "$APP_DIR/shared/compose.prev.yml" 2>/dev/null) || true
	while IFS= read -r dir; do
		[[ ! -e ${dir}.building ]] || continue
		id=$(basename "$dir") keep=0
		[[ $dir != "$current" && ! $used =~ (/releases/|airlok-$APP_NAME:)$id([^A-Za-z0-9_-]|$) ]] || keep=1
		if [[ $dir == "$current" || ! -e ${dir}.untried ]]; then
			id=$(release_id "$dir")
			if [[ $seen != *" $id "* ]]; then
				seen+="$id "
				((++works > KEEP_RELEASES)) || keep=1
			fi
		else
			((++untried > 1)) || keep=1
		fi
		((!keep)) || continue
		rm -rf "$dir" "$dir".build.log "$dir".*.build.log "$dir".{built,health,untried,parts.json}
		drop_images "$(basename "$dir")"
	done < <(find "$APP_DIR/releases" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -rn | cut -d' ' -f2-)
	while IFS= read -r file; do
		id=${file%%.*}
		[[ ! -d $APP_DIR/releases/$id ]] || continue
		[[ $failed == *" $id "* ]] || failed+="$id "
		(($(wc -w <<<"$failed") <= KEEP_RELEASES)) || rm -f "$APP_DIR/releases/$file"
	done < <(find "$APP_DIR/releases" -mindepth 1 -maxdepth 1 -type f -printf '%T@ %f\n' | sort -rn | cut -d' ' -f2-)
}

# drop_images РЕЛИЗ — образы релиза; у приложения из compose их несколько, РЕЛИЗ.СЛУЖБА.
drop_images() {
	local tag
	while IFS= read -r tag; do
		[[ $tag == "$1" || $tag == "$1".* ]] || continue
		docker image rm "airlok-${APP_NAME}:$tag" >/dev/null 2>&1 || true
	done < <(docker images --format '{{.Tag}}' "airlok-${APP_NAME}" 2>/dev/null)
}

# docker_cache — кэш сборок по Dockerfile, общий на сервер: не старше недели и не больше десятой части диска, от 2 до 10 ГБ.
# У старого Docker предел называется иначе.
docker_cache() {
	local total limit
	docker builder prune -f --filter until=168h >/dev/null 2>&1 || true
	total=$(df -Pm /var/lib/docker 2>/dev/null | awk 'NR==2{print $2}') || total=0
	limit=$((${total:-0} / 10))
	((limit >= 2048)) || limit=2048
	((limit <= 10240)) || limit=10240
	docker builder prune -af --max-used-space "${limit}MB" >/dev/null 2>&1 ||
		docker builder prune -af --keep-storage "${limit}MB" >/dev/null 2>&1 || true
}

le_enabled() { [[ $(conf_value "$SERVER_CONF" LETSENCRYPT) == 1 ]]; }

nginx_site() {
	step "nginx и HTTPS"
	stage site "nginx и HTTPS"
	local ssl=/etc/ssl/airlok cert key le=/etc/letsencrypt/live/${APP_DOMAIN}
	cert=$ssl/${APP_NAME}.crt
	key=$ssl/${APP_NAME}.key
	if [[ ! -s $cert ]]; then
		install -d -m 700 "$ssl"
		openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=${APP_DOMAIN}" \
			-addext "subjectAltName=DNS:${APP_DOMAIN}" -keyout "$key" -out "$cert" 2>/dev/null
		chmod 600 "$key"
	fi
	# Самоподписанный остаётся запасным: без него nginx не поднял бы 443, пока
	# Let's Encrypt ещё не выдал настоящий.
	if [[ -s $le/fullchain.pem && -s $le/privkey.pem ]]; then
		cert=$le/fullchain.pem
		key=$le/privkey.pem
		TLS_KIND="Let's Encrypt"
	else
		TLS_KIND="самоподписанный"
		le_enabled || note "сертификат самоподписанный; выпустить настоящий: sudo ${RECIPES_DIR}/server-base.sh letsencrypt"
	fi
	local reload=no
	ensure_log_format && reload=yes

	local uploads_block="" images=() others=() e
	if ((UPLOADS_ENABLED && UPLOADS_PUBLIC)); then
		for e in $UPLOAD_EXTS; do
			if [[ " $IMAGE_EXTS " == *" $e "* ]]; then images+=("$e"); else others+=("$e"); fi
		done
		uploads_block="
    # Отдаём только разрешённые расширения. CSP sandbox и nosniff не дают файлу
    # выполниться как страница сайта, остальное (не картинки) только скачивается.
    # Ссылку приложения на чужой файл (загрузки соседа, журналы nginx) nginx не отдаёт.
    location /uploads/ {
        alias ${APP_DIR}/shared/uploads/;
        disable_symlinks if_not_owner from=${APP_DIR}/shared/uploads;
        autoindex off;"
		if ((${#images[@]})); then
			uploads_block+="
        location ~* \\.($(IFS='|'; echo "${images[*]}"))\$ {
            include snippets/airlok-security-headers.conf;
            add_header Content-Security-Policy \"default-src 'none'; sandbox\" always;
        }"
		fi
		if ((${#others[@]})); then
			uploads_block+="
        location ~* \\.($(IFS='|'; echo "${others[*]}"))\$ {
            include snippets/airlok-security-headers.conf;
            add_header Content-Security-Policy \"default-src 'none'; sandbox\" always;
            add_header Content-Disposition attachment always;
        }"
		fi
		uploads_block+="
        return 404;
    }"
	fi

	# Прежний конфиг — на случай, если новый nginx не примет: сайт тогда остаётся на нём.
	local site=/etc/nginx/sites-available/airlok-${APP_NAME}.conf enabled=/etc/nginx/sites-enabled/airlok-${APP_NAME}.conf linked=0
	rm -f "${site}.prev"
	[[ -L $enabled || -e $enabled ]] && linked=1
	[[ -f $site ]] && cp -p "$site" "${site}.prev"
	local changed=no
	write_if_changed "/etc/nginx/sites-available/airlok-${APP_NAME}.conf" 0644 <<EOF && changed=yes
server {
    listen 80;
    listen [::]:80;
    server_name ${APP_DOMAIN};
    include snippets/airlok-security-headers.conf;
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 301 https://\$host\$request_uri; }
}

server {
$(tls_listen)
    server_name ${APP_DOMAIN};

    ssl_certificate ${cert};
    ssl_certificate_key ${key};

    client_max_body_size ${UPLOAD_MAX_MB}m;
    include snippets/airlok-security-headers.conf;
    # Ответы, которые приложение уже сжало, nginx не трогает. Поток событий (text/event-stream)
    # не сжимается: его типа в списке нет.
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 5;
    gzip_min_length 1024;
    gzip_types text/css text/plain text/xml text/javascript application/javascript application/json
        application/manifest+json application/xml application/rss+xml application/atom+xml image/svg+xml;
    access_log /var/log/nginx/airlok-${APP_NAME}.access.log airlok;
    access_log /var/log/nginx/airlok-${APP_NAME}.visits.log airlok_visit if=\$airlok_visit;

    location ~ /\\.(?!well-known/) { deny all; }
    # Появляется после github-deploy.sh webhook; пока файла нет, include ничего не добавляет.
    include snippets/airlok-webhook*.conf;
${uploads_block}

    # Сниппет замера скорости пишет speed.py, когда замер включён в дашборде; [f] делает путь
    # шаблоном, и без файла include ничего не добавляет. Ту же строку speed.py дописывает в
    # сайты, опубликованные раньше.
    location / {
        include snippets/airlok-speed.${APP_NAME}.con[f];
        proxy_pass http://127.0.0.1:${APP_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$airlok_connection;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        # WebSocket, поток (SSE) и долгий ответ работают сразу. Сервер принадлежит самому
        # человеку, поэтому 60 секунд, как на хостинге, здесь ограничивать незачем.
        proxy_buffering off;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
    }
}
EOF
	# Файл мог остаться от публикации, которая не дошла до ссылки: тогда nginx сайт ни разу не читал, и журнала нет. А если
	# журнал есть, сайт отключил человек, и без новых настроек обратно его не подключаем, как и на домен его сайта.
	SITE_OFF=no
	if [[ ! -e $enabled && -n ${DOMAIN_HELD:-} ]]; then
		SITE_OFF=yes
	elif [[ $changed == yes || (! -e $enabled && ! -e /var/log/nginx/airlok-${APP_NAME}.access.log) ]]; then
		mkdir -p "${enabled%/*}"
		ln -sfn "$site" "$enabled"
		if ! nginx -t -q; then
			# Битый конфиг в sites-enabled сломал бы любой следующий reload nginx, в том числе чужих сайтов.
			if [[ -f ${site}.prev ]]; then
				mv -f "${site}.prev" "$site"
				((linked)) || rm -f "$enabled"
				die "nginx не принял новый конфиг сайта — оставлен прежний, остальные сайты не затронуты"
			fi
			rm -f "$enabled" "$site"
			die "nginx не принял конфиг сайта, конфиг убран, остальные сайты не затронуты"
		fi
		reload=yes
	fi
	rm -f "${site}.prev"
	# Новый сайт мог встать первым по алфавиту и получать все чужие домены.
	no_site && reload=yes
	# Формат лога мог смениться и без правки сайта, а nginx перечитывает его только по reload.
	[[ $reload == no ]] || systemctl reload nginx
	if [[ $SITE_OFF == yes ]]; then
		ok "домен ${APP_DOMAIN} обслуживает ваш сайт nginx ${DOMAIN_HELD}, приложение — на 127.0.0.1:${APP_PORT}"
		return
	fi
	local dump
	if dump=$(nginx -T 2>/dev/null) && ! python3 "$RECIPES_DIR/serverbase.py" nginx-reads "$site" <<<"$dump"; then
		SITE_OFF=yes
		if [[ ! -e $enabled ]]; then
			note "сайт приложения отключён: ссылки ${enabled} нет. Включить: sudo ln -s ${site} ${enabled} && sudo systemctl reload nginx"
			return
		fi
		note "nginx не читает сайты Airlok, поэтому https://${APP_DOMAIN} не откроется. Обновите агента: sudo ${RECIPES_DIR}/update.sh — он подключит сайты или скажет, что мешает"
		return
	fi
	ok "https://${APP_DOMAIN} → 127.0.0.1:${APP_PORT}, сертификат ${TLS_KIND}, HTTP перенаправляется на HTTPS"
}

# le_hint ЛОГ — что исправить, по выводу certbot. Чаще всего домен ещё не указывает на сервер.
le_hint() {
	local ip
	if grep -qi 'invalid email' "$1"; then
		echo "Let's Encrypt не принял email $(conf_value "$SERVER_CONF" LETSENCRYPT_EMAIL): укажите настоящий — sudo ${RECIPES_DIR}/server-base.sh letsencrypt ВАШ_EMAIL"
	elif grep -qiE 'too many|rate limit' "$1"; then
		echo "сработал лимит Let's Encrypt на выпуски для этого домена — попробуйте через час"
	else
		ip=$(hostname -I 2>/dev/null | awk '{print $1}')
		echo "Проверьте, что A-запись ${APP_DOMAIN} указывает на этот сервер${ip:+ (${ip})} и порт 80 открыт."
	fi
}

# Выпуск через webroot: nginx уже отдаёт /.well-known/acme-challenge/ на 80-м порту,
# поэтому certbot не трогает его конфиги. Неудача не роняет деплой: сайт работает
# с самоподписанным сертификатом, а следующая выкатка попробует снова.
issue_certificate() {
	le_enabled || return 0
	# Проверка домена пришла бы не на наш сайт.
	[[ $SITE_OFF == no ]] || return 0
	[[ -s /etc/letsencrypt/live/${APP_DOMAIN}/fullchain.pem ]] && return 0
	step "Let's Encrypt"
	stage site "сертификат Let's Encrypt"
	if ! command -v certbot >/dev/null; then
		note "certbot не установлен, сертификат остался самоподписанным: sudo ${RECIPES_DIR}/server-base.sh letsencrypt"
		return 0
	fi
	local email log=$APP_DIR/shared/letsencrypt.log contact=(--register-unsafely-without-email)
	email=$(conf_value "$SERVER_CONF" LETSENCRYPT_EMAIL)
	[[ -n $email ]] && contact=(-m "$email")
	if ! certbot certonly --webroot -w /var/www/html -d "$APP_DOMAIN" --non-interactive --agree-tos \
		"${contact[@]}" --deploy-hook "systemctl reload nginx" >"$log" 2>&1; then
		note "Let's Encrypt не выдал сертификат для ${APP_DOMAIN}, сайт работает с самоподписанным."
		note "$(le_hint "$log")"
		note "Следующая публикация попробует снова. Подробности: ${log}"
		return 0
	fi
	ok "сертификат Let's Encrypt выпущен, продлевается сам (certbot.timer)"
	nginx_site
}

# Два сайта с одним server_name nginx принимает лишь с предупреждением и отдаёт домен первому
# по алфавиту: выкатка прошла бы успешно, а по адресу открывалось бы другое приложение. DOMAIN_HELD — чужой сайт на
# домене, где приложение уже публиковали.
ensure_domain_free() {
	local site=airlok-${APP_NAME}.conf dump taken conf owner published=no before=no others=()
	local files=("/etc/nginx/sites-enabled/${site}" "/etc/nginx/sites-available/${site}")
	# Сайты человека бывают где угодно, поэтому берём всё, что nginx читает. Не показал из-за ошибки в настройках —
	# смотрим в обычных папках.
	dump=$(nginx -T 2>/dev/null) || { dump=""; files+=(/etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf); }
	taken=$(python3 "$RECIPES_DIR/serverbase.py" nginx-domain "$APP_DOMAIN" "${files[@]}" <<<"$dump") ||
		die "не удалось проверить, свободен ли домен ${APP_DOMAIN}: причина выше"
	while read -r conf; do
		[[ -n $conf ]] || continue
		# Свой сайт человек мог подключить и сам, ссылкой из другой папки.
		if [[ $conf == "/etc/nginx/sites-available/${site}" ]]; then
			before=yes
		elif [[ ${conf##*/} == "$site" || $(readlink -f "$conf") == "/etc/nginx/sites-available/${site}" ]]; then
			published=yes
		else
			others+=("$conf")
		fi
	done <<<"$taken"
	for conf in "${others[@]}"; do
		# Сайт уже опубликован на этом домене: новую версию из-за соседа не задерживаем.
		owner=$(basename "$conf" .conf)
		if [[ $published == yes || ($before == yes && $owner != airlok-*) ]]; then
			DOMAIN_HELD=$conf
			note "внимание: домен ${APP_DOMAIN} указан и в сайте nginx ${conf}. Если по адресу открывается он, а не приложение, отключите его или смените домен приложения"
			continue
		fi
		if [[ $owner == airlok-* ]]; then
			die "домен ${APP_DOMAIN} уже занят приложением ${owner#airlok-} на этом сервере. Укажите другой домен (в дашборде или app.domain в airlok.yml) или отключите сайт старого приложения: rm ${conf} && systemctl reload nginx"
		fi
		die "домен ${APP_DOMAIN} уже обслуживает сайт nginx ${conf}. Укажите другой домен (в дашборде или app.domain в airlok.yml) или отключите этот сайт"
	done
}

# Проект compose, который человек поднял сам под тем же именем: compose пересоздал бы его службы db
# и app своими, а чужой том ИМЯ_pgdata подключил бы как базу приложения. Проверяем на каждой
# публикации: чужой проект мог появиться и после первой.
ensure_project_free() {
	refuse_foreign
	if ((DB_ENABLED)) && [[ ! -s $APP_DIR/shared/db.env ]] && docker volume inspect "${APP_NAME}_pgdata" >/dev/null 2>&1; then
		die "на сервере уже есть том Docker ${APP_NAME}_pgdata, который создал не Airlok: в нём могут быть чужие данные. Создайте приложение под другим именем или удалите том сами, если он точно не нужен: docker volume rm ${APP_NAME}_pgdata"
	fi
}

# claim_domain — домен закреплён за приложением, пока целы его данные: иначе взломанный дашборд снял бы его с одного
# приложения и отдал другому. Вызывать после ensure_domain_free: приложение, которое домен ещё отдаёт, записывает его
# за собой раньше, чем меняет конфиг (hold_domains).
claim_domain() {
	local answer
	[[ -n ${AIRLOK_GIT_REPO:-} ]] || return 0
	answer=$(python3 "$RECIPES_DIR/approvals.py" claim-domain "$APP_NAME" "$AIRLOK_GIT_REPO" "$APP_DOMAIN" 2>&1) && return 0
	strict_mode && die "${answer:-строгий режим: не удалось проверить, чей это домен}"
	note "не проверили, чей это домен: ${answer}"
}

# put_back ЛОГ — публикация упала между сменой настроек и своим откатом: настройки снова прежние, и приложение запущено. Не вышло — журнал остаётся, и
# доделает служба airlok-recover.
put_back() {
	local base=0 works=0 trouble="Прежняя версия не запустилась, сервер будет пробовать запустить её раз в минуту"
	data_unused
	if publish_back "$1"; then
		if has_parts || [[ ! -L $APP_DIR/current ]]; then
			if has_parts || first_back "$1"; then
				publish_undone
				return 0
			fi
			# В журнале остаётся прежний шаг: по нему служба возврата знает, какой контейнер запустить.
			trouble="Приложение остановилось, сервер будет пробовать запустить его раз в минуту"
		else
			# Базу могла впервые включить новая версия, а в прежних настройках её нет. В подоболочке: start_again снимает CUT, а он ещё нужен app_back.
			! grep -qs '^  db:' "$APP_DIR/compose.yml" || (start_again compose up -d --no-deps db) >>"$1" 2>&1 || base=1
			# Прежний контейнер работает — не трогаем: с новыми переменными он пересоздался бы.
			((${SWAPPED:-0})) || [[ -z $(compose ps -q --status running app 2>/dev/null) ]] || works=1
			data_undo
			if { ((works)) || app_back "$1"; } && ((!base)); then
				publish_undone
				return 0
			fi
			publish_retry
		fi
	fi
	PUBLISHING=0
	BACK_TROUBLE="не запустилась"
	DIE_MSG="${DIE_MSG:-публикация оборвалась}. $trouble"
	# Итог для дашборда агент берёт из последней такой строки.
	printf '%sОшибка:%s %s\n' "$C_RED" "$C_0" "$DIE_MSG" >&2
}

deploy_finished() {
	# RELEASE_ID, а не RELEASE: при откате RELEASE указывает уже на предыдущую версию.
	local code=$1 version=${RELEASE_ID:-} took=$((SECONDS - STARTED))
	local what="версия ${version}${AIRLOK_RELEASE_TITLE:+ «${AIRLOK_RELEASE_TITLE}»}" status domain="" outcome=failed where
	((code == 0)) && outcome=success
	((${INTERRUPTED:-0})) && outcome=interrupted
	# Упали посреди смены версии там, где прежнюю сами не возвращали.
	((code == 0)) || ! publish_open || put_back "$APP_DIR/shared/deploy.log"
	if ((code)); then
		drop_build
		own_back
		clean_releases || true
	fi
	cron_back
	run_told "$code"
	docker volume rm "airlok-seed-$APP_NAME" >/dev/null 2>&1 || true
	rm -rf "${WORK:-/nonexistent}" "$APP_DIR/shared/app.env.new"
	if ((code == 0)); then
		status=success
		domain=$APP_DOMAIN
		notify "✅ ${APP_NAME}: опубликована ${what} за ${took} с.${APP_DOMAIN:+ https://${APP_DOMAIN}}"
	elif [[ -n ${ROLLED_BACK:-} ]]; then
		status=rolled_back
		notify "⚠️ ${APP_NAME}: ${what} не поднялась, вернули предыдущую (${ROLLED_BACK}). Сайт работает на ней. Логи: ${APP_DIR}/shared/deploy.log"
	elif [[ -L $APP_DIR/current ]]; then
		status=failed
		where=" Сайт остался на прежней версии."
		[[ -z ${BACK_TROUBLE:-} ]] || where=""
		((!${WORKS:-0})) || where=" Приложение уже работает на новой версии, но публикация не доведена до конца: опубликуйте снова."
		notify "❌ ${APP_NAME}: публикация ${what} не удалась: ${DIE_MSG:-неизвестная ошибка}.${where}"
	else
		status=failed
		notify "❌ ${APP_NAME}: первая публикация не удалась: ${DIE_MSG:-неизвестная ошибка}."
	fi
	# Выкатка, упавшая до создания релиза (например, уже идёт другая), id ещё не имеет. Домен —
	# только у успешной: после неудачи nginx остался на прежнем адресе.
	report_deploy "$APP_NAME" "$domain" "${version:-unknown}" "${AIRLOK_RELEASE_TITLE:-}" "$status" "$took" "${DIE_MSG:-}" "$RUN_TOLD"
	job_outcome "$PUBLISH_UNIT" "$outcome" "${DIE_MSG:-}"
}

# on_term — публикацию остановили. До копии базы и смены контейнера — прерываем: контейнер сборки и
# недособранный релиз убирает deploy_finished. Дальше — доводим до конца (job_phase в deploy).
on_term() {
	CUT=1
	if job_finishing "$PUBLISH_UNIT"; then
		note "публикацию остановили во время смены версии — доводим её до конца"
		return 0
	fi
	INTERRUPTED=1
	DIE_MSG="публикация прервана до смены версии, приложение работает на прежней"
	exit 143
}

# default_name — имя приложения по папке проекта: для выкатки руками без airlok.yml.
default_name() {
	local name
	name=$(basename "$1" | tr '[:upper:]_. ' '[:lower:]---' | tr -cd 'a-z0-9-' | sed 's/^[^a-z]*//; s/-*$//' | cut -c1-31)
	[[ $name =~ ^[a-z][a-z0-9-]{1,30}$ ]] || die "не получилось придумать имя по папке ${1}: укажите app.name в airlok.yml"
	echo "$name"
}

# default_domain — адрес, который работает без своего домена: ИМЯ.IP.sslip.io указывает на
# этот сервер, и на него можно выпустить сертификат Let's Encrypt.
default_domain() {
	local ip
	ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
	[[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "не нашли IP сервера: подключите свой домен в дашборде или укажите app.domain в airlok.yml"
	if [[ $ip =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]; then
		die "у сервера внутренний адрес ${ip}, снаружи по нему не открыть: подключите свой домен в дашборде или укажите app.domain в airlok.yml"
	fi
	echo "${APP_NAME}.${ip//./-}.sslip.io"
}

# panel_domain — свой домен из дашборда главнее app.domain из airlok.yml. Агент присылает его,
# когда A-запись уже указывает на сервер, а пустым — когда домена в дашборде нет. Выкатка без
# агента (руками или по webhook на сервере) берёт запомненный, иначе сайт ушёл бы с домена.
panel_domain() {
	if [[ -n ${AIRLOK_APP_DOMAIN+set} ]]; then
		PANEL_DOMAIN=$AIRLOK_APP_DOMAIN
	else
		PANEL_DOMAIN=$(cat "$APP_DIR/shared/panel.domain" 2>/dev/null || true)
	fi
	[[ -z $PANEL_DOMAIN || ($PANEL_DOMAIN =~ $DOMAIN_RE && ${#PANEL_DOMAIN} -le 253) ]] ||
		die "некорректный домен из дашборда: ${PANEL_DOMAIN}"
	[[ -n $PANEL_DOMAIN ]] || return 0
	if [[ $APP_KIND != web ]]; then
		note "у фонового приложения нет сайта: домен ${PANEL_DOMAIN} из дашборда не используется"
		return 0
	fi
	APP_DOMAIN=$PANEL_DOMAIN
}

# claim_source — под замком публикации и до сборки: в строгом режиме данные и переменные приложения получает только
# код его же репозитория. Проверяем и публикацию руками, и по webhook: имя приложения там берётся из airlok.yml, то
# есть его называет сам репозиторий. Код из папки сервера приносит человек, его не спрашиваем.
claim_source() {
	local answer
	SOURCE_CHANGED=0
	[[ -n ${AIRLOK_GIT_REPO:-} ]] || return 0
	if ! answer=$(python3 "$RECIPES_DIR/approvals.py" claim "$APP_NAME" "$AIRLOK_GIT_REPO" 2>&1); then
		strict_mode && die "${answer:-строгий режим: не удалось проверить репозиторий приложения}"
		note "не записали, из какого репозитория приложение: ${answer}"
	fi
	[[ $answer == same ]] || SOURCE_CHANGED=1
}

# save_source — новая версия из другого репозитория работает: теперь данные приложения его.
save_source() {
	((SOURCE_CHANGED)) || return 0
	save_git_slug
	python3 "$RECIPES_DIR/strict.py" bind "$APP_NAME" "$AIRLOK_GIT_REPO" || note "не записали, из какого репозитория приложение"
}

# save_git_slug — из какого репозитория публикуется приложение: app-remove.sh удаляет его копию в
# /var/lib/airlok/git, только если она больше никому не нужна.
save_git_slug() {
	local slug=${AIRLOK_GIT_SLUG:-}
	[[ $slug =~ ^[A-Za-z0-9_][A-Za-z0-9_.~-]*$ && $slug != *..* ]] || return 0
	printf '%s\n' "$slug" >"$APP_DIR/shared/git.slug"
}

# save_panel_domain — запомнить домен, который прислал агент; выкатка руками его не меняет.
save_panel_domain() {
	[[ -n ${AIRLOK_APP_DOMAIN+set} ]] || return 0
	if [[ -n $PANEL_DOMAIN ]]; then
		printf '%s\n' "$PANEL_DOMAIN" >"$APP_DIR/shared/panel.domain"
	else
		rm -f "$APP_DIR/shared/panel.domain"
	fi
}

# run_settings — порт, постоянная папка и служба-сайт, заданные в дашборде (приходят с командой) или на сервере (airlokctl settings). Команды нет —
# берём запомненные: публикация с самого сервера не должна оставить приложение без его данных.
run_settings() {
	if [[ -n ${AIRLOK_APP_SETTINGS:-} ]]; then
		RUN_SETTINGS=$(printf '%s' "$AIRLOK_APP_SETTINGS" | python3 "$RECIPES_DIR/runset.py" clean 2>&1) || die "$RUN_SETTINGS"
	else
		RUN_SETTINGS=$(python3 "$RECIPES_DIR/runset.py" get "$APP_NAME" 2>&1) || die "$RUN_SETTINGS"
	fi
	export AIRLOK_RUN_SETTINGS=$RUN_SETTINGS
}

save_run_settings() {
	[[ -n ${AIRLOK_APP_SETTINGS:-} && $(python3 "$RECIPES_DIR/runset.py" get "$APP_NAME" 2>/dev/null) != "$RUN_SETTINGS" ]] || return 0
	local why
	why=$(python3 "$RECIPES_DIR/runset.py" save "$APP_NAME" "$RUN_SETTINGS" 2>&1) || die "$why"
}

# settings_new — работающая версия запущена с другими настройками.
settings_new() { [[ $(python3 "$RECIPES_DIR/runset.py" works "$APP_DIR/shared/run.json") != "$RUN_SETTINGS" ]]; }

# has_data — остались ли данные, которые хранит сам Airlok: база, постоянная папка, загрузки.
has_data() {
	local volumes
	[[ -z $(find "$APP_DIR/shared/data" "$APP_DIR/shared/uploads" -mindepth 1 -print -quit 2>/dev/null) ]] || return 0
	[[ -s $APP_DIR/shared/db.env ]] || return 1
	# Пароль записан ещё до сборки, а сама база могла и не появиться.
	volumes=$(docker volume ls -q 2>/dev/null) || return 0
	[[ $'\n'$volumes$'\n' == *$'\n'"${APP_NAME}_pgdata"$'\n'* ]]
}

# app_lives — удачной публикации не было, но контейнер приложения работает и не падает: оно заработало уже после неё, и в базе могут быть данные.
app_lives() {
	local id pid ip running restarting restarts created started port scope ports=()
	id=$(docker ps -q --filter "label=com.docker.compose.project=$APP_NAME" --filter "label=com.docker.compose.project.working_dir=$APP_DIR" \
		--filter label=com.docker.compose.service=app 2>/dev/null) || return 1
	[[ -n $id ]] || return 1
	read -r pid running restarting restarts created started ip < <(docker inspect -f '{{.State.Pid}} {{.State.Running}} {{.State.Restarting}} {{.RestartCount}} {{.Created}} {{.State.StartedAt}} {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$id" 2>/dev/null) || return 1
	# Сервер могли только что перезагрузить, поэтому без перезапусков считаем от создания контейнера.
	[[ $restarts != 0 ]] || started=$created
	[[ $running == true && $restarting == false ]] && (($(date +%s) - $(date -d "$started" +%s) > 300)) || return 1
	# Сайт, который отвечает снаружи ошибкой, данных не накопил. А бот портов не открывает, отдаёт на них метрики или держит порт только для себя:
	# публикация ждала от него сайта, но работать он мог.
	mapfile -t ports < <(python3 "$RECIPES_DIR/container.py" ports "$pid")
	((${#ports[@]})) || return 0
	while read -r port scope; do
		[[ $scope == any ]] && ! health_ok "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://${ip%% *}:${port}/")" "" || return 0
	done < <(printf '%s\n' "${ports[@]}")
	return 1
}

# has_volumes — остались ли файлы в томах, куда приложение писало само.
has_volumes() {
	local name dir
	while read -r name; do
		dir=$(volume_path "$name" 2>/dev/null) && has_files "$dir" && return 0
	done < <(python3 "$RECIPES_DIR/runset.py" names "$APP_DIR/shared/app.mounts")
	return 1
}

# built_as — как приложение запущено сейчас: compose, docker (по Dockerfile), files (по файлам проекта); пусто — ещё никак. Приложение, которое
# убирали, оставив данные, тоже чем-то было (shared/built_as): база рецепта и тома служб друг другу не подходят.
built_as() {
	local way=docker
	[[ ! -f $APP_DIR/compose.yml ]] || grep -q '^    image: airlok-' "$APP_DIR/compose.yml" || way=files
	if has_parts; then
		echo compose
	elif [[ -L $APP_DIR/current ]]; then
		echo "$way"
	elif { has_data || has_volumes; } && [[ $(cat "$APP_DIR/shared/built_as" 2>/dev/null) =~ ^(docker|files)$ ]]; then
		echo "${BASH_REMATCH[1]}"
	elif [[ ${AIRLOK_MOVED:-} == 1 ]]; then
		# Следом дашборд перенесёт сюда базу и файлы, а положить их умеем только туда, где их держит сам Airlok.
		echo docker
	elif [[ ${AIRLOK_MOVED:-} == compose ]]; then
		# А эти данные — из томов служб.
		echo compose
	elif [[ -f $APP_DIR/compose.yml ]]; then
		# Публиковали, но данных у него нет или оно ни разу не заработало: способ можно сменить.
		! has_data || ! app_lives || echo "$way"
	elif has_data; then
		echo docker
	fi
}

main() {
	need_root
	local src=${1:-}
	[[ -d $src ]] || die "использование: $0 /путь/к/проекту"
	src=$(cd "$src" && pwd)
	SOURCE_DIR=$src
	# Агент разворачивает под именем из дашборда: в монорепозитории у фронтенда и бэкенда
	# свои манифесты, но имена приложений на сервере не должны совпасть.
	if [[ -n ${AIRLOK_APP_NAME:-} ]]; then
		[[ $AIRLOK_APP_NAME =~ ^[a-z][a-z0-9-]{1,30}$ ]] || die "некорректное имя приложения: ${AIRLOK_APP_NAME}"
		APP_NAME=$AIRLOK_APP_NAME
	else
		APP_NAME=$(python3 "$RECIPES_DIR/manifest.py" name "$src")
		[[ -n $APP_NAME ]] || APP_NAME=$(default_name "$src")
	fi
	APP_DIR=$APPS_ROOT/$APP_NAME
	PUBLISH_UNIT=airlok-publish-$APP_NAME
	# Публикация идёт своей службой systemd: остановка агента её не обрывает посреди смены версии.
	detach "$PUBLISH_UNIT" job_finishing "$RECIPES_DIR/app-deploy.sh" "$src" || true
	local name=$APP_NAME
	AIRLOK_BUILT_AS=$(built_as)
	export AIRLOK_BUILT_AS
	# Данные приедут следом, и лечь им будет некуда. Старое место пока работает.
	[[ ${AIRLOK_MOVED:-} != 1 || $AIRLOK_BUILT_AS != compose ]] && [[ ${AIRLOK_MOVED:-} != compose || $AIRLOK_BUILT_AS == compose ]] ||
		die "на этом сервере остались данные прежнего приложения ${APP_NAME}, и запускалось оно иначе, чем то, что переезжает. Выберите для переезда другое имя или удалите прежние данные"
	run_settings
	parts_work
	load_manifest "$src"
	APP_NAME=$name
	panel_domain
	# Порт, который назвал человек, приложение, собранное по файлам, получит и в PORT.
	[[ $APP_STACK == static ]] || ((!OWN_PORT)) || CONTAINER_PORT=$OWN_PORT
	if [[ $APP_KIND == web && -z $APP_DOMAIN ]]; then
		APP_DOMAIN=$(default_domain)
		[[ -f $src/airlok.yml ]] || note "airlok.yml нет: ${APP_FRAMEWORK}, адрес ${APP_DOMAIN}, $( ((DB_ENABLED)) && echo "база PostgreSQL, загрузок нет" || echo "без базы и загрузок")"
	fi
	images
	local warning
	while IFS= read -r warning; do
		[[ -n $warning ]] && note "внимание: $warning"
	done <<<"${RUNTIME_WARNINGS:-}"
	APP_USER=app-$APP_NAME

	# Блокировка: две выкатки одного приложения не идут одновременно, а проверка
	# доступности не принимает перезапуск во время выкатки за простой.
	app_lock "$APP_NAME" deploy 3 1800 || die "$(app_lock_reason "$APP_NAME"): опубликуйте после этого"
	STARTED=$SECONDS
	RELEASE=""
	INTERRUPTED=0
	trap 'deploy_finished $?' EXIT
	trap on_term TERM INT HUP
	job_phase "$PUBLISH_UNIT" build
	claim_source

	hold_domains "$APP_NAME"
	# До сборки: занятый домен выяснится за секунду, а не после нескольких минут npm.
	if [[ $APP_KIND == web ]]; then
		ensure_domain_free
		claim_domain
	fi
	ensure_project_free
	ensure_users
	layout
	save_panel_domain
	save_run_settings
	((SOURCE_CHANGED)) || save_git_slug
	[[ $APP_KIND == web ]] && allocate_port
	secrets
	base_images
	prepare_release "$src"
	[[ $APP_STACK != compose ]] || parts_secrets
	build
	[[ $APP_STACK != compose ]] || parts_pull
	# Есть ли у приложения из compose тома, известно после публикации.
	[[ $APP_STACK == compose ]] || backup_setup
	deploy
	trap on_term TERM INT HUP
	[[ $APP_STACK != compose ]] || backup_setup
	save_source
	cron_setup
	if [[ $APP_KIND == worker ]]; then
		uploads_private
		printf '\n%sГотово:%s фоновое приложение %s работает, логи: docker compose -f %s/compose.yml logs\n' "$C_B" "$C_0" "$APP_NAME" "$APP_DIR"
		return
	fi
	nginx_lock
	# Пока шла сборка, домен могло занять другое приложение.
	ensure_domain_free
	claim_domain
	nginx_site
	domain_record give-domain "$APP_NAME" "$APP_DOMAIN"
	nginx_unlock
	uploads_private
	nginx_lock
	issue_certificate
	nginx_unlock
	if [[ $SITE_OFF == yes ]]; then
		printf '\n%sГотово:%s приложение работает на 127.0.0.1:%s, его сайт к nginx не подключён\n' "$C_B" "$C_0" "$APP_PORT"
		return
	fi
	printf '\n%sГотово:%s https://%s\n' "$C_B" "$C_0" "$APP_DOMAIN"
}

main "$@"

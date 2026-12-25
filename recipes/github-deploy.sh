#!/usr/bin/env bash
# Деплой из GitHub по deploy key с доступом только на чтение.
#
#   github-deploy.sh setup  владелец/репозиторий   — создать ключ и показать, куда его добавить
#   github-deploy.sh deploy владелец/репозиторий [ветка|коммит]
#                                                  — забрать код и выкатить; по умолчанию main
#
# Агент (agent.sh) вызывает deploy с переменными окружения вместо deploy key:
#   AIRLOK_GITHUB_TOKEN  — токен GitHub App только на чтение, код забирается по HTTPS;
#   AIRLOK_GITHUB_PUBLIC — 1: публичный репозиторий, по HTTPS без токена;
#   AIRLOK_GIT_AUTH      — доступ к репозиторию по ссылке (Basic, base64), когда вместо
#                          владелец/репозиторий передана ссылка https://хост/путь.git (GitVerse, GitFlic);
#   AIRLOK_TITLE_FILE    — сюда записывается заголовок выкатываемого коммита;
#   AIRLOK_FETCH_REF     — ветка, в которой искать коммит (забирается только она);
#   AIRLOK_ROOT_DIR      — каталог проекта внутри репозитория (там airlok.yml, если он есть);
#   AIRLOK_APP_NAME      — имя приложения на сервере вместо app.name из манифеста;
#   AIRLOK_APP_DOMAIN    — свой домен из дашборда вместо app.domain (пустой — домена в дашборде нет).
#   github-deploy.sh log    владелец/репозиторий [ветка]
#                                                  — последние коммиты, чтобы выбрать, что выкатить
#   github-deploy.sh webhook владелец/репозиторий [ветка]
#                                                  — выкатывать автоматически при push в ветку

source "$(dirname "$0")/lib.sh"

CONF_DIR=/etc/airlok/github
CACHE_DIR=/var/lib/airlok/git
HOOK_USER=airlok-hook
HOOK_SECRETS=/etc/airlok/webhook
QUEUE_DIR=/var/lib/airlok/queue

# Ключ хоста github.com, сверен с https://api.github.com/meta (SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU).
# Заранее известный ключ вместо «доверять при первом подключении»: подменить GitHub нельзя.
GITHUB_HOST_KEY="github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

parse_repo() {
	local repo=${1:-}
	GIT_URL=""
	# Код по ссылке на любой git-хостинг: тот же формат, что проверяют дашборд и агент.
	if [[ $repo =~ ^https://[a-z0-9.-]+(/[A-Za-z0-9_][A-Za-z0-9_.~-]*){2,8}\.git$ && $repo != *..* && $repo != https://github.com/* ]]; then
		GIT_URL=$repo
		REPO=${repo#https://}
		REPO=${REPO%.git}
		SLUG=${REPO//\//__}
		KEY=""
		GIT_DIR_PATH=$CACHE_DIR/$SLUG.git
		return
	fi
	repo=${repo#https://github.com/}
	repo=${repo#git@github.com:}
	repo=${repo%.git}
	[[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "укажите репозиторий в виде владелец/имя"
	REPO=$repo
	SLUG=${repo/\//__}
	KEY=$CONF_DIR/$SLUG/deploy_key
	GIT_DIR_PATH=$CACHE_DIR/$SLUG.git
}

git_ssh() {
	install -d -m 755 /etc/airlok
	write_if_changed /etc/airlok/github_known_hosts 0644 <<<"$GITHUB_HOST_KEY" || true
	export GIT_SSH_COMMAND="ssh -i ${KEY} -o IdentitiesOnly=yes -o UserKnownHostsFile=/etc/airlok/github_known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes"
}

setup() {
	need_root
	parse_repo "$1"
	install -d -m 700 "$CONF_DIR" "$CONF_DIR/$SLUG"
	if [[ ! -s $KEY ]]; then
		ssh-keygen -q -t ed25519 -N "" -C "airlok@$(hostname) ${REPO}" -f "$KEY"
		ok "создан ключ для ${REPO}"
	else
		ok "ключ для ${REPO} уже есть"
	fi
	cat <<EOF

Добавьте этот ключ в GitHub: ${REPO} → Settings → Deploy keys → Add deploy key.
Галочку «Allow write access» НЕ ставьте: серверу нужен только доступ на чтение.

$(cat "${KEY}.pub")

Затем опубликуйте: $0 deploy ${REPO}
EOF
}

# Токен попадает в git только через переменные окружения: в аргументах и URL его
# было бы видно в ps, а git пишет URL в сообщения об ошибках.
git_https() {
	export GIT_TERMINAL_PROMPT=0
	if [[ -n $GIT_URL ]]; then
		local host=${GIT_URL#https://}
		host=${host%%/*}
		# Доступ — только этому серверу git; переадресацией его не увести.
		export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.followRedirects GIT_CONFIG_VALUE_0=false
		if [[ -n ${AIRLOK_GIT_AUTH:-} ]]; then
			export GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_1=http.https://${host}/.extraheader \
				GIT_CONFIG_VALUE_1="AUTHORIZATION: basic ${AIRLOK_GIT_AUTH}"
		fi
		return
	fi
	if [[ -n ${AIRLOK_GITHUB_TOKEN:-} ]]; then
		local basic
		basic=$(printf 'x-access-token:%s' "$AIRLOK_GITHUB_TOKEN" | base64 -w0)
		export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.https://github.com/.extraheader \
			GIT_CONFIG_VALUE_0="AUTHORIZATION: basic ${basic}"
	fi
}

https_mode() { [[ -n $GIT_URL || -n ${AIRLOK_GITHUB_TOKEN:-} || ${AIRLOK_GITHUB_PUBLIC:-} == 1 ]]; }

# fetch [ВЕТКА] — забрать код в кэш. URL передаётся прямо в git fetch, а не через remote:
# один и тот же кэш забирают и по deploy key, и по HTTPS.
fetch() {
	local branch=${1:-}
	if [[ -n $GIT_URL ]]; then
		git_https
		FETCH_URL=$GIT_URL
	elif https_mode; then
		git_https
		FETCH_URL=https://github.com/${REPO}.git
	else
		git_ssh
		[[ -s $KEY ]] || die "нет ключа для ${REPO}, сначала: $0 setup ${REPO}"
		FETCH_URL=git@github.com:${REPO}.git
	fi
	install -d -m 700 "$CACHE_DIR"
	[[ -d $GIT_DIR_PATH ]] || git init -q --bare "$GIT_DIR_PATH"
	local refspec='+refs/heads/*:refs/heads/*'
	[[ -n $branch ]] && refspec="+refs/heads/${branch}:refs/heads/${branch}"
	local err
	if ! err=$(git --git-dir="$GIT_DIR_PATH" fetch -q --prune "$FETCH_URL" "$refspec" 2>&1); then
		fetch_failed "$err"
	fi
	if [[ -n $GIT_URL ]]; then
		ok "код получен из ${REPO}"
	else
		ok "код получен из github.com/${REPO}"
	fi
}

fetch_failed() {
	local err=$1
	case $err in
	*"Permission denied"* | *"Repository not found"* | *"Could not read from remote"* | *"Authentication failed"* | \
		*"could not read Username"* | *"returned error: 401"* | *"returned error: 403"* | *"returned error: 404"*)
		if [[ -n $GIT_URL ]]; then
			die "сервер git не дал доступ к ${REPO}: проверьте ссылку, логин и токен в настройках приложения в дашборде"
		elif [[ -n ${AIRLOK_GITHUB_TOKEN:-} ]]; then
			die "GitHub не дал доступ к репозиторию ${REPO}: проверьте, что приложение airlok установлено и у него есть доступ к этому репозиторию"
		elif [[ ${AIRLOK_GITHUB_PUBLIC:-} == 1 ]]; then
			die "репозиторий ${REPO} не найден или закрытый: для закрытого репозитория подключите GitHub в дашборде"
		fi
		die "GitHub не пустил по ключу. Проверьте, что ключ добавлен в Deploy keys репозитория ${REPO}: $0 setup ${REPO}" ;;
	*"couldn't find remote ref"*) die "в ${REPO} нет такой ветки" ;;
	*) die "не удалось получить код из ${GIT_URL:+${REPO}}${GIT_URL:-GitHub}: ${err}" ;;
	esac
}

# Ветку или коммит превращаем в полный хеш. Ссылку проверяем по формату заранее:
# значение, начинающееся с «-», git принял бы за опцию.
REF_RE='^[A-Za-z0-9._/][A-Za-z0-9._/-]*$'

resolve() {
	local ref=$1 sha
	[[ $ref =~ $REF_RE ]] || die "некорректное имя ветки или коммита: ${ref}"
	# Полный хеш — это всегда коммит: веткой с таким именем хозяин репозитория подменил бы код, который человек разрешил.
	if [[ ! $ref =~ ^[0-9a-f]{40}$ ]] && sha=$(git --git-dir="$GIT_DIR_PATH" rev-parse -q --verify "refs/heads/${ref}^{commit}" 2>/dev/null); then
		REF_KIND="ветка ${ref}"
	elif [[ $ref =~ ^[0-9a-f]{7,40}$ ]] && sha=$(git --git-dir="$GIT_DIR_PATH" rev-parse -q --verify "${ref}^{commit}" 2>/dev/null); then
		REF_KIND="коммит"
	else
		die "в ${REPO} нет ветки или коммита ${ref}"
	fi
	SHA=$sha
}

deploy_trap() {
	local code=$1
	rm -rf "${SRC:-}"
	# После передачи в app-deploy.sh об итоге сообщает уже он.
	if ((code != 0 && ! HANDED_OFF)); then
		notify "❌ ${REPO}: публикация не началась: ${DIE_MSG:-неизвестная ошибка}"
	fi
}

# in_branch КОММИТ [ВЕТКА…] — входит ли коммит в ветку самого репозитория, а если ветки названы — в одну из них.
in_branch() {
	local sha=$1 branch
	shift
	if (($# == 0)); then
		[[ -n $(git --git-dir="$GIT_DIR_PATH" for-each-ref --count=1 --contains "$sha" refs/heads/ 2>/dev/null) ]]
		return
	fi
	for branch; do
		# Имя сверяем целиком: образцу refs/heads/main подходит и ветка main/другая.
		git --git-dir="$GIT_DIR_PATH" for-each-ref --contains "$sha" --format='%(refname)' "refs/heads/${branch}" 2>/dev/null |
			grep -qxF "refs/heads/${branch}" && return 0
	done
	return 1
}

# dashboard_branches РЕПОЗИТОРИЙ — в BRANCHES ветки, из которых его разрешено публиковать дашборду; пусто — из любой.
# Человек на сервере и webhook, который он настроил, этим списком не связаны: их от агента отличает AIRLOK_JOB_ID.
dashboard_branches() {
	local list
	BRANCHES=()
	[[ -n ${AIRLOK_JOB_ID:-} ]] || return 0
	list=$(python3 "$RECIPES_DIR/approvals.py" branches "$1") && [[ -n $list ]] ||
		die "строгий режим: публиковать ${REPO} из дашборда нельзя"
	[[ $list == '*' ]] || mapfile -t BRANCHES <<<"$list"
}

deploy() {
	need_root
	parse_repo "$1"
	local ref=${2:-main} branch=${AIRLOK_FETCH_REF:-} root=${AIRLOK_ROOT_DIR:-}
	HANDED_OFF=0
	SRC=""
	trap 'deploy_trap $?' EXIT
	# Без этого bash, убитый сигналом при остановке агента, до EXIT не доходит и оставляет каталог
	# исходников. Об итоге сообщит агент: своё «не началась» здесь было бы лишним.
	trap 'HANDED_OFF=1; exit 143' TERM INT HUP
	[[ -z $branch || $branch =~ $REF_RE ]] || die "некорректное имя ветки: ${branch}"
	# Тот же формат, что проверяют дашборд и агент: сегменты через /, каждый не с точки
	# и не с дефиса — так отсекаются «..» и скрытые каталоги.
	if [[ -n $root ]]; then
		[[ $root =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$ ]] ||
			die "некорректный каталог в репозитории: ${root}"
	fi
	stage source "${REPO} · ${ref:0:7}"
	# В строгом режиме разрешён только этот репозиторий, а GitHub по хешу отдаёт и коммиты из его
	# форков: подставив хеш, дашборд запустил бы чужой код. Поэтому забираем все ветки и не берём по хешу.
	local strict=0
	strict_mode && strict=1
	BRANCHES=()
	if ((strict)); then
		branch=""
		dashboard_branches "$1"
	fi
	fetch "$branch"
	# Коммит мог уйти из ветки (force push) или быть в другой — GitHub отдаёт его и по хешу.
	if ((!strict)) && https_mode && [[ $ref =~ ^[0-9a-f]{40}$ ]] &&
		! git --git-dir="$GIT_DIR_PATH" cat-file -e "${ref}^{commit}" 2>/dev/null; then
		local err
		err=$(git --git-dir="$GIT_DIR_PATH" fetch -q "$FETCH_URL" "$ref" 2>&1) || fetch_failed "$err"
	fi
	resolve "$ref"
	if ((strict)) && ! in_branch "$SHA" "${BRANCHES[@]}"; then
		((!${#BRANCHES[@]})) || die "строгий режим: коммита ${SHA:0:12} нет в разрешённых ветках ${REPO} (${BRANCHES[*]}), публиковать его нельзя"
		die "строгий режим: коммита ${SHA:0:12} нет ни в одной ветке ${REPO}, публиковать его нельзя"
	fi
	SRC=$(mktemp -d "${TMPDIR:-/tmp}/airlok-src.XXXXXX")
	local src=$SRC tree=$SHA
	if [[ -n $root ]]; then
		[[ $(git --git-dir="$GIT_DIR_PATH" cat-file -t "${SHA}:${root}" 2>/dev/null) == tree ]] ||
			die "в ${REPO} на коммите ${SHA:0:12} нет каталога ${root}"
		tree=${SHA}:${root}
	fi
	# git archive, а не checkout: в релиз попадает только содержимое коммита, без .git и истории.
	git --git-dir="$GIT_DIR_PATH" archive "$tree" | tar -x -C "$src"
	# До чтения airlok.yml и сборки: всё дальше идёт от root, и ссылка на /etc отдала бы ему файлы сервера.
	local links
	links=$(python3 "$RECIPES_DIR/detect.py" drop-links "$src") || die "не удалось проверить ссылки в коде"
	[[ -z $links ]] || note "ссылки за пределы проекта не копируются, как и на хостинге: ${links}"
	local subject
	subject=$(git --git-dir="$GIT_DIR_PATH" log -1 --format='%s' "$SHA")
	ok "${REF_KIND}: ${SHA:0:12} «${subject}»"
	[[ -n ${AIRLOK_TITLE_FILE:-} ]] && printf '%s' "$subject" >"$AIRLOK_TITLE_FILE"
	# Дальше код уже на диске: сборке и приложению токен не нужен.
	unset AIRLOK_GITHUB_TOKEN AIRLOK_GIT_AUTH GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 GIT_CONFIG_KEY_1 GIT_CONFIG_VALUE_1
	HANDED_OFF=1
	# Каталог проекта — не корень репозитория, и .git к нему не подходит.
	[[ -n $root ]] || export AIRLOK_GIT_DIR=$GIT_DIR_PATH AIRLOK_GIT_SHA=$SHA
	AIRLOK_RELEASE_ID=${SHA:0:12} AIRLOK_RELEASE_TITLE=$subject AIRLOK_GIT_SLUG=$SLUG AIRLOK_GIT_REPO=${GIT_URL:-$REPO} "$RECIPES_DIR/app-deploy.sh" "$src"
}

log() {
	need_root
	parse_repo "$1"
	fetch
	resolve "${2:-main}"
	git --git-dir="$GIT_DIR_PATH" log -15 --format='%h  %ad  %s' --date=format:'%Y-%m-%d %H:%M' "$SHA"
}

# queue_script — разбор очереди публикаций. Её обновляет и server-base.sh: без этого на серверах, где webhook
# настроен давно, остался бы прежний скрипт.
queue_script() {
	# Очередь разбирает root: деплою нужны его права, но от webhook сюда приходит
	# только «репозиторий + хеш», и оба значения проверяются ещё раз.
	write_if_changed /usr/local/sbin/airlok-deploy-queue 0755 <<EOF || true
#!/usr/bin/env bash
set -uo pipefail
shopt -s nullglob
# Замок, который может открыть любой пользователь сервера, он может и держать.
(umask 077 && : >>/run/airlok-deploy-queue.lock)
chmod 600 /run/airlok-deploy-queue.lock
exec 9>/run/airlok-deploy-queue.lock
flock 9
while :; do
	jobs=(${QUEUE_DIR}/*.job)
	((\${#jobs[@]})) || break
	for job in "\${jobs[@]}"; do
		read -r repo sha <"\$job" || true
		# Удаляем до выкатки: push во время деплоя создаст новую задачу, и цикл её подхватит.
		rm -f "\$job"
		if [[ ! \$repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\$ || ! \$sha =~ ^[0-9a-f]{40}\$ ]]; then
			echo "пропущена некорректная задача \$job"
			continue
		fi
		echo "публикация \$repo \${sha:0:12}"
		if ${RECIPES_DIR}/github-deploy.sh deploy "\$repo" "\$sha" </dev/null; then
			echo "публикация \$repo \${sha:0:12} завершена"
		else
			echo "публикация \$repo \${sha:0:12} не удалась"
		fi
	done
done
EOF
	private_lock /run/airlok-deploy-queue.lock
}

install_webhook_services() {
	id "$HOOK_USER" >/dev/null 2>&1 ||
		useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$HOOK_USER"
	install -d -m 750 -o root -g "$HOOK_USER" "$HOOK_SECRETS"
	install -d -m 770 -o root -g "$HOOK_USER" "$QUEUE_DIR"

	local changed=no
	write_if_changed /etc/systemd/system/airlok-webhook.service 0644 <<EOF && changed=yes
[Unit]
Description=airlok: приём webhook GitHub
After=network.target

[Service]
User=${HOOK_USER}
Group=${HOOK_USER}
ExecStart=/usr/bin/python3 ${RECIPES_DIR}/webhook.py
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=${QUEUE_DIR}
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=64M

[Install]
WantedBy=multi-user.target
EOF

	queue_script

	write_if_changed /etc/systemd/system/airlok-deploy-queue.service 0644 <<'EOF' && changed=yes
[Unit]
Description=airlok: публикации из очереди webhook
After=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/airlok-deploy-queue
EOF
	write_if_changed /etc/systemd/system/airlok-deploy-queue.path 0644 <<EOF && changed=yes
[Unit]
Description=airlok: следить за очередью публикаций

[Path]
PathExistsGlob=${QUEUE_DIR}/*.job

[Install]
WantedBy=paths.target
EOF
	[[ $changed == yes ]] && systemctl daemon-reload
	systemctl enable --now airlok-webhook.service airlok-deploy-queue.path >/dev/null 2>&1
	[[ $changed == yes ]] && systemctl restart airlok-webhook.service

	nginx_lock
	if write_if_changed /etc/nginx/snippets/airlok-webhook.conf 0644 <<'EOF'; then
location ^~ /_airlok/hook/ {
    proxy_pass http://127.0.0.1:9417;
    client_max_body_size 1m;
}
EOF
		nginx -t -q || die "nginx не принял настройку webhook"
		systemctl reload nginx
	fi
	nginx_unlock
	ok "приёмник работает от ${HOOK_USER}, публикации выполняет очередь от root"
}

webhook() {
	need_root
	parse_repo "$1"
	local branch=${2:-main}
	[[ $branch =~ ^[A-Za-z0-9._/][A-Za-z0-9._/-]*$ ]] || die "некорректное имя ветки: ${branch}"
	[[ -s $KEY ]] || die "нет ключа для ${REPO}, сначала: $0 setup ${REPO}"
	install_webhook_services

	local secret=$HOOK_SECRETS/$SLUG.secret
	if [[ ! -s $secret ]]; then
		(umask 027 && openssl rand -hex 32 >"$secret")
	fi
	# Права выставляем каждый раз, а не только при создании: иначе секрет, созданный
	# раньше другим пользователем приёмника, ему будет не прочитать.
	chown "root:${HOOK_USER}" "$secret"
	chmod 640 "$secret"
	printf '%s\n' "$branch" | write_if_changed "$HOOK_SECRETS/$SLUG.branch" 0644 || true

	local domain
	domain=$(grep -h '^ *server_name' /etc/nginx/sites-enabled/airlok-*.conf 2>/dev/null | awk '{gsub(";", "", $2); print $2; exit}')
	if ! grep -qs 'airlok-webhook' /etc/nginx/sites-enabled/airlok-*.conf; then
		note "сайт ещё не знает про webhook: опубликуйте приложение один раз, чтобы обновился конфиг nginx"
	fi
	ok "push в ветку ${branch} будет публиковаться автоматически"
	cat <<EOF

Добавьте webhook в GitHub: ${REPO} → Settings → Webhooks → Add webhook.
  Payload URL:  https://${domain:-ваш-домен}/_airlok/hook/${SLUG}
  Content type: application/json
  Secret:       содержимое файла ${secret}
  События:      Just the push event
EOF
}

case ${1:-} in
setup) setup "${2:-}" ;;
deploy) deploy "${2:-}" "${3:-}" ;;
log) log "${2:-}" "${3:-}" ;;
webhook) webhook "${2:-}" "${3:-}" ;;
queue-script)
	need_root
	queue_script
	;;
*) die "использование: $0 setup|deploy|log|webhook владелец/репозиторий [ветка|коммит]" ;;
esac

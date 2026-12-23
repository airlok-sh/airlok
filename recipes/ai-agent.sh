#!/usr/bin/env bash
# Сервер под ИИ-агента: отдельный пользователь ai, Claude Code, Codex или Gemini CLI и служба Remote
# Control, чтобы управлять Claude с телефона или из браузера, пока ноутбук закрыт.
#
#   ai-agent.sh setup [--tools claude,codex,gemini] [--remove …] [--update claude] [--sudo|--no-sudo]
#                     [--mode default|acceptEdits|auto|bypassPermissions|plan] [--rules-file ФАЙЛ] [--mcp-file ФАЙЛ]
#                     [--project ИМЯ [--project-repo ВЛАДЕЛЕЦ/РЕПОЗИТОРИЙ --project-token-file ФАЙЛ] [--project-into ПРОЕКТ]]
#   ai-agent.sh connect — войти в Claude и запустить Remote Control (человек, в терминале)
#   ai-agent.sh status  — что стоит и работает ли Remote Control
#   ai-agent.sh unit    — переписать службу по /etc/airlok/ai.env (так делает update.sh)
#
# Агент работает от пользователя ai, а не от root: Claude Code не пускает режим без подтверждений
# под root, а без sudo и группы docker агенту не достаются сайты, базы и ключи сервера. --sudo даёт
# ему права root — это выбор человека. --tools добавляет инструменты, --remove убирает их вместе с входом
# в аккаунт; повторный запуск без опций чинит то, что уже выбрано.

source "$(dirname "$0")/lib.sh"

AI_USER=ai
AI_COMMENT="airlok AI agent"
AI_CONF=/etc/airlok/ai.env
AI_UNIT=airlok-ai-remote
AI_SUDOERS=/etc/sudoers.d/airlok-ai
AI_SOCKET=airlok-ai
AI_SESSION=remote
AI_LOG=/var/log/airlok-ai.log
AI_CACHE=/var/lib/airlok/health/ai-cache.json
TOOLS_RE='^(claude|codex|gemini)(,(claude|codex|gemini))*$'
NODE_MAJOR=22
# Gemini CLI и Codex требуют Node.js 20 и новее.
NODE_MIN=20
NODE_DIR=/usr/local/lib/nodejs
PACKAGES=(git tmux curl ca-certificates xz-utils build-essential python3-venv ripgrep unzip)

ai_home() { getent passwd "$AI_USER" | cut -d: -f6; }

# as_ai КОМАНДА… — от пользователя ai, с его HOME и ~/.local/bin в PATH и без окружения root.
as_ai() {
	local home
	home=$(ai_home)
	(cd "$home" && runuser -u "$AI_USER" -- env -i HOME="$home" USER="$AI_USER" LOGNAME="$AI_USER" SHELL=/bin/bash \
		LANG=C.UTF-8 TERM="${TERM:-xterm-256color}" PATH="$home/.local/bin:/usr/local/bin:/usr/bin:/bin" "$@")
}

# prepare_claude — ответы на вопросы первого запуска в настройках Claude (aiagent.py prepare): доверие
# к ~/projects, Remote Control и, если выбрано, работа без подтверждений.
prepare_claude() {
	as_ai python3 "$RECIPES_DIR/aiagent.py" prepare --mode "$(ai_mode)" || note "не удалось записать настройки Claude: он задаст вопросы сам"
}

# ai_mode — режим Remote Control для новых сессий; старые настройки знали только «без подтверждений».
MODES_RE='^(default|acceptEdits|auto|bypassPermissions|plan)$'
ai_mode() {
	local mode
	mode=$(conf_value "$AI_CONF" AI_MODE)
	if [[ $mode =~ $MODES_RE ]]; then
		echo "$mode"
	elif [[ $(conf_value "$AI_CONF" AI_BYPASS) == 1 ]]; then
		echo bypassPermissions
	else
		echo default
	fi
}

# merge_tools БЫЛО НОВОЕ — объединение списков в постоянном порядке.
merge_tools() {
	local out=() t
	for t in claude codex gemini; do
		[[ ,$1,$2, == *,"$t",* ]] && out+=("$t")
	done
	(IFS=,; echo "${out[*]}")
}

# drop_tools СПИСОК УБРАТЬ — список без убираемых, в постоянном порядке.
drop_tools() {
	local out=() t
	for t in claude codex gemini; do
		[[ ,$1, == *,"$t",* && ,$2, != *,"$t",* ]] && out+=("$t")
	done
	(IFS=,; echo "${out[*]}")
}

has_tool() { [[ ,$1, == *,"$2",* ]]; }

# logged ЧТО КОМАНДА… — длинный вывод установщиков в журнал, при ошибке — его хвост. Код выхода — команды.
logged() {
	local what=$1 rc=0 from
	shift
	echo "== $(date -u +%FT%TZ) ${what}" >>"$AI_LOG"
	from=$(wc -l <"$AI_LOG")
	"$@" >>"$AI_LOG" 2>&1 || rc=$?
	# Только эта попытка, а строки обрезаны: в журнал попадает и HTML-страница вместо скрипта. Хвост уходит в
	# вывод команды — его показывает дашборд, — а последняя строка по делу становится причиной (why_failed).
	if ((rc != 0)); then
		tail -n "+$((from + 1))" "$AI_LOG" | tail -20 | cut -c1-300 >&2
		# Причина бывает не в последней строке («Try running with --force…» после 403): узнаваемые случаи
		# why_failed ищет во всём выводе попытки, остальное берёт из последней строки по делу.
		LAST_OUTPUT=$(tail -n "+$((from + 1))" "$AI_LOG" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | tail -60)
		LAST_ERROR=$(grep -v -e '^[[:space:]]*$' -e 'complete log of this run' -e '^npm error *$' <<<"$LAST_OUTPUT" | tail -1 | cut -c1-200)
	fi
	return "$rc"
}

# why_failed ЧТО — причина неудачи словами для дашборда: частые случаи — по-человечески, остальное — как написал
# сам инструмент (LAST_ERROR из logged).
why_failed() {
	case ${LAST_OUTPUT:-${LAST_ERROR:-}} in
	*"error: 403"* | *"status code 403"* | *" 403 "* | *"E403"*) echo "сервер загрузок ответил 403 — он не отдаёт $1 этому серверу" ;;
	*ETIMEDOUT* | *ECONNRESET* | *ENOTFOUND* | *EAI_AGAIN* | *"Could not resolve host"* | *"timed out"*) echo "нет связи с сервером загрузок, попробуйте ещё раз" ;;
	*ENOSPC* | *"No space left"*) echo "на диске сервера кончилось место" ;;
	*"free memory"* | *ENOMEM* | *Killed*) echo "серверу не хватило памяти" ;;
	"") echo "причина — в выводе установки" ;;
	*) echo "${LAST_ERROR:-причина — в выводе установки}" ;;
	esac
}

# Официальный установщик Anthropic. Серверам из России claude.ai вместо него отдаёт HTML-страницу с
# кодом 200 — её отличаем по первой строке, а не выполняем. Код 3 — не скрипт.
CLAUDE_INSTALL='s=$(curl -fsSL --max-time 120 https://claude.ai/install.sh) || exit 1
[[ $s == "#!"* ]] || { echo "claude.ai отдал не установщик, а страницу: $(head -c 200 <<<"$s")"; exit 3; }
bash -c "$s"'
CPU_MESSAGE="процессор этого сервера не поддерживает инструкции SSE4.2, а без них Claude Code не запускается. Обычно это \
виртуальная машина со старой моделью процессора: попросите хостера включить для неё host CPU passthrough (модель \
процессора host). Codex и Gemini CLI здесь работают — их можно поставить без Claude Code"

# claude_cpu_ok АРХИТЕКТУРА CPUINFO — Claude Code собран на Bun, а ему на x86-64 нужны инструкции SSE4.2. Виртуальные
# машины с моделью «QEMU Virtual CPU» их не отдают, и Claude падает при запуске.
claude_cpu_ok() { [[ $1 != x86_64 ]] || grep -qw sse4_2 "$2"; }

# install_claude — официальный установщик от пользователя ai. Загрузки Claude Code (downloads.claude.ai, CDN Google)
# у некоторых хостеров отвечают 403 на IPv6 сервера, а по IPv4 отдают. Официальный установщик в конце запускает
# claude install, и тот качает сборку заново через встроенный Bun — ему IPv4 не задать. Тогда та же сборка ставится
# своим путём, только по IPv4 (aiagent.py install-claude-ipv4).
install_claude() {
	local rc=0
	logged "Claude Code" as_ai bash -c "$CLAUDE_INSTALL" || rc=$?
	if ((rc != 0 && rc != 3)); then
		rc=0
		logged "Claude Code по IPv4" as_ai python3 "$RECIPES_DIR/aiagent.py" install-claude-ipv4 || rc=$?
	fi
	((rc != 3)) || die "claude.ai не отдаёт установщик этому серверу: так Anthropic отвечает серверам из России. Для ИИ-агента нужен сервер за рубежом"
	((rc == 0)) || die "Claude Code не установился: $(why_failed "Claude Code")"
}

# update_claude — свежий Claude Code из дашборда. Сам Claude обновляется через встроенный Bun, а у некоторых хостеров
# его загрузки по IPv6 отвечают 403: обновляем тем же путём по IPv4, что и запасная установка, а где IPv4 нет —
# обычным claude update. Новую сборку Remote Control подхватит после перезапуска — идущие сессии прервутся.
update_claude() {
	local rc=0 before after
	before=$(as_ai claude --version 2>/dev/null | head -1)
	logged "Обновление Claude Code" as_ai python3 "$RECIPES_DIR/aiagent.py" update-claude-ipv4 || rc=$?
	if ((rc != 0)); then
		rc=0
		logged "Обновление Claude Code: claude update" as_ai claude update || rc=$?
	fi
	((rc == 0)) || die "Claude Code не обновился: $(why_failed "Claude Code")"
	after=$(as_ai claude --version 2>/dev/null | head -1)
	if [[ $after == "$before" ]]; then
		ok "уже стоит последняя версия: ${after}"
		return
	fi
	systemctl try-restart "${AI_UNIT}.service" || true
	ok "Claude Code обновлён: ${before:-?} → ${after}"
}

# missing_tools СПИСОК — есть ли среди инструментов не поставленные: иначе пакеты и Node.js не нужны.
missing_tools() {
	local home t
	home=$(ai_home)
	for t in claude codex gemini; do
		has_tool "$1" "$t" && [[ ! -x $home/.local/bin/$t ]] && return 0
	done
	return 1
}

# remove_tools СПИСОК — убрать инструменты пользователя ai и выйти из их аккаунтов: на сервере не должно остаться
# входа, которым больше не пользуются. Проекты в ~/projects и история сессий остаются. Файлы удаляет сам ai: root по
# ссылкам в его домашней папке не ходит.
remove_tools() {
	local home
	id "$AI_USER" >/dev/null 2>&1 || return 0
	home=$(ai_home)
	if has_tool "$1" claude; then
		systemctl disable --now "${AI_UNIT}.service" >/dev/null 2>&1 || true
		as_ai tmux -L "$AI_SOCKET" kill-server >/dev/null 2>&1 || true
		if [[ -x $home/.local/bin/claude ]]; then as_ai claude auth logout >/dev/null 2>&1 || true; fi
		as_ai rm -rf "$home/.local/share/claude" "$home/.local/bin/claude" "$home/.claude/.credentials.json"
		rm -f "/etc/systemd/system/${AI_UNIT}.service"
		systemctl daemon-reload
		ok "Claude Code удалён, вход в аккаунт закрыт"
	fi
	if has_tool "$1" codex; then
		if [[ -x $home/.local/bin/codex ]]; then as_ai codex logout >/dev/null 2>&1 || true; fi
		as_ai rm -f "$home/.codex/auth.json"
		logged "Удаление Codex" as_ai npm uninstall -g --no-fund --no-audit @openai/codex || die "Codex не удалился: $(why_failed Codex)"
		ok "Codex удалён"
	fi
	if has_tool "$1" gemini; then
		as_ai rm -f "$home/.gemini/oauth_creds.json" "$home/.gemini/google_accounts.json"
		logged "Удаление Gemini CLI" as_ai npm uninstall -g --no-fund --no-audit @google/gemini-cli ||
			die "Gemini CLI не удалился: $(why_failed "Gemini CLI")"
		ok "Gemini CLI удалён"
	fi
}

ensure_user() {
	local home g
	if ! id "$AI_USER" >/dev/null 2>&1; then
		useradd --create-home --shell /bin/bash --comment "$AI_COMMENT" "$AI_USER"
		ok "пользователь ${AI_USER}"
	elif [[ $(getent passwd "$AI_USER" | cut -d: -f5) != "$AI_COMMENT" ]]; then
		die "пользователь ${AI_USER} уже есть и создан не airlok: чужого пользователя мы не трогаем"
	else
		ok "пользователь ${AI_USER} уже есть"
	fi
	home=$(ai_home)
	chmod 750 "$home"
	install -d -o "$AI_USER" -g "$AI_USER" -m 750 "$home/projects" "$home/.local" "$home/.local/bin"
	# docker и sudo — те же права root. Агент получает их только опцией --sudo, а не через группы.
	for g in docker sudo admin lxd; do
		gpasswd -d "$AI_USER" "$g" >/dev/null 2>&1 || true
	done
}

set_sudo() {
	local tmp
	if [[ $1 == 1 ]]; then
		tmp=$(mktemp)
		echo "${AI_USER} ALL=(ALL:ALL) NOPASSWD: ALL" >"$tmp"
		visudo -cqf "$tmp" || {
			rm -f "$tmp"
			die "sudo не принял правило для ${AI_USER}"
		}
		install -m 440 "$tmp" "$AI_SUDOERS"
		rm -f "$tmp"
		ok "у ${AI_USER} есть sudo без пароля: агент может всё, что может root"
	else
		rm -f "$AI_SUDOERS"
		ok "у ${AI_USER} нет sudo: сайты, базы и ключи сервера агенту не видны"
	fi
}

install_packages() {
	local missing=() p
	for p in "${PACKAGES[@]}"; do
		[[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null) == [hi]i* ]] || missing+=("$p")
	done
	if ((${#missing[@]})); then
		"$RECIPES_DIR/server-base.sh" apt-install "пакеты для ИИ-агента" "${missing[@]}" || exit 1
	fi
	ok "git, tmux, сборка пакетов, Python venv"
}

node_major() {
	command -v node >/dev/null || return 0
	node -v | sed -nE 's/^v([0-9]+)\..*/\1/p'
}

# install_node — Node.js с nodejs.org в /usr/local: в Ubuntu 22.04 и 24.04 он старше, чем нужно
# агентам, а сторонний репозиторий apt ради него не заводим. Архив сверяем с SHASUMS256.txt.
install_node() {
	local major arch base tmp file dir b
	major=$(node_major)
	if [[ -n $major ]] && ((major >= NODE_MIN)); then
		ok "Node.js $(node -v)"
		return
	fi
	case $(uname -m) in
	x86_64) arch=x64 ;;
	aarch64) arch=arm64 ;;
	*) die "Node.js для $(uname -m) не ставим: поставьте Node.js ${NODE_MIN}+ сами и запустите setup ещё раз" ;;
	esac
	base=https://nodejs.org/dist/latest-v${NODE_MAJOR}.x
	tmp=$(mktemp -d)
	curl -fsSL --max-time 60 "$base/SHASUMS256.txt" -o "$tmp/SHASUMS256.txt" || die "не удалось скачать список версий Node.js с nodejs.org"
	file=$(awk -v want="linux-${arch}.tar.xz" '$2 ~ ("^node-v[0-9.]+-" want "$") {print $2; exit}' "$tmp/SHASUMS256.txt")
	[[ -n $file ]] || die "на nodejs.org нет Node.js ${NODE_MAJOR} для linux-${arch}"
	curl -fsSL --max-time 600 "$base/$file" -o "$tmp/$file" || die "не удалось скачать ${file}"
	(cd "$tmp" && grep -F "  ${file}" SHASUMS256.txt | sha256sum -c --quiet -) || die "контрольная сумма ${file} не сошлась"
	dir=$NODE_DIR/${file%.tar.xz}
	install -d -m 755 "$NODE_DIR"
	rm -rf "$dir"
	tar -xJf "$tmp/$file" -C "$NODE_DIR" --no-same-owner
	for b in node npm npx corepack; do
		ln -sfn "$dir/bin/$b" "/usr/local/bin/$b"
	done
	rm -rf "$tmp"
	ok "Node.js $(node -v)"
}

# install_tools СПИСОК — инструменты ставятся в ~/.local пользователя ai: обновлять их агент может
# сам, без sudo. Уже стоящие не трогаем: Claude Code обновляется сам, остальные — npm update -g.
install_tools() {
	local home
	home=$(ai_home)
	as_ai npm config set prefix "$home/.local" >/dev/null
	if has_tool "$1" claude; then
		[[ -x $home/.local/bin/claude ]] || install_claude
		ok "Claude Code $(as_ai claude --version 2>/dev/null | head -1)"
	fi
	if has_tool "$1" codex; then
		[[ -x $home/.local/bin/codex ]] || logged "Codex" as_ai npm install -g --no-fund --no-audit @openai/codex ||
			die "Codex не установился: $(why_failed Codex)"
		ok "Codex $(as_ai codex --version 2>/dev/null | head -1)"
	fi
	if has_tool "$1" gemini; then
		[[ -x $home/.local/bin/gemini ]] || logged "Gemini CLI" as_ai npm install -g --no-fund --no-audit @google/gemini-cli ||
			die "Gemini CLI не установился: $(why_failed "Gemini CLI")"
		ok "Gemini CLI $(as_ai gemini --version 2>/dev/null | head -1)"
	fi
}

# write_unit — служба Remote Control. Claude работает в tmux: при первом запуске он спрашивает на экране,
# доверять ли папке и включать ли Remote Control, а connect подключает человека к этому экрану. Папка —
# ~/projects: доверие к домашней Claude не запоминает. Без входа в аккаунт служба не стартует
# (ExecCondition), а не перезапускается по кругу. Возвращает 0, если служба изменилась.
write_unit() {
	local home args="remote-control" mode
	home=$(ai_home)
	mode=$(ai_mode)
	[[ $mode == default ]] || args+=" --permission-mode ${mode}"
	write_if_changed "/etc/systemd/system/${AI_UNIT}.service" 0644 <<EOF || return 1
[Unit]
Description=airlok: Remote Control для Claude Code (пользователь ${AI_USER})
Wants=network-online.target
After=network-online.target

[Service]
Type=forking
User=${AI_USER}
WorkingDirectory=${home}/projects
Environment=PATH=${home}/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecCondition=/usr/bin/python3 ${RECIPES_DIR}/aiagent.py logged-in
ExecStart=/usr/bin/tmux -L ${AI_SOCKET} new-session -d -s ${AI_SESSION} -x 120 -y 40 claude ${args}
ExecStop=/usr/bin/tmux -L ${AI_SOCKET} kill-session -t ${AI_SESSION}
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
EOF
	systemctl daemon-reload
}

write_conf() {
	install -d -m 755 "${AI_CONF%/*}"
	write_if_changed "$AI_CONF" 0644 <<EOF || true
# ИИ-агент airlok: что поставлено. Меняет ai-agent.sh setup.
AI_TOOLS=$1
AI_SUDO=$2
AI_MODE=$3
AI_BYPASS=$([[ $3 == bypassPermissions ]] && echo 1 || echo 0)
EOF
}

setup() {
	need_root
	local tools="" remove="" update="" sudo="" bypass="" mode="" rules_file="" mcp_file="" project="" project_repo="" project_into="" token_file="" prev into=()
	while (($#)); do
		case $1 in
		--tools)
			[[ ${2:-} =~ $TOOLS_RE ]] || die "после --tools — список через запятую: claude, codex, gemini"
			tools=$2
			shift
			;;
		--remove)
			[[ ${2:-} =~ $TOOLS_RE ]] || die "после --remove — список через запятую: claude, codex, gemini"
			remove=$2
			shift
			;;
		--update)
			[[ ${2:-} == claude ]] || die "после --update — claude: обновлять из дашборда умеет только Claude Code"
			update=$2
			shift
			;;
		--mode)
			[[ ${2:-} =~ $MODES_RE ]] || die "после --mode — default, acceptEdits, auto, bypassPermissions или plan"
			mode=$2
			shift
			;;
		--rules-file)
			[[ -r ${2:-} ]] || die "после --rules-file — файл с правилами для Claude"
			rules_file=$2
			shift
			;;
		--mcp-file)
			[[ -r ${2:-} ]] || die "после --mcp-file — файл с MCP-сервером: что подключить или убрать"
			mcp_file=$2
			shift
			;;
		--project)
			[[ ${2:-} =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "имя проекта — латиница, цифры, точка, дефис и подчёркивание"
			project=$2
			shift
			;;
		--project-repo)
			[[ ${2:-} =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "после --project-repo — репозиторий GitHub: владелец/имя"
			project_repo=$2
			shift
			;;
		--project-into)
			[[ ${2:-} =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "после --project-into — имя проекта из нескольких репозиториев"
			project_into=$2
			shift
			;;
		--project-token-file)
			[[ -r ${2:-} ]] || die "после --project-token-file — файл с токеном GitHub"
			token_file=$2
			shift
			;;
		--sudo) sudo=1 ;;
		--no-sudo) sudo=0 ;;
		--bypass) bypass=1 ;;
		--no-bypass) bypass=0 ;;
		*) die "неизвестная опция: $1" ;;
		esac
		shift
	done
	prev=$(conf_value "$AI_CONF" AI_TOOLS)
	[[ -n $prev || -n $tools || -n $remove || -n $update ]] || tools=claude
	tools=$(drop_tools "$(merge_tools "$prev" "$tools")" "$remove")
	sudo=${sudo:-$(conf_value "$AI_CONF" AI_SUDO)}
	# --bypass и --no-bypass — от дашборда, который не знает режимов: «без подтверждений» включают и
	# выключают, а другой выбранный режим не трогают.
	if [[ -z $mode ]]; then
		mode=$(ai_mode)
		[[ $bypass == 1 ]] && mode=bypassPermissions
		[[ $bypass == 0 && $mode == bypassPermissions ]] && mode=default
	fi
	# До всех изменений: иначе пользователь и пакеты встанут зря, а Claude всё равно не запустится.
	if has_tool "$tools" claude && [[ ! -x $(ai_home)/.local/bin/claude ]] && ! claude_cpu_ok "$(uname -m)" /proc/cpuinfo; then
		die "$CPU_MESSAGE"
	fi

	step "ИИ-агент: пользователь ${AI_USER}"
	ensure_user
	set_sudo "${sudo:-0}"
	if [[ -n $remove ]]; then
		step "ИИ-агент: удаление"
		remove_tools "$remove"
	fi
	if missing_tools "$tools"; then
		step "ИИ-агент: Node.js и пакеты"
		install_packages
		install_node
		step "ИИ-агент: инструменты"
		install_tools "$tools"
	elif has_tool "$update" claude && has_tool "$tools" claude; then
		step "ИИ-агент: обновление Claude Code"
		update_claude
	fi
	write_conf "$tools" "${sudo:-0}" "$mode"
	rm -f "$AI_CACHE"
	if [[ -n $mcp_file ]]; then
		step "ИИ-агент: MCP-сервер"
		logged "MCP-сервер" as_ai python3 "$RECIPES_DIR/aiagent.py" mcp-apply <"$mcp_file" || die "$(why_failed "MCP-сервер")"
	fi
	if [[ -n $rules_file ]]; then
		as_ai python3 "$RECIPES_DIR/aiagent.py" write-rules <"$rules_file" || die "не удалось записать правила в ~/.claude/CLAUDE.md"
		ok "правила для Claude — в $(ai_home)/.claude/CLAUDE.md"
	fi
	if [[ -n $project ]]; then
		# --project-into — репозиторий в проект из нескольких: ~/projects/ПРОЕКТ/ИМЯ.
		[[ -n $project_into ]] && into=(--into "$project_into") && project="${project_into}/${project}"
		step "ИИ-агент: проект ${project}"
		logged "Проект ${project}" as_ai python3 "$RECIPES_DIR/aiagent.py" create-project "${project##*/}" "$project_repo" "${into[@]}" <"${token_file:-/dev/null}" ||
			die "$(why_failed "проект")"
		ok "проект готов: $(ai_home)/projects/${project}"
	fi

	if ! has_tool "$tools" claude; then
		echo
		[[ -z $tools ]] || echo "Готово. Зайдите на сервер и выполните: sudo -iu ${AI_USER}, затем codex или gemini — они попросят войти."
		return
	fi
	step "ИИ-агент: Remote Control"
	prepare_claude
	write_unit && systemctl try-restart "${AI_UNIT}.service"
	systemctl enable "${AI_UNIT}.service" >/dev/null 2>&1
	if python3 "$RECIPES_DIR/aiagent.py" logged-in; then
		systemctl start "${AI_UNIT}.service"
		ok "Claude уже вошёл в аккаунт, Remote Control запущен"
		return
	fi
	ok "служба готова и запустится, когда Claude войдёт в аккаунт"
	cat <<EOF

Остался один шаг, который делаете вы: войдите в Claude — кнопкой «Войти в Claude» в дашборде Airlok
(«ИИ на сервере» → «Серверы») или на сервере по SSH:
  sudo ${RECIPES_DIR}/ai-agent.sh connect
Нужен аккаунт с подпиской Claude Pro или Max.
EOF
}

connect() {
	need_root
	[[ -t 0 && -t 1 ]] || die "connect запускают в терминале: Claude попросит войти и ответить на вопросы"
	has_tool "$(conf_value "$AI_CONF" AI_TOOLS)" claude || die "Claude Code не установлен: sudo $0 setup --tools claude"
	rm -f "$AI_CACHE"
	prepare_claude
	if ! python3 "$RECIPES_DIR/aiagent.py" logged-in; then
		step "Вход в Claude"
		cat <<'EOF'
Claude покажет ссылку. Откройте её в браузере на любом устройстве, войдите в аккаунт с подпиской
(Pro или Max: Remote Control работает только с ней) и вставьте сюда код со страницы.
EOF
		as_ai claude auth login --claudeai || die "вход не получился: запустите команду ещё раз"
		python3 "$RECIPES_DIR/aiagent.py" logged-in || die "Claude так и не вошёл в аккаунт: запустите команду ещё раз"
	fi
	step "Remote Control"
	write_unit || true
	systemctl enable "${AI_UNIT}.service" >/dev/null 2>&1
	systemctl restart "${AI_UNIT}.service" || die "служба не запустилась: journalctl -u ${AI_UNIT}"
	sleep 2
	systemctl is-active --quiet "${AI_UNIT}.service" || die "служба не запустилась: journalctl -u ${AI_UNIT}"
	cat <<EOF

Сейчас откроется экран Claude на сервере. Если он всё же спросит, доверять ли папке или включать ли
Remote Control, — согласитесь (y). Когда вопросов не останется, просто закройте окно терминала: Claude
продолжит работать. Подключаться к нему — из приложения Claude или на claude.ai/code.
EOF
	read -rp "Нажмите Enter, чтобы открыть экран Claude… " _
	as_ai tmux -L "$AI_SOCKET" attach -t "$AI_SESSION" || true
}

refresh_unit() {
	need_root
	has_tool "$(conf_value "$AI_CONF" AI_TOOLS)" claude || return 0
	id "$AI_USER" >/dev/null 2>&1 || return 0
	write_unit && systemctl try-restart "${AI_UNIT}.service"
	return 0
}

case ${1:-} in
setup)
	shift
	setup "$@"
	;;
connect) connect ;;
status) python3 "$RECIPES_DIR/aiagent.py" status ;;
unit) refresh_unit ;;
*) die "использование: $0 setup [--tools claude,codex,gemini] [--remove …] [--sudo] [--bypass] | connect | status" ;;
esac

#!/usr/bin/env bash
# Проверяет, что каждый сайт отвечает, и сообщает в Telegram, когда это меняется:
# «перестал отвечать» с причиной и «снова работает» с длительностью простоя.
# Запускается таймером airlok-healthcheck раз в минуту.
#
# Проверка идёт с самого сервера через nginx. Если сервер выключен целиком, сообщить
# он не сможет: для этого нужна внешняя проверка.

source "$(dirname "$0")/lib.sh"
source "$RECIPES_DIR/parts.sh"
set +e

STATE_DIR=/var/lib/airlok/health
FAILS_BEFORE_ALERT=2

compose() { docker compose -f "$APP_DIR/compose.yml" --project-directory "$APP_DIR" "$@" </dev/null; }

# parts_down ИМЯ — что не так со службами приложения из compose, словами; пусто — все работают. Упавшую однажды не считаем: сообщим, если она
# падает и к следующей проверке.
parts_down() {
	local APP_DIR=$APPS_ROOT/$1
	parts_state | awk -F'\t' '$2 ~ /^(down|waiting|flaps)$/ {printf "%sслужба %s: %s", sep, $1, $3; sep = "; "}'
}

diagnose() {
	local name=$1 dir=$APPS_ROOT/$1 reasons=() cid state logs="logs app" down kept
	if has_parts "$name"; then
		logs=logs
		down=$(parts_down "$name")
		[[ -z $down ]] || reasons+=("$down")
		if [[ -e $dir/shared/switching && -e $UNFINISHED_DIR/$name ]]; then
			reasons+=("публикация или перезапуск оборвались на середине: сервер возвращает приложение в работу, это может занять несколько минут")
		# keep-copy — вместе с версией меняли образ базы, и перезапуск с прежним откажет.
		elif [[ -e $dir/shared/switching && -e $dir/shared/keep-copy ]]; then
			reasons+=("публикация новой версии оборвалась на середине: опубликуйте снова")
		elif [[ -e $dir/shared/switching ]]; then
			reasons+=("публикация или перезапуск оборвались на середине: опубликуйте снова или перезапустите приложение")
		elif [[ -n $down && ! -e $UNFINISHED_DIR/$name ]] && kept=$(APP_DIR=$dir parts_kept) && [[ -n $kept ]]; then
			reasons+=("если база не открывает свои файлы, их обновила неудачная публикация. Данные до неё — в копии: sudo airlokctl backup restore ${name} ${kept}")
		fi
	else
		diagnose_app
	fi
	systemctl is-active --quiet nginx || reasons+=("nginx не работает")
	local disk
	disk=$(df -P / | awk 'NR==2{gsub("%",""); print $5}')
	((disk >= 95)) && reasons+=("диск заполнен на ${disk}%")
	if ((${#reasons[@]} == 0)); then
		reasons+=("контейнер работает, но приложение отвечает ошибкой; смотрите логи: docker compose -f ${dir}/compose.yml ${logs}")
	fi
	printf '%s; ' "${reasons[@]}" | sed 's/; $//'
}

# diagnose_app — часть diagnose: контейнер приложения, у которого он один.
diagnose_app() {
	cid=$(docker compose -f "$dir/compose.yml" --project-directory "$dir" ps -aq app </dev/null 2>/dev/null)
	if [[ -z $cid ]]; then
		reasons+=("контейнер приложения не найден")
	else
		state=$(docker inspect -f '{{.State.Status}} {{.State.OOMKilled}} {{.State.ExitCode}} {{.State.Restarting}}' "$cid" 2>/dev/null)
		read -r status oom code restarting <<<"$state"
		[[ $oom == true ]] && reasons+=("приложению не хватило памяти, система его остановила")
		[[ $restarting == true ]] && reasons+=("приложение падает и перезапускается по кругу")
		[[ $status != running && $oom != true ]] && reasons+=("контейнер приложения остановлен (${status}, код ${code})")
	fi
}

# worker_code — «ответ» фонового приложения: сайта у него нет, работает — значит, контейнер
# жив и не перезапускается по кругу.
worker_code() {
	local dir=$APPS_ROOT/$1 cid
	if has_parts "$1"; then
		[[ -z $(parts_down "$1") ]] && echo 200 || echo 000
		return
	fi
	cid=$(docker compose -f "$dir/compose.yml" --project-directory "$dir" ps -aq app </dev/null 2>/dev/null)
	[[ -n $cid && $(docker inspect -f '{{.State.Running}} {{.State.Restarting}}' "$cid" 2>/dev/null) == "true false" ]] &&
		echo 200 || echo 000
}

# has_site ИМЯ — есть ли у приложения сайт: порт наружу публикуют только такие.
has_site() {
	if has_parts "$1"; then
		[[ -n $(parts get "$APPS_ROOT/$1/shared/parts.json" site) ]]
	else
		grep -qs '^    ports:' "$APPS_ROOT/$1/compose.yml"
	fi
}

check_app() {
	local name=$1 conf domain="" code what=сайт
	conf=/etc/nginx/sites-enabled/airlok-${name}.conf
	if [[ -f $conf ]]; then
		domain=$(awk '$1=="server_name"{gsub(";", "", $2); print $2; exit}' "$conf")
	elif has_site "$name"; then
		# Сайт приложения отключён руками: проверять нечего.
		return
	else
		what="фоновое приложение"
	fi

	# Во время выкатки приложение перезапускается — это не простой.
	app_busy "$name" && return
	# Работа с данными оборвалась, а служба, которая её доделывает, почему-то не ждёт.
	[[ ! -e $UNFINISHED_DIR/$name ]] || NAME=$name recover_later
	# Поднимать службы в обход неё нельзя: часть томов уже могла смениться.
	[[ -e $UNFINISHED_DIR/$name ]] || ! has_parts "$name" || APP_NAME=$name APP_DIR=$APPS_ROOT/$name parts_revive

	local path=""
	if [[ -n $domain ]]; then
		path=$(release_health "$(readlink -f "$APPS_ROOT/$name/current")")
		code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 \
			--resolve "${domain}:443:127.0.0.1" "https://${domain}${path:-/}")
	else
		code=$(worker_code "$name")
	fi

	local file=$STATE_DIR/$name status=up fails=0 since now first=no
	now=$(date +%s)
	if [[ -f $file ]]; then
		read -r status fails since <"$file"
	else
		first=yes
	fi
	since=${since:-$now}

	if health_ok "$code" "$path"; then
		if [[ $status == down ]]; then
			# Точность — интервал проверок (минута), поэтому округляем и пишем «около».
			local minutes=$(((now - since + 30) / 60))
			notify "✅ ${name}: ${what} снова работает. Простой: около $((minutes > 0 ? minutes : 1)) мин.${domain:+ https://${domain}}"
			report_health "$name" "$domain" up "$code" ""
			echo "${name}: снова отвечает"
		elif [[ $first == yes ]]; then
			# Первая проверка: в Telegram писать не о чем, а дашборду нужен начальный статус.
			report_health "$name" "$domain" up "$code" ""
		fi
		echo "up 0 ${now}" >"$file"
		return
	fi

	((fails == 0)) && since=$now
	fails=$((fails + 1))
	if [[ $status != down ]] && ((fails >= FAILS_BEFORE_ALERT)); then
		local reason
		reason=$(diagnose "$name")
		notify "🔴 ${name}: ${what} не работает с $(date -d "@${since}" '+%H:%M %Z') (код ${code}). Причина: ${reason}.${domain:+ https://${domain}}"
		report_health "$name" "$domain" down "$code" "$reason"
		echo "${name}: не отвечает (${code}): ${reason}"
		status=down
	fi
	echo "${status} ${fails} ${since}" >"$file"
}

HEARTBEAT_PY='
import json, os, sys


# compose_apps — приложения, запущенные из compose: их данные лежат в томах служб, и перевозить их надо иначе.
def compose_apps(root):
    try:
        return [name for name in sorted(os.listdir(root)) if os.path.exists(os.path.join(root, name, "shared/parts.json")) and os.path.lexists(os.path.join(root, name, "current"))]
    except OSError:
        return []


# local_backups — итоги копий, которые остались на сервере (app-backup.sh): строка «вид время», дальше состав.
def local_backups(folder):
    out = []
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return out
    for name in names:
        try:
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                kind, at = f.readline().split()
                out.append({"app": name, "kind": kind, "at": int(at), "parts": [json.loads(line) for line in f]})
        except (OSError, ValueError):
            continue
    return out


# lines — файл, где в каждой строке по JSON; нет его — пусто.
def lines(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [json.loads(line) for line in f]
    except (OSError, ValueError):
        return []


version, password, letsencrypt, env_key, ssh_report, os_report, strict, ai_report, ctl, policy, parts_report, copies, apps_root = sys.argv[1:14]
backups, parts = local_backups(copies), lines(parts_report)
mem = {}
with open("/proc/meminfo") as f:
    for line in f:
        key, value = line.split(":", 1)
        mem[key] = int(value.split()[0])
os_name = ""
try:
    with open("/etc/os-release") as f:
        for line in f:
            if line.startswith("PRETTY_NAME="):
                os_name = line.split("=", 1)[1].strip().strip("\"")
except OSError:
    pass
with open("/proc/uptime") as f:
    uptime = int(float(f.read().split()[0]))
disk = os.statvfs("/")
try:
    with open(ssh_report, encoding="utf-8") as f:
        ssh = json.load(f)
except (OSError, ValueError):
    ssh = {}
try:
    with open(os_report, encoding="utf-8") as f:
        os_updates = json.load(f)
except (OSError, ValueError):
    os_updates = {}
try:
    with open(ai_report, encoding="utf-8") as f:
        ai_agent = json.load(f)
except (OSError, ValueError):
    ai_agent = {}
print(json.dumps({
    **{k: v for k, v in ssh.items() if k in ("ssh_keys", "ssh_users", "ssh_logins")},
    "agent_version": version,
    "os": os_name,
    "uptime_sec": uptime,
    "load1": round(os.getloadavg()[0], 2),
    "cpus": os.cpu_count() or 1,
    "mem_total_mb": mem["MemTotal"] // 1024,
    "mem_used_mb": (mem["MemTotal"] - mem.get("MemAvailable", mem["MemFree"])) // 1024,
    "disk_total_mb": disk.f_blocks * disk.f_frsize >> 20,
    "disk_used_mb": (disk.f_blocks - disk.f_bfree) * disk.f_frsize >> 20,
    "ssh_password_login": {"true": True, "false": False}.get(password),
    "letsencrypt": letsencrypt == "true",
    "env_key": env_key,
    "strict": strict == "1",
    # Что умеет агент. release_links — ссылки за пределы проекта не доходят до сборки: без этого
    # дашборд не даёт участникам проекта публиковать на сервер.
    # ai_setup — умеет готовить сервер под ИИ-агента (recipes/ai-agent.sh). parts_data — копирует, восстанавливает и перевозит тома приложений из compose,
    # parts_state — присылает состояние их служб.
    "caps": ["release_links", "ai_setup", "ai_login", "ai_tools", "ai_update", "ai_projects", "ai_mcp", "ai_sessions", "ai_chats", "ai_automations", "ai_files", "parts_data", "parts_state", "restart_part", "run_settings"]
            # Человеку на сервере можно советовать команды airlokctl.
            + (["airlokctl"] if ctl == "1" else []),
    "compose_apps": compose_apps(apps_root),
    # Что в строгом режиме ответит сервер: по этому дашборд решает, показать кнопку или команду. Режим обычный или
    # правила не прочитались — поля нет.
    **({"policy": json.loads(policy)} if strict == "1" and policy else {}),
    # Подсчёт не удался — поля нет, и дашборд оставит прежнее значение.
    **({"os_updates": os_updates} if "total" in os_updates else {}),
    # Отдельно от подсчёта: сломанный apt не должен задерживать этот признак.
    "os_reboot_required": os_updates.get("reboot_required"),
    # Пользователь ai и его инструменты: без содержимого сессий, только версии, вход и Remote Control.
    **({"ai_agent": ai_agent} if isinstance(ai_agent, dict) and ai_agent else {}),
    # Только состояние: что в копии есть и чего нет. Поэтому и в строгом режиме.
    **({"local_backups": backups} if backups else {}),
    # Тоже только состояние. Приложения, которое сейчас публикуют или копируют, здесь нет: дашборд оставит прежнее.
    **({"compose_parts": parts} if parts else {}),
}))
'

# claim_copies — забрать итоги копий в отправку переименованием: итог, который ляжет, пока идёт запрос, с отправленным не
# спутается. Не ушедшее прошлым разом остаётся там же, если его не сменило новое.
claim_copies() {
	local f
	compgen -G "$COPIES_DIR/*" >/dev/null || return 0
	install -d -m 700 "$COPIES_SENDING"
	for f in "$COPIES_DIR"/*; do
		[[ ! -f $f ]] || mv -f "$f" "$COPIES_SENDING/"
	done
}

# parts_report — что со службами приложений из compose. Каждое спрашиваем отдельно и с пределом времени: контейнер, на котором Docker завис, не должен ни
# скрыть остальные приложения, ни задержать отметку. Обычно ответ приходит за доли секунды. Docker ответил не обо всех службах — о приложении молчим:
# остальные выглядели бы пропавшими.
parts_report() {
	local dir name ids seen until=$((SECONDS + 20))
	# Обновление системы перезапускает Docker.
	! systemctl is-active --quiet airlok-os-upgrade || return 0
	for dir in "$APPS_ROOT"/*/; do
		dir=${dir%/} name=$(basename "$dir")
		has_parts "$name" && [[ -e $dir/current ]] || continue
		((SECONDS < until)) || return 0
		ids=$(timeout 10 docker ps -aq --no-trunc --filter "label=com.docker.compose.project=$name" --filter "label=com.docker.compose.project.working_dir=$dir" 2>/dev/null) || return 0
		seen="[]"
		# shellcheck disable=SC2086 # номера контейнеров, по одному в строке
		[[ -z $ids ]] || seen=$(timeout 3 docker inspect $ids 2>/dev/null) || continue
		# Проверяем после: публикация могла начаться, пока Docker отвечал.
		app_busy "$name" || parts_unsettled "$name" || parts report "$APPS_ROOT" "$name" <<<"$seen"
	done
}

# parts_unsettled ИМЯ — публикацию, копию или перенос оборвали, и службы стоят временно. phase=start — уже нет: осталось только запустить, а раз
# не запускаются, об этом и надо сказать.
parts_unsettled() {
	local shared=$APPS_ROOT/$1/shared
	[[ -e $shared/switching || -e $shared/moved-out ]] || [[ -e $UNFINISHED_DIR/$1 && $(conf_value "$UNFINISHED_DIR/$1" phase) != start ]]
}

# Отметка «сервер на связи» с его состоянием: о сайтах healthcheck сообщает только при
# изменениях, и без неё молчащий исправный сервер выглядел бы в дашборде пропавшим. В ней же —
# опись SSH-ключей и новые входы: тело бывает в сотни килобайт, поэтому идёт из файла.
heartbeat() {
	local conf password=null le=false key="" strict=0 body=$STATE_DIR/heartbeat.json ssh=$STATE_DIR/ssh-report.json os=$STATE_DIR/os-report.json
	local ai=$STATE_DIR/ai-report.json services=$STATE_DIR/parts-report.json copies=$COPIES_SENDING ctl=0 policy="" code
	if strict_mode; then
		strict=1
		policy=$(python3 "$RECIPES_DIR/strict.py" answers 2>/dev/null) || policy=""
	fi
	ctl_installed && ctl=1
	if conf=$(ask_sshd -T 2>/dev/null); then
		password=false
		grep -qxE '(passwordauthentication|kbdinteractiveauthentication) yes' <<<"$conf" && password=true
	fi
	[[ $(conf_value "$SERVER_CONF" LETSENCRYPT) == 1 ]] && le=true
	# В строгом режиме дашборду незачем шифровать переменные: сервер их всё равно не примет.
	((strict)) || { ensure_env_key && key=$(env_key_public); }
	# В отчёте IP тех, кто входил на сервер, — файлы только для root.
	install -m 600 /dev/null "$ssh" && install -m 600 /dev/null "$body" || return
	if ((strict)); then
		echo '{}' >"$ssh"
	else
		timeout 60 python3 "$RECIPES_DIR/sshkeys.py" report "$STATE_DIR" >"$ssh" 2>/dev/null || echo '{}' >"$ssh"
	fi
	timeout 120 python3 "$RECIPES_DIR/osupdates.py" report "$STATE_DIR" >"$os" 2>/dev/null || echo '{}' >"$os"
	timeout 60 python3 "$RECIPES_DIR/aiagent.py" report >"$ai" 2>/dev/null || echo '{}' >"$ai"
	# В причине может быть кусок команды запуска — файл только для root.
	install -m 600 /dev/null "$services" && parts_report >"$services" 2>/dev/null
	claim_copies
	python3 -I -c "$HEARTBEAT_PY" "$(agent_version)" "$password" "$le" "$key" "$ssh" "$os" "$strict" "$ai" "$ctl" "$policy" "$services" "$copies" "$APPS_ROOT" >"$body" || return
	code=$(dashboard_call POST /agent/v1/heartbeat "@${body}") || code=000
	# Дашборд старше описи ключей не примет большое тело: отмечаемся без неё, опись уйдёт позже.
	if [[ $code == 413 ]]; then
		python3 -I -c "$HEARTBEAT_PY" "$(agent_version)" "$password" "$le" "$key" /dev/null "$os" "$strict" "$ai" "$ctl" "$policy" "$services" "$copies" "$APPS_ROOT" >"$body" || return
		code=$(dashboard_call POST /agent/v1/heartbeat "@${body}") || code=000
	elif [[ $code == 2?? ]] && ! ((strict)); then
		python3 "$RECIPES_DIR/sshkeys.py" report-sent "$STATE_DIR"
	fi
	[[ $code != 2?? ]] || rm -f "$copies"/*
	# Дашборд старой версии heartbeat не знает — отмечаемся, как раньше.
	[[ $code == 404 ]] && dashboard_call GET /agent/v1/ping >/dev/null
}

# strict_logs_off — строгий режим могли записать в файл руками: службу логов выключает strict.py enable, а его тогда
# не запускали. Упавшая служба между перезапусками не active, поэтому смотрим и на enabled.
strict_logs_off() {
	strict_mode || return 0
	systemctl is-active --quiet airlok-logs.service || systemctl is-enabled --quiet airlok-logs.service 2>/dev/null || return 0
	# Человек открыл логи на час: закроет их таймер, а здесь — запасной путь, если его остановили.
	python3 "$RECIPES_DIR/approvals.py" logs-open && return 0
	systemctl disable --now airlok-logs.service >/dev/null 2>&1
}

install -d -m 755 "$STATE_DIR"
# Автоматизации ИИ-агента (aiauto.py): каждую минуту — те, чьё время пришло. Запуски — отдельными службами.
id ai >/dev/null 2>&1 && timeout 60 python3 "$RECIPES_DIR/aiauto.py" tick >/dev/null 2>&1
[[ -r $DASHBOARD_CONF ]] && heartbeat
# Служба логов появилась позже агента. update.sh старой версии дорабатывает из памяти и о ней
# не знает, поэтому после такого обновления её ставит проверка: она уже из новых рецептов.
if [[ -r $DASHBOARD_CONF && ! -e /etc/systemd/system/airlok-logs.service ]]; then
	"$RECIPES_DIR/notify.sh" install-logs >/dev/null
fi
strict_logs_off
# Заодно досылаем в дашборд события, которые не ушли раньше: таймер и есть повтор.
flush_events
# Пока ставятся обновления, Docker и nginx могут перезапуститься — это не простой сайтов.
if ! systemctl is-active --quiet airlok-os-upgrade; then
	for dir in "$APPS_ROOT"/*/; do
		[[ -f $dir/compose.yml ]] && check_app "$(basename "$dir")"
	done
fi
# Метрики вторичны: зависший запрос к дашборду не должен задерживать следующую проверку.
timeout 40 python3 "$RECIPES_DIR/metrics.py" || true

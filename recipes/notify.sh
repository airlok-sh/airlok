#!/usr/bin/env bash
# Уведомления о выкатках, откатах и «сайт не отвечает»: в Telegram и в дашборд.
#
#   notify.sh setup           — подключить своего бота; токен вводится скрытно и хранится только на сервере
#   notify.sh test            — отправить пробное сообщение
#   notify.sh dashboard АДРЕС — подключить сервер к дашборду; токен агента читается из stdin

source "$(dirname "$0")/lib.sh"

TOKEN_RE='^[0-9]{6,12}:[A-Za-z0-9_-]{30,}$'

unit_failed() { die_as service_failed "служба $1 не запустилась: посмотрите причину (sudo journalctl -u $1 -n 30) и запустите команду ещё раз"; }

install_healthcheck() {
	local changed=no
	write_if_changed /etc/systemd/system/airlok-healthcheck.service 0644 <<EOF && changed=yes
[Unit]
Description=airlok: проверка, что сайты отвечают
After=docker.service nginx.service

[Service]
Type=oneshot
ExecStart=${RECIPES_DIR}/healthcheck.sh
EOF
	write_if_changed /etc/systemd/system/airlok-healthcheck.timer 0644 <<'EOF' && changed=yes
[Unit]
Description=airlok: проверять сайты каждую минуту

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
	[[ $changed == yes ]] && systemctl daemon-reload
	systemctl enable --now airlok-healthcheck.timer >/dev/null 2>&1 || unit_failed airlok-healthcheck.timer
	ok "сайты проверяются каждую минуту"
}

# Агент выполняет команды из дашборда. Служба перезапускается только при изменении
# юнита: перезапуск убил бы идущую выкатку, а новый agent.sh агент подхватит сам. При
# обновлении (AIRLOK_DEFER_AGENT_RESTART) её запускает сам агент: перезапуск отсюда оборвал
# бы его до отчёта в дашборд.
install_agent() {
	local changed=no
	write_if_changed /etc/systemd/system/airlok-agent.service 0644 <<EOF && changed=yes
[Unit]
Description=airlok: команды из дашборда (публикация коммитов из GitHub)
Wants=network-online.target
After=network-online.target docker.service

[Service]
ExecStart=${RECIPES_DIR}/agent.sh
Restart=always
RestartSec=10
RuntimeDirectory=airlok-agent
RuntimeDirectoryMode=0700

[Install]
WantedBy=multi-user.target
EOF
	[[ $changed == yes ]] && systemctl daemon-reload
	systemctl enable airlok-agent.service >/dev/null 2>&1
	if [[ $changed == yes && -n ${AIRLOK_DEFER_AGENT_RESTART:-} ]]; then
		touch "$AGENT_RESTART_FLAG"
	elif [[ $changed == yes ]]; then
		systemctl restart airlok-agent.service || unit_failed airlok-agent.service
	else
		systemctl start airlok-agent.service || unit_failed airlok-agent.service
	fi
	ok "агент ждёт команды из дашборда: опубликовать коммит из GitHub"
}

# Вывод приложений в дашборд. В отличие от агента, службу можно перезапускать в любой момент:
# прочитанное она досылает при остановке, а место в каждом контейнере помнит на диске.
# Перезапуск всегда — так обновлённый logs.py начинает работать сразу.
install_logs() {
	if strict_mode && ! python3 "$RECIPES_DIR/approvals.py" logs-open; then
		note "строгий режим: вывод приложений в дашборд не уходит"
		return 0
	fi
	write_if_changed /etc/systemd/system/airlok-logs.service 0644 <<EOF && systemctl daemon-reload
[Unit]
Description=airlok: вывод приложений в дашборд
Wants=network-online.target
After=network-online.target docker.service

[Service]
ExecStart=/usr/bin/python3 ${RECIPES_DIR}/logs.py
Restart=always
RestartSec=10
# Строки, ждущие отправки, копятся в памяти до 5 МБ; остальное — запас.
MemoryMax=200M
Nice=10

[Install]
WantedBy=multi-user.target
EOF
	systemctl enable airlok-logs.service >/dev/null 2>&1
	systemctl restart airlok-logs.service || unit_failed airlok-logs.service
	ok "вывод приложений уходит в дашборд, если у приложения включены логи"
}

# chat_id берём из последнего сообщения боту, чтобы человеку не искать его вручную.
find_chat_id() {
	local token=$1
	curl -sS --max-time 15 -K - <<<"url = \"https://api.telegram.org/bot${token}/getUpdates\"" |
		python3 -I -c '
import json, sys
data = json.load(sys.stdin)
chats = [u["message"]["chat"]["id"] for u in data.get("result", []) if "message" in u]
print(chats[-1] if chats else "")
'
}

setup() {
	need_root
	[[ -t 0 ]] || die "setup нужно запускать в терминале: токен вводится вручную"
	cat <<'EOF'
1. В Telegram откройте @BotFather, отправьте /newbot и следуйте подсказкам.
   В конце BotFather пришлёт токен вида 123456789:AA...
EOF
	local token chat
	read -rsp "Вставьте токен (он не будет виден на экране): " token
	echo
	[[ $token =~ $TOKEN_RE ]] || die "это не похоже на токен бота"

	echo "2. Откройте своего бота в Telegram, отправьте ему любое сообщение и нажмите Enter здесь."
	read -r _
	chat=$(find_chat_id "$token") || chat=""
	[[ $chat =~ ^-?[0-9]+$ ]] || die "бот не видит сообщений. Напишите ему и запустите setup ещё раз"

	install -d -m 755 /etc/airlok
	printf 'TELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\n' "$token" "$chat" | write_if_changed "$TELEGRAM_CONF" 0600 || true
	ok "бот подключён, настройки в ${TELEGRAM_CONF} (права 600)"
	install_healthcheck
	notify "🔔 airlok подключён к серверу $(hostname). Сюда будут приходить публикации, откаты и сообщения о том, что сайт не отвечает."
	ok "отправили пробное сообщение — проверьте Telegram"
}

dashboard() {
	need_root
	watch_exit
	step "Подключение к дашборду"
	local url=${1:-} token
	[[ $url =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || die "укажите адрес дашборда без пути, например https://dash.example.ru"
	# Токен не аргументом: аргументы остаются в истории оболочки и видны в ps.
	if [[ -t 0 ]]; then
		read -rsp "Токен агента из дашборда: " token
		echo
	else
		read -r token
	fi
	[[ $token =~ ^airlok_srv_[A-Za-z0-9_-]{20,}$ ]] || die "это не похоже на токен агента (airlok_srv_…)"

	install -d -m 755 /etc/airlok
	local tmp
	# Токен — не в /var/tmp: после обрыва он лежал бы там неделями.
	tmp=$(mktemp -p /tmp)
	printf 'AIRLOK_API_URL=%s\nAIRLOK_AGENT_TOKEN=%s\n' "$url" "$token" >"$tmp"
	local code attempt
	# Всё уже установлено: минутный сбой связи не повод начинать заново.
	for attempt in 1 2 3; do
		code=$(DASHBOARD_CONF=$tmp dashboard_call GET /agent/v1/ping) || code=000
		[[ $code != 204 && $code != 401 && $attempt != 3 ]] || break
		sleep 5
	done
	case $code in
	204) ;;
	401) rm -f "$tmp"; die_as token_rejected "дашборд не принял токен: сервер удалён или ему уже выпустили новый токен. Возьмите новый в дашборде («Серверы» → «Что делать» → «Выпустить новую команду») и запустите команду ещё раз" ;;
	*) rm -f "$tmp"; die_as dashboard_unreachable "дашборд ${url} не отвечает (код ${code}): всё остальное уже установлено, проверьте на сервере интернет и запустите команду ещё раз" ;;
	esac
	install -m 600 "$tmp" "$DASHBOARD_CONF"
	rm -f "$tmp"
	install_healthcheck
	install_agent
	install_logs
	ok "сервер подключён к ${url}: публикации и доступность сайтов будут видны в дашборде"
}

case ${1:-} in
setup) setup ;;
dashboard) dashboard "${2:-}" ;;
test)
	need_root
	[[ -r $TELEGRAM_CONF ]] || die "бот не подключён: $0 setup"
	notify "🔔 Проверка уведомлений с сервера $(hostname)"
	ok "отправлено"
	;;
install-healthcheck)
	need_root
	install_healthcheck
	;;
install-agent)
	need_root
	install_agent
	;;
install-logs)
	need_root
	install_logs
	;;
*) die "использование: $0 setup|test|dashboard АДРЕС" ;;
esac

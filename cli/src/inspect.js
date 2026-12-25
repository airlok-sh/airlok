// Команда server check: осмотр сервера (checkup/checkup.py) по SSH. Вход в Airlok не нужен, и туда ничего не уходит.
// Скрипт идёт на сервер через stdin и на диск не ложится, ключ этого компьютера туда не добавляется.

import { readFile, stat } from 'node:fs/promises'
import { join } from 'node:path'

import { explainFailure, explainRefusal, KEY_NAME, parsePort, parseTarget, ServerError, sshArgs } from './server.js'

// Настоящий отчёт — десятки килобайт. Предел — от сервера, который шлёт вывод без конца.
const REPORT_LIMIT = 32 << 20
// Осмотр заканчивает сам за две минуты, ещё столько же сервер ждёт пароль.
const MAX_MINUTES = 6
// После этой строки начинается отчёт: до неё в вывод мог написать .bashrc сервера.
const MARK = 'airlok-check-report'
const NO_PYTHON = 96
const OLD_PYTHON = 97
// Строка отчёта, с которой имеет смысл звать подключать сервер.
export const READY = 'Подключить можно: установке ничего не мешает.'
// Советы отчёта для запуска на самом сервере. Здесь скрипта на сервере нет, и CLI советует своё.
export const ON_SERVER = [
  ['Полный осмотр: `sudo python3 -I checkup.py`', 'Как увидеть всё — в конце.'],
  [', запустите через sudo', ''],
]
// Строки отчёта перенесены по ширине, поэтому пробел в совете бывает и переводом строки.
const forCLI = (report) => ON_SERVER.reduce((text, [from, to]) => text.replace(new RegExp(from.replace(/[.`]/g, '\\$&').replaceAll(' ', '\\s+'), 'g'), to), report)
// Так отчёт просит не терять вход, пока меняется SSH. В окне с CLI входа на сервер нет.
export const KEEP_WINDOW = 'Не закрывая это окно'

// checkupScript — в опубликованном пакете скрипт лежит в cli/checkup, в репозитории — в корне.
export async function checkupScript() {
  // Сначала репозиторий: после npm pack там остаётся и прежняя копия.
  for (const rel of ['../../checkup/checkup.py', '../checkup/checkup.py']) {
    const text = await readFile(new URL(rel, import.meta.url), 'utf8').catch(() => null)
    if (text) return text
  }
  throw new Error('В пакете нет осмотра (checkup/checkup.py)')
}

// remoteCommand — оболочка пользователя на сервере бывает и не POSIX, поэтому всё выполняет sh.
export function remoteCommand({ json = false } = {}) {
  // -B: иначе запуск от root оставил бы на сервере байт-код стандартной библиотеки.
  const python = `python3 -I -B -${json ? ' --json' : ''}`
  return (
    `sh -c 'command -v python3 >/dev/null 2>&1 || exit ${NO_PYTHON}; ` +
    `python3 -I -B -c "import sys; sys.exit(${OLD_PYTHON} if sys.version_info < (3, 6) else 0)" </dev/null || exit $?; ` +
    `if [ "$(id -u)" = 0 ]; then echo ${MARK} root; exec ${python}; fi; ` +
    `if sudo -n python3 -I -B -c "" </dev/null >/dev/null 2>&1; then echo ${MARK} root; exec sudo -n ${python}; fi; ` +
    `echo ${MARK} user; exec ${python}'`
  )
}

// clean — вывод сервера без управляющих и невидимых символов: ими чужой сервер переписал бы экран или спрятал текст.
export const clean = (text) => text.replace(/(?![\t\n])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')

// parseOutput — отчёт и то, видел ли осмотр всё; null — отчёта нет.
export function parseOutput(output) {
  const m = new RegExp(`(?:^|\\n)${MARK} (root|user)\\r?\\n`).exec(output)
  return m && { root: m[1] === 'root', report: output.slice(m.index + m[0].length) }
}

export async function inspectCommand(rest, opts, io, home, sys) {
  if (rest.length > 1) throw new ServerError('Осматривается один сервер за раз: server check root@IP')
  const target = parseTarget(rest[0], 'check')
  const port = parsePort(opts.port)
  const json = Boolean(opts.json)
  io.err(`Осматриваю ${target.host}: только чтение, на сервере ничего не изменится. Это до двух минут…`)
  const result = await runCheckup(target, port, json, io, home, sys)
  const found = !result.stopped && result.code === 0 && parseOutput(result.output)
  if (!found) throw checkupFailure(result, target)

  if (json) {
    io.out(clean(JSON.stringify({ ...parseReport(found.report), status: 'ok' })))
  } else {
    const report = forCLI(clean(found.report).trimEnd())
    io.out(report)
    if (new RegExp(KEEP_WINDOW.replaceAll(' ', '\\s+')).test(report)) {
      io.err(`\nПрежде чем менять вход по SSH или файрвол, откройте отдельное окно, войдите на сервер (ssh ${port ? `-p ${port} ` : ''}${target.dest}) и не закрывайте его до конца. «Это окно» в отчёте — оно.`)
    }
    if (report.split('\n').some((line) => line.trim() === READY)) {
      const flag = report.includes('--no-firewall') ? '. Ключа --no-firewall у неё нет: если он нужен, возьмите команду установки в дашборде, Серверы → «Добавить»' : ''
      io.err(`\nПодключить этот сервер к Airlok: npx @airlok/cli server connect ${target.dest}${port ? ` --port ${port}` : ''}${flag}`)
    }
  }
  if (!found.root) io.err(`\nОсмотр прошёл без прав root и увидел не всё. Целиком: npx @airlok/cli server check root@${target.host}${port ? ` --port ${port}` : ''}`)
  return 0
}

// runCheckup — сначала ключи, без вопросов; пароль — последним и только в терминале человека. Каждая попытка сразу
// запускает осмотр: лишний вход сервер мог бы посчитать за подбор.
async function runCheckup(target, port, json, io, home, sys) {
  const input = await checkupScript()
  const remote = remoteCommand({ json })
  // LogLevel: приветствие сервера до входа и «ключ добавлен в known_hosts» сошли бы за причину отказа.
  const run = async (args, err) => {
    const result = await sys.capture('ssh', ['-o', 'LogLevel=ERROR', ...args, remote], { input, limit: REPORT_LIMIT, timeout: MAX_MINUTES * 60_000, err })
    return { ...result, errors: clean(result.errors) }
  }
  const key = join(home, '.ssh', KEY_NAME)
  const hasKey = Boolean(await stat(key).catch(() => null))
  let refused = ''
  for (const used of hasKey ? [key, ''] : ['']) {
    const result = await run(sshArgs(used, target, { port }))
    if (result.stopped || result.code !== 255) return result
    entered(result, target)
    explainFailure(result.errors, target, port)
    refused = result.errors
  }
  if (!io.interactive) {
    throw new ServerError(
      `Сервер ${target.host} не пускает по ключу, а ввести пароль или фразу ключа здесь негде.\n` +
        'Пусть человек выполнит эту же команду в своём терминале (Терминал на macOS, PowerShell на Windows): ssh спросит пароль от сервера или фразу ключа. ' +
        'Ключ на сервер осмотр не кладёт.',
      'ssh_auth',
    )
  }
  io.err('Сервер спросит пароль или фразу вашего ключа.')
  const passwordFirst = /Too many authentication failures/i.test(refused)
  const result = await run(sshArgs('', target, { port, batch: false, passwordFirst }), (chunk) => io.err(clean(chunk.toString('utf8')).replace(/\n$/, '')))
  if (!result.stopped && result.code === 255) {
    entered(result, target)
    explainRefusal(result.errors, refused, target, port, hasKey ? key : '')
  }
  return result
}

// entered — вход уже состоялся, а ssh вернул 255: оборвалась связь или осмотр на сервере убили, и пароль тут ни при чём.
function entered({ output }, { host }) {
  if (parseOutput(output)) {
    throw new ServerError(`Отчёт с ${host} пришёл не целиком: оборвалась связь или сервер остановил осмотр. Запустите команду ещё раз. Повторится — проверьте, хватает ли серверу памяти.`, 'ssh_network')
  }
}

function parseReport(text) {
  try {
    const report = JSON.parse(text)
    if (report?.schema) return report
  } catch {
    // Причина для человека одна — ниже.
  }
  throw new ServerError('Отчёт с сервера не разобрать: он пришёл не целиком. Запустите команду ещё раз.')
}

function checkupFailure({ code, output, errors, stopped }, { host }) {
  if (stopped === 'size') return new ServerError(`Сервер ${host} прислал слишком длинный отчёт, осмотр остановлен.`)
  if (stopped) return new ServerError(`Сервер ${host} не закончил осмотр за ${MAX_MINUTES} минут, он остановлен. Запустите команду ещё раз.`)
  if (code === NO_PYTHON) return new ServerError(`На ${host} нет python3, а осмотр написан на нём. Поставьте его на сервере (в Ubuntu и Debian — apt install python3) и запустите команду ещё раз.`)
  if (code === OLD_PYTHON) return new ServerError(`На ${host} слишком старый Python: осмотру нужен 3.6 или новее.`)
  // Объяснить может и сам сервер: например, что этому пользователю вход закрыт.
  const detail = `${parseOutput(output) ? '' : clean(output)}\n${errors}`.trim().slice(-2000)
  return new ServerError(`Осмотр на ${host} не закончился (код ${code}).${detail ? ` Вот что ответил сервер:\n${detail}` : ''}`)
}

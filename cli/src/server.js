// Команда server connect: подключить свой сервер к airlok с этого компьютера, не заходя на него
// руками. Токен агента CLI получает под входом пользователя и передаёт на сервер через stdin ssh:
// ни на экран, ни в промпт ИИ-агента он не попадает.

import { spawn } from 'node:child_process'
import { mkdir, readFile, stat } from 'node:fs/promises'
import { hostname } from 'node:os'
import { dirname, join } from 'node:path'

import { ApiError } from './api.js'
import { deviceName, ensureDevice, findPublicKey, parsePublicKey } from './device.js'
import { withProgress } from './progress.js'

// reasonCode — код причины для дашборда (progress.js): объяснение по нему человек видит на экране подключения.
export class ServerError extends Error {
  constructor(message, reasonCode) {
    super(message)
    this.reasonCode = reasonCode
  }
}

export const INSTALL_URL = 'https://airlok.ru/install.sh'
export const KEY_NAME = 'airlok_ed25519'
const ONLINE_WAIT_MS = 120_000
// Сведения о системе приходят с первой отметкой агента: раз в минуту и после подсчёта обновлений.
const OS_FACTS_WAIT_MS = 120_000
// Установка упирается в таймаут агента, а за ним дашборд сам закрывает команду.
const OS_JOB_WAIT_MS = 75 * 60_000
const OUTPUT_TAIL = 64 << 10
// Быстрее этого сервер закрывает соединение сам, а не от того, что не дождался пароля.
const PASSWORD_WAIT_MS = 20_000

// Как у дашборда: email и адрес попадают в команду для оболочки сервера.
const EMAIL = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/
const ORIGIN = /^https?:\/\/[A-Za-z0-9.-]+(:\d+)?$/
const SERVER_NAME = /^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,63}$/u
const USER = /^[a-z_][a-z0-9_-]{0,31}$/
const HOST = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$|^\[?[0-9A-Fa-f:]+\]?$/

// parseTarget — [пользователь@]адрес. Адрес не может начинаться с «-»: иначе ssh принял бы его за опцию.
export function parseTarget(target, command = 'connect') {
  if (!target) throw new ServerError(`Укажите сервер: npx @airlok/cli server ${command} root@IP-СЕРВЕРА`)
  const at = target.lastIndexOf('@')
  const user = at === -1 ? 'root' : target.slice(0, at)
  const host = (at === -1 ? target : target.slice(at + 1)).replace(/^\[(.*)\]$/, '$1')
  if (!USER.test(user)) throw new ServerError(`Не похоже на имя пользователя: ${user}`)
  if (!HOST.test(host) || !/[A-Za-z0-9]/.test(host)) throw new ServerError(`Не похоже на адрес сервера: ${host}`)
  return { user, host, dest: `${user}@${host}` }
}

export function parsePort(value) {
  const port = value ? Number(value) : 0
  if (value && !(Number.isInteger(port) && port > 0 && port < 65536)) throw new ServerError(`Не похоже на порт: ${value}`)
  return port
}

// defaultName — имя сервера в дашборде, если не задано: его адрес. Двоеточия IPv6 в имя не берутся.
export function defaultName(host) {
  return host.replace(/:/g, '-').slice(0, 64)
}

// Коды выхода команды установки, когда до install.sh дело не дошло. Пометка «airlok:» в выводе отличает
// их от тех же кодов из самого установщика.
const NO_CURL = 96
const NO_INSTALLER = 97
const AI_TOOLS = /^(claude|codex|gemini)(,(claude|codex|gemini))*$/
// Как в install.sh; третий профиль, «Свой», складывается из правил на самом сервере.
const PROFILE = /^(closed|confirm)$/
const AI_CONNECT = 'sudo /opt/airlok/recipes/ai-agent.sh connect'

// installCommand — что выполнить на сервере. Токена и номера попытки в ней нет: строку команды видно в ps всю
// установку, поэтому они приходят через stdin (installInput). Номер читается уже под sudo: передать переменную он
// разрешает не везде.
// Скрипт сначала скачивается в переменную: bash -c "$(curl …)" при сбое curl выполнил бы пустую
// строку и вернул 0, будто установка прошла.
export function installCommand(origin, { letsencrypt = false, email = '', keysOnly = false, root = true, ai = '', aiSudo = false, aiBypass = false, telemetry = true, strict = false, profile = '' } = {}) {
  if (!ORIGIN.test(origin)) throw new ServerError(`Странный адрес дашборда: ${origin}`)
  if (email && !EMAIL.test(email)) throw new ServerError(`Это не похоже на email: ${email}`)
  if (ai && !AI_TOOLS.test(ai)) throw new ServerError(`--ai — список через запятую: claude, codex, gemini. Здесь: ${ai}`)
  if ((aiSudo || aiBypass) && !ai) throw new ServerError('--ai-sudo и --ai-bypass работают только вместе с --ai')
  if (profile && !PROFILE.test(profile)) throw new ServerError(`--profile — closed (закрытый) или confirm (с подтверждением). Здесь: ${profile}`)
  if (profile && !strict) throw new ServerError('--profile работает только вместе с --strict')
  let run = `bash -c "${telemetry ? 'read -r AIRLOK_INSTALL_ID' : 'export AIRLOK_TELEMETRY=off'}; $s" install ${origin}`
  if (letsencrypt) run += email ? ` --letsencrypt ${email}` : ' --letsencrypt'
  if (ai) run += ` --ai ${ai}${aiSudo ? ' --ai-sudo' : ''}${aiBypass ? ' --ai-bypass' : ''}`
  if (strict) run += ` --strict${profile ? ` --profile ${profile}` : ''}`
  // Вход по ключу CLI подтверждает сам (confirmKeysOnly): установщику не нужно звать человека во второе окно.
  if (keysOnly) run = `env AIRLOK_SSH_CONFIRM=cli ${run} --ssh-keys-only`
  // sudo -n: спросить пароль sudo негде, stdin занят токеном. Скачивание идёт без sudo.
  if (!root) run = `sudo -n ${run}`
  return (
    `command -v curl >/dev/null 2>&1 || { echo 'airlok: на сервере нет curl' >&2; exit ${NO_CURL}; }; ` +
    `s=$(curl -fsSL ${INSTALL_URL}) && [ -n "$s" ] || { echo 'airlok: не скачался установщик ${INSTALL_URL}' >&2; exit ${NO_INSTALLER}; }; ` +
    run
  )
}

// installInput — stdin команды установки: номер попытки, если он нужен (пустая строка — его нет), и токен.
export const installInput = (token, { telemetry = true, installId = '' } = {}) => `${telemetry ? `${installId}\n` : ''}${token}\n`

// installFailure — ошибка, если до установщика дело не дошло; null — упал сам установщик, о причине он сообщает сам.
export function installFailure(code, output, { user, host }) {
  if (code === NO_CURL && /airlok: /.test(output)) {
    return new ServerError(`На ${host} нет curl, а без него установщик не скачать. Поставьте его (apt install curl) и запустите команду ещё раз.`, 'no_curl')
  }
  if (code === NO_INSTALLER && /airlok: /.test(output)) {
    return new ServerError(
      `Сервер ${host} не смог скачать установщик ${INSTALL_URL}: ничего не установлено. Проверьте на сервере DNS и исходящий доступ в интернет (curl -I ${INSTALL_URL}) и запустите команду ещё раз.`,
      'no_installer',
    )
  }
  if (user !== 'root' && code === 127 && /sudo: (command )?not found/.test(output)) {
    return new ServerError(`На ${host} нет sudo, а установщику нужны права root. Подключитесь как root: server connect root@${host}`, 'sudo_password')
  }
  // Последнее — sudo-rs из Ubuntu 26.04.
  if (user !== 'root' && /sudo: (a (terminal|password)|interactive authentication) is required/.test(output)) {
    return new ServerError(`У ${user} sudo спрашивает пароль. Подключитесь как root (server connect root@${host}) или разрешите ${user} sudo без пароля.`, 'sudo_password')
  }
  return null
}

// HUNG_UP — сервер закрыл соединение сразу, до ключей и пароля.
const HUNG_UP = /exchange_identification|Not allowed at this time/i

// sshFailure — почему ssh не пустил, по его сообщению: от этого зависит, что советовать человеку.
export function sshFailure(output) {
  if (/REMOTE HOST IDENTIFICATION HAS CHANGED|Host key verification failed/i.test(output)) return 'hostkey'
  // До сервера не дошли. Причину каждая система пишет по-своему, а «Permission denied» здесь — запрет файрвола.
  if (/connect to host \S+ port \d+:|Could not resolve/i.test(output)) return 'network'
  if (/Permission denied|Too many authentication failures|No more authentication methods/i.test(output)) return 'auth'
  if (/Connection refused|timed out|No route to host|Network is unreachable/i.test(output)) return 'network'
  if (HUNG_UP.test(output) || /Connection closed|Connection reset/i.test(output)) return 'closed'
  return 'other'
}

const missingProgram = (err, cmd) => (err.code === 'ENOENT' ? new ServerError(`Не найдена программа ${cmd}: установите OpenSSH-клиент.`) : err)

// system — внешние программы. run возвращает код, хвост вывода и сколько шла команда; с out ещё и печатает вывод по ходу.
export const system = {
  run(cmd, args, { input = '', out } = {}) {
    return new Promise((done, fail) => {
      let output = ''
      const started = Date.now()
      const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] })
      const collect = (chunk) => {
        output = (output + chunk.toString('utf8')).slice(-OUTPUT_TAIL)
        out?.(chunk)
      }
      child.stdout.on('data', collect)
      child.stderr.on('data', collect)
      child.on('error', (err) => fail(missingProgram(err, cmd)))
      child.on('close', (code) => done({ code: code ?? 1, output, ms: Date.now() - started }))
      // Сервер может закрыть соединение, не дочитав stdin: это не ошибка.
      child.stdin.on('error', () => {})
      child.stdin.end(input)
    })
  },
  // capture — весь вывод команды, отдельно от ошибок: в них пишет и сам ssh. Вывод длиннее limit байт, ошибки длиннее
  // errLimit или работа дольше timeout мс — команда остановлена, stopped называет причину: size или time.
  capture(cmd, args, { input = '', err, limit, errLimit = 1 << 20, timeout }) {
    return new Promise((done, fail) => {
      const chunks = []
      let size = 0
      let errSize = 0
      let errors = ''
      let stopped = ''
      const started = Date.now()
      const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] })
      const stop = (reason) => {
        stopped ||= reason
        child.kill()
      }
      const timer = setTimeout(stop, timeout, 'time')
      child.stdout.on('data', (chunk) => {
        size += chunk.length
        if (size <= limit) chunks.push(chunk)
        else stop('size')
      })
      child.stderr.on('data', (chunk) => {
        errSize += chunk.length
        if (errSize > errLimit) return stop('size')
        errors = (errors + chunk.toString('utf8')).slice(-OUTPUT_TAIL)
        err?.(chunk)
      })
      child.on('error', (e) => {
        clearTimeout(timer)
        fail(missingProgram(e, cmd))
      })
      child.on('close', (code) => {
        clearTimeout(timer)
        done({ code: code ?? 1, output: Buffer.concat(chunks).toString('utf8'), errors, stopped, ms: Date.now() - started })
      })
      child.stdin.on('error', () => {})
      child.stdin.end(input)
    })
  },
  // terminal — программа, с которой человек говорит сам: ввод идёт ей напрямую, вывод отдаётся в out по ходу. out вернула
  // true — программа отозвалась, дальше человек думает сколько угодно. Не отозвалась за timeout мс — остановлена.
  terminal(cmd, args, { out, err, timeout }) {
    return new Promise((done, fail) => {
      let errors = ''
      let stopped = ''
      const started = Date.now()
      const child = spawn(cmd, args, { stdio: ['inherit', 'pipe', 'pipe'] })
      const timer = setTimeout(() => {
        stopped = 'time'
        child.kill()
      }, timeout)
      child.stdout.on('data', (chunk) => {
        if (out(chunk)) clearTimeout(timer)
      })
      child.stderr.on('data', (chunk) => {
        errors = (errors + chunk.toString('utf8')).slice(-OUTPUT_TAIL)
        err?.(chunk)
      })
      child.on('error', (e) => {
        clearTimeout(timer)
        fail(missingProgram(e, cmd))
      })
      child.on('close', (code) => {
        clearTimeout(timer)
        done({ code: code ?? 1, errors, stopped, ms: Date.now() - started })
      })
    })
  },
  readFile: (path) => readFile(path, 'utf8'),
  sleep: (ms) => new Promise((ok) => setTimeout(ok, ms)),
  // onInterrupt — handler узнаёт о Ctrl+C, закрытом терминале и остановке; возвращает, как перестать слушать.
  onInterrupt(handler) {
    const signals = ['SIGINT', 'SIGTERM', 'SIGHUP']
    signals.forEach((s) => process.on(s, handler))
    return () => signals.forEach((s) => process.off(s, handler))
  },
  // exitBy завершает программу тем же сигналом: иначе npx и скрипт, который её запустил, не узнают о прерывании.
  exitBy(signal) {
    if (process.platform === 'win32') process.exit(1)
    try {
      process.kill(process.pid, signal)
    } catch {
      // В контейнере сигналы бывают запрещены.
      process.exit(1)
    }
  },
}

export function sshArgs(key, target, opts = {}) {
  // ControlPath: через уже открытое соединение человека вход «проходит», даже если ключа на сервере нет.
  const args = ['-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ServerAliveInterval=30', '-o', 'ControlPath=none']
  if (opts.batch !== false) args.push('-o', 'BatchMode=yes')
  if (opts.passwordFirst) args.push('-o', 'PreferredAuthentications=keyboard-interactive,password,publickey')
  // Без IdentitiesOnly ключи из ssh-agent исчерпали бы попытки входа раньше ключа Airlok.
  if (key) args.push('-i', key, '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none')
  if (opts.port) args.push('-p', String(opts.port))
  return [...args, '--', target.dest]
}

export async function serverCommand(api, origin, sub, rest, opts, io, home, sys = system) {
  if (sub === 'upgrade' || sub === 'reboot') return osCommand(api, origin, sub, rest, opts, io, sys)
  if (sub !== 'connect') throw new ServerError('server check|connect|menu|approvals [пользователь@]IP, server approve|deny [пользователь@]IP НОМЕР, server upgrade|reboot <имя> — см. npx @airlok/cli help')
  if (rest.length > 1) throw new ServerError('Подключается один сервер за раз: server connect root@IP')
  const target = parseTarget(rest[0])
  const port = parsePort(opts.port)
  const name = opts.name ?? defaultName(target.host)
  if (!SERVER_NAME.test(name)) throw new ServerError('Имя сервера: буквы, цифры, пробелы, точки и дефисы, до 64 символов.')
  const ai = opts.ai ?? ''
  const { telemetry } = opts
  const remote = installCommand(origin, {
    letsencrypt: Boolean(opts.letsencrypt || opts.email), email: opts.email ?? '', keysOnly: Boolean(opts['ssh-keys-only']), root: target.user === 'root',
    ai, aiSudo: Boolean(opts['ai-sudo']), aiBypass: Boolean(opts['ai-bypass']), telemetry,
    strict: Boolean(opts.strict), profile: opts.profile ?? '',
  })
  const echo = (chunk) => io.err(chunk.toString('utf8').replace(/\n$/, ''))

  const key = join(home, '.ssh', KEY_NAME)
  const { server, usedKey } = await withProgress(api, telemetry, sys, async (progress, sys) => {
    const usedKey = await ensureAccess(target, key, port, io, sys, echo)
    progress.done()
    const server = await registerServer(api, name, opts.name ? '' : target.host, progress.id())
    progress.use(server.installId)
    io.err(`\nСтавлю Airlok на ${target.host} — несколько минут: Docker, nginx, файрвол, агент.\n`)
    const install = await sys.run('ssh', [...sshArgs(usedKey, target, { port }), remote], { input: installInput(server.token, { telemetry, installId: progress.id() }), out: echo })
    if (install.code !== 0) {
      throw installFailure(install.code, install.output, target) ??
        new ServerError(`Установка не закончилась (код ${install.code}): причина — в выводе выше. Команду можно запустить ещё раз, она продолжит с того же места.`)
    }
    return { server, usedKey }
  })

  let keysOnly = false
  if (opts['ssh-keys-only']) keysOnly = await confirmKeysOnly(target, usedKey, port, io, sys)
  // В строгом режиме сервер принял бы это за просьбу дашборда о SSH-ключе и отказал бы или спросил человека.
  const device = opts.strict ? '' : await connectDevice(api, server, usedKey, home, io, sys)

  io.err('\nЖду, когда агент выйдет на связь…')
  const online = await waitOnline(api, server.id, sys)
  const access = `${usedKey ? ` -i ${/\s/.test(usedKey) ? `"${usedKey}"` : usedKey} -o IdentitiesOnly=yes` : ''}${port ? ` -p ${port}` : ''} ${target.dest}`
  const login = `ssh${access}`
  // Вход в Claude и вопросы первого запуска — только в терминале человека: ssh -t даёт его на сервере.
  const aiConnect = ai.split(',').includes('claude') ? `ssh -t${access} ${AI_CONNECT}` : ''
  if (online) io.err(`\n✓ Сервер ${server.name} подключён: ${origin}/servers`)
  else io.err(`\nУстановка прошла, но агент пока не на связи. Проверьте на сервере: journalctl -u airlok-agent -n 50`)
  io.err(`Зайти на сервер: ${login}`)
  if (keysOnly) io.err('Вход по паролю закрыт: на сервер пускает только по ключу.')
  if (device) io.err(`Доступ этого компьютера — устройство «${device}»: открыть другим или закрыть можно в ${origin}/devices`)
  if (aiConnect) io.err(`ИИ-агент готов. Войти в Claude и включить Remote Control (в своём терминале, не через ИИ-агента): ${aiConnect}`)
  if (opts.strict) {
    io.err('Сервер в строгом режиме. Правила меняют только на нём самом: sudo airlokctl policy. Разрешить репозиторий: sudo airlokctl repo allow владелец/имя')
  }
  const osUpdates = online ? await offerOSUpdates(api, server.id, server.name, opts, io, sys) : null
  if (opts.json) io.out(JSON.stringify({ status: online ? 'ok' : 'pending', server: server.name, server_id: server.id, host: target.host, ssh: login, password_login_closed: keysOnly, device, os_updates: osUpdates, ...(aiConnect ? { ai_connect: aiConnect } : {}) }))
  return online ? 0 : 1
}

export function plural(n, one, few, many) {
  const tens = n % 100
  const ones = n % 10
  if (tens >= 11 && tens <= 14) return many
  if (ones === 1) return one
  return ones >= 2 && ones <= 4 ? few : many
}

// osUpdatesText — сколько обновлений не поставлено, простыми словами; '' — ставить нечего.
export function osUpdatesText({ total, security }) {
  if (!total) return ''
  const updates = `${total} ${plural(total, 'обновление', 'обновления', 'обновлений')} системы`
  return `На сервере не ${plural(total, 'поставлено', 'поставлены', 'поставлено')} ${updates}${security ? `, из них исправлений безопасности: ${security}` : ''}.`
}

const askYes = async (io, question) => ['y', 'yes', 'д', 'да'].includes((await io.ask(question)).toLowerCase())

async function waitOSFacts(api, id, sys) {
  const deadline = Date.now() + OS_FACTS_WAIT_MS
  for (;;) {
    const facts = (await api.servers()).find((x) => x.id === id)?.facts
    if (facts?.os_updates) return facts
    if (Date.now() > deadline) return null
    await sys.sleep(3000)
  }
}

// offerOSUpdates — хостер часто отдаёт сервер без обновлений. В терминале спрашиваем и ставим; ИИ-агент
// и скрипт получают сводку и команду: решает человек. null — сведений нет, агент ещё не прислал их.
async function offerOSUpdates(api, id, name, opts, io, sys) {
  const facts = await waitOSFacts(api, id, sys)
  if (!facts) return null
  const updates = facts.os_updates
  const text = osUpdatesText(updates)
  if (!text && !updates.reboot_required) {
    io.err('✓ Обновления системы уже стоят.')
    return updates
  }
  if (text) io.err(`\n${text} Хостер обычно их не ставит, а через старые версии взламывают.`)
  if (facts.strict && facts.policy?.os_upgrade !== 'allow') {
    io.err(`${text ? 'Поставить их' : 'Чтобы обновления заработали, серверу нужна перезагрузка. Выполнить её'} можно на самом сервере: ${text ? 'sudo airlokctl update system' : 'sudo reboot'}`)
    return updates
  }
  if (!io.interactive || opts.json) {
    io.err(text ? `Поставить: npx @airlok/cli server upgrade ${name} — или кнопкой в «Серверах». Сайты продолжат работать.` : osRebootHint(name))
    return updates
  }
  if (text) {
    io.err('Сайты продолжат работать, займёт несколько минут. Сервер без вашего согласия не перезагрузится.')
    if (await askYes(io, 'Поставить сейчас? [y/N] ')) {
      const after = await runOSJob(api, id, 'upgrade', io, sys)
      if (after.job.status !== 'success') return after.updates ?? updates
      return (await offerReboot(api, id, name, after.updates, io, sys)) ?? updates
    }
    return updates
  }
  return (await offerReboot(api, id, name, updates, io, sys)) ?? updates
}

async function offerReboot(api, id, name, updates, io, sys) {
  if (!updates?.reboot_required) return updates
  io.err('\nЧтобы обновления заработали, серверу нужна перезагрузка: сайты будут недоступны 1–2 минуты и запустятся сами.')
  if (!(await askYes(io, 'Перезагрузить сейчас? [y/N] '))) {
    io.err(osRebootHint(name))
    return updates
  }
  return (await runOSJob(api, id, 'reboot', io, sys)).updates
}

const osRebootHint = (name) => `Перезагрузить, когда будет удобно: npx @airlok/cli server reboot ${name} — или кнопкой в «Серверах».`

function osJobError(err) {
  if (!(err instanceof ApiError)) return err
  switch (err.code) {
    case 'server_offline':
      return new ServerError('Сервер не на связи: команду сейчас некому выполнить.')
    case 'os_upgrade_pending':
      return new ServerError('На сервере уже идёт обновление или перезагрузка: дождитесь итога.')
    default:
      return err
  }
}

// runOSJob ставит команду агенту и ждёт итога: успех перезагрузки значит, что сервер вернулся.
async function runOSJob(api, id, action, io, sys) {
  const { id: jobId } = await api.startOSUpgrade(id, action).catch((err) => { throw osJobError(err) })
  io.err(action === 'reboot' ? 'Перезагружаю сервер…' : 'Ставлю обновления, это несколько минут…')
  const deadline = Date.now() + OS_JOB_WAIT_MS
  for (;;) {
    const s = (await api.servers()).find((x) => x.id === id)
    const job = s?.os_upgrade
    if (job?.id === jobId && (job.status === 'success' || job.status === 'failed')) {
      if (job.status === 'success') io.err(`✓ ${job.message || 'Готово.'}`)
      else io.err(`✗ Не получилось: ${job.message || 'подробности — в дашборде, в «Серверах».'}`)
      return { job, updates: s.facts?.os_updates ?? null }
    }
    if (Date.now() > deadline) throw new ServerError('Сервер долго не сообщает итог: посмотрите его в дашборде, в «Серверах».')
    await sys.sleep(3000)
  }
}

// osCommand — server upgrade и server reboot: поставить обновления или перезагрузить подключённый сервер.
async function osCommand(api, origin, action, rest, opts, io, sys) {
  if (rest.length !== 1) throw new ServerError(`Укажите сервер: npx @airlok/cli server ${action} <имя>`)
  const server = (await api.servers()).find((s) => s.name === rest[0])
  if (!server) throw new ServerError(`Сервера ${rest[0]} нет в дашборде: ${origin}/servers`)
  const { job, updates } = await runOSJob(api, server.id, action === 'reboot' ? 'reboot' : 'upgrade', io, sys)
  if (job.status === 'success' && updates?.reboot_required) io.err(`Чтобы обновления заработали, серверу нужна перезагрузка: сайты будут недоступны 1–2 минуты. ${osRebootHint(server.name)}`)
  if (opts.json) io.out(JSON.stringify({ status: job.status === 'success' ? 'ok' : 'failed', server: server.name, message: job.message, os_updates: updates }))
  return job.status === 'success' ? 0 : 1
}

// connectDevice заводит ключ этого компьютера устройством с доступом к новому серверу: тогда этот
// доступ виден в дашборде и закрывается там же. Сбой здесь подключению не мешает; '' — не завелось.
async function connectDevice(api, server, usedKey, home, io, sys) {
  let found
  try {
    found = usedKey ? { path: `${usedKey}.pub`, key: parsePublicKey(await sys.readFile(`${usedKey}.pub`)) } : await findPublicKey(home, sys)
    if (!found) return ''
    const { device } = await ensureDevice(api, found.key, deviceName(), [server.id], { autoName: true })
    return device.name
  } catch (err) {
    // Дашборд ещё без устройств.
    if (err instanceof ApiError && err.status === 404) return ''
    // --name этой команды — имя сервера, и второй раз её не запустить: сервер уже подключён.
    const why = err.takenName
      ? `устройство «${err.takenName}» уже есть. Назовите компьютер иначе: npx @airlok/cli device add --name <имя> --server "${server.name}" --key ${/\s/.test(found.path) ? `"${found.path}"` : found.path}`
      : err.message
    io.err(`Ключ этого компьютера не добавился в «Устройства»: ${why}`)
    return ''
  }
}

// ensureAccess добивается входа по ключу и возвращает, с каким ключом входить ('' — хватает ключей
// человека). Пароль от сервера спрашивает сам ssh в терминале: CLI и ИИ-агент его не видят.
async function ensureAccess(target, key, port, io, sys, echo) {
  const hasKey = Boolean(await stat(key).catch(() => null))
  let refused = ''
  // Ключ Airlok мог остаться от другого сервера, а на этот пускает собственный ключ человека.
  for (const used of hasKey ? [key, ''] : ['']) {
    const probe = await sys.run('ssh', [...sshArgs(used, target, { port }), 'true'])
    if (probe.code === 0) return used
    explainFailure(probe.output, target, port)
    refused = probe.output
  }

  if (!io.interactive) {
    throw new ServerError(
      `Сервер ${target.host} не пускает по ключу, а ввести пароль или фразу ключа здесь негде.\n` +
        `Пусть человек один раз выполнит эту же команду в своём терминале (Терминал на macOS, PowerShell на Windows): ` +
        `ssh спросит пароль от сервера или фразу ключа, дальше вход будет по ключу ${key}.`,
      'ssh_auth',
    )
  }
  if (!hasKey) {
    await mkdir(dirname(key), { recursive: true, mode: 0o700 })
    const gen = await sys.run('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', `airlok@${hostname()}`, '-f', key])
    if (gen.code !== 0) throw new ServerError(`Не удалось создать SSH-ключ ${key}: ${gen.output.trim()}`)
    io.err(`Создал SSH-ключ ${key}`)
  }
  const pub = (await sys.readFile(`${key}.pub`)).trim()
  io.err(`Кладу ключ на ${target.host}. ssh спросит пароль от сервера или фразу вашего ключа — это последний раз.`)
  // Ключ приходит через stdin; дубль в authorized_keys не добавляем.
  const add = 'read -r k; umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && { grep -qxF "$k" ~/.ssh/authorized_keys || printf "%s\\n" "$k" >> ~/.ssh/authorized_keys; }'
  // Сервер считает каждый предложенный ключ попыткой входа, а их обычно шесть. Если ключи из ssh-agent их исчерпали,
  // начинаем с пароля. Иначе порядок обычный: у кого ключ с фразой, тому пароль ни к чему.
  const passwordFirst = /Too many authentication failures/i.test(refused)
  const copy = await sys.run('ssh', [...sshArgs('', target, { port, batch: false, passwordFirst }), add], { input: `${pub}\n`, out: echo })
  if (copy.code !== 0) {
    // 255 — код самого ssh, остальные вернула команда на сервере.
    if (copy.code !== 255) throw new ServerError(`Не удалось положить ключ на сервер (код ${copy.code}).`)
    explainRefusal(copy, refused, target, port, key)
  }
  const check = await sys.run('ssh', [...sshArgs(key, target, { port }), 'true'])
  if (check.code !== 0) throw new ServerError(`Ключ добавлен, но сервер всё равно не пускает по нему: ${check.output.trim()}`)
  return key
}

// explainRefusal — почему не вышло войти и в терминале, где ssh мог спросить пароль. ms — сколько шла попытка, refused —
// ответ на вход по ключам до этого.
export function explainRefusal({ output, ms }, refused, target, port, key, known) {
  // Пароля сервер ждёт около двух минут, а ssh узнаёт об этом, только когда его ввели.
  if (sshFailure(output) === 'closed' && !HUNG_UP.test(output) && !(ms < PASSWORD_WAIT_MS)) {
    throw new ServerError('Сервер не дождался пароля и закрыл соединение. Найдите пароль — он в письме хостера о сервере или в панели управления — и запустите команду ещё раз.', 'ssh_auth')
  }
  explainFailure(output, target, port, known)
  throw new ServerError(refusal(`${refused}\n${output}`, target, key), 'ssh_auth')
}

// refusal — что делать, когда не подошло ничего. Способы входа сервер называет в отказе, а исчерпав попытки — молчит.
function refusal(output, target, key) {
  const password = 'Пароль присылает хостер в письме о сервере или показывает в панели управления.'
  const hoster = `добавьте серверу в панели хостера ${key ? `ключ из файла ${key}.pub` : 'открытый ключ этого компьютера'}`
  // Не ssh-add: агента может не быть, а в полном агенте до нового ключа попытки не дойдут.
  const ownKey =
    `Если вы входите на сервер своим ключом, допишите в файл ~/.ssh/config эти строки и запустите команду ещё раз:\n` +
    `Host ${target.host}\n  IdentityFile ПУТЬ_К_КЛЮЧУ\n  IdentitiesOnly yes`
  if (/Permission denied \([^)\n]*(password|keyboard-interactive)|please try again/i.test(output)) {
    const root = target.user === 'root' ? ` Если пароль точно верный, сервер не пускает root по паролю: ${hoster}.` : ''
    return `Пароль не подошёл. ${password}${root}\n${ownKey}`
  }
  if (!/Permission denied \(/i.test(output)) {
    return `Сервер ${target.host} не пустил: ни один ключ этого компьютера не подошёл. Если сервер пускает по паролю, проверьте его. ${password} Если только по ключу, ${hoster}.\n${ownKey}`
  }
  return `Сервер ${target.host} пускает только по ключу, а ключи этого компьютера не подошли. Если своего ключа к нему нет, ${hoster}.\n${ownKey}`
}

// explainFailure объясняет, почему ssh не дошёл до входа. Об отказе во входе решает вызвавший. saved — имя, под которым
// записан ключ сервера, если вызвавший его знает.
export function explainFailure(output, target, port, saved = '') {
  switch (sshFailure(output)) {
    case 'auth':
      return
    case 'hostkey': {
      // Имя, под которым ключ записан: порт и адрес бывают и в ~/.ssh/config.
      // В вывод ssh пишет и сам сервер, поэтому в совет попадает только то, что похоже на адрес.
      const known = saved || /Host key for ([\w:][\w.:-]*|\[[\w:][\w.:-]*\]:\d+) has changed/i.exec(output)?.[1] || (port && port !== 22 ? `[${target.host}]:${port}` : target.host)
      throw new ServerError(
        `Ключ сервера ${target.host} не совпадает с тем, что этот компьютер помнит. Если сервер переустанавливали, ` +
          `забудьте старый ключ: ssh-keygen -R ${known.startsWith('[') ? `"${known}"` : known}. Если нет — не подключайтесь, это может быть подмена.`,
        'ssh_hostkey',
      )
    }
    case 'network':
      throw new ServerError(
        `Не достучаться до ${target.host} по SSH: проверьте адрес${port ? ', порт' : ''} и что сервер включён.` +
          `${/Connection refused/i.test(output) ? ' Если перед этим не подошёл пароль, сервер мог закрыться от вас на время: подождите 10 минут и запустите команду ещё раз.' : ''}\n${output.trim()}`,
        'ssh_network',
      )
    case 'closed':
      throw new ServerError(
        `Сервер ${target.host} закрыл соединение, не дойдя до входа. Так бывает после нескольких неудачных попыток: подождите минуту ` +
          `и запустите команду ещё раз. Раньше не пробуйте: каждая попытка продлевает запрет. Не поможет — проверьте в панели хостера, что сервер включён.\n${output.trim()}`,
        'ssh_network',
      )
    default:
      throw new ServerError(`ssh не подключился к ${target.host}:\n${output.trim()}`)
  }
}

// registerServer заводит сервер в дашборде. Сервер, ни разу не выходивший на связь, — прошлая попытка:
// ему выпускается новый токен вместо второй записи. Без --name сервер ищется и по адресу: его могли
// переименовать, и вторая запись с новым токеном отключила бы прежнюю вместе с её приложениями.
// installId — номер попытки, которая идёт сейчас; в ответе дашборда он может быть уже другим.
async function registerServer(api, name, address, installId) {
  const servers = await api.servers()
  const byAddress = address ? servers.find((s) => s.public_ip === address) : undefined
  const existing = byAddress ?? servers.find((s) => s.name === name)
  if (existing?.last_seen_at) {
    const known = existing.name === name ? `Сервер ${name}` : `Сервер ${address} под именем ${existing.name}`
    throw new ServerError(`${known} уже подключён к Airlok. Подключить другой сервер с этим адресом — задайте имя: --name <имя>.`)
  }
  try {
    const created = existing ? await api.rotateServerToken(existing.id, installId) : await api.createServer(name, installId)
    return { id: created.server.id, name: created.server.name, token: created.agent_token, installId: created.install_id }
  } catch (err) {
    if (!(err instanceof ApiError)) throw err
    switch (err.code) {
      case 'name_taken':
        throw new ServerError(`Имя ${name} уже занято: задайте другое через --name.`)
      case 'server_limit':
        throw new ServerError('На вашем тарифе больше своих серверов не подключить: удалите лишний в дашборде, в «Серверах», или смените тариф.')
      case 'email_not_verified':
        throw new ServerError('Подтвердите почту, чтобы подключить сервер: ссылка — в письме от Airlok. Отправить его ещё раз можно в дашборде.')
      default:
        throw err
    }
  }
}

// confirmKeysOnly — проверка «войдите по ключу в новом окне», которую установщик просит у человека:
// новое соединение по ключу и есть эта проверка. Не подтвердить — пароль вернётся сам через 3 минуты.
async function confirmKeysOnly(target, key, port, io, sys) {
  const sudo = target.user === 'root' ? '' : 'sudo -n '
  const confirm = `if systemctl is-active --quiet airlok-ssh-rollback.timer; then ${sudo}/opt/airlok/recipes/server-base.sh confirm-ssh; fi; ${sudo}sshd -T 2>/dev/null | grep -qx 'passwordauthentication no'`
  const res = await sys.run('ssh', [...sshArgs(key, target, { port }), confirm])
  if (res.code === 0) {
    io.err('\n✓ Проверил вход по ключу в новом соединении и подтвердил: окно открывать не нужно.')
    return true
  }
  io.err('\nВход по паролю оставлен: подтвердить вход по ключу не получилось, настройки SSH откатятся сами.')
  return false
}

async function waitOnline(api, id, sys) {
  const deadline = Date.now() + ONLINE_WAIT_MS
  for (;;) {
    const s = (await api.servers()).find((x) => x.id === id)
    if (s?.last_seen_at) return true
    if (Date.now() > deadline) return false
    await sys.sleep(3000)
  }
}

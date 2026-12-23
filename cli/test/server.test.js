import assert from 'node:assert/strict'
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { main } from '../src/main.js'
import { defaultName, installCommand, installFailure, parseTarget, osUpdatesText, sshFailure } from '../src/server.js'

test('parseTarget', () => {
  assert.deepEqual(parseTarget('1.2.3.4'), { user: 'root', host: '1.2.3.4', dest: 'root@1.2.3.4' })
  assert.deepEqual(parseTarget('deploy@my.server.ru'), { user: 'deploy', host: 'my.server.ru', dest: 'deploy@my.server.ru' })
  assert.equal(parseTarget('root@[2a01::1]').host, '2a01::1')
  assert.throws(() => parseTarget(''), /Укажите сервер/)
  assert.throws(() => parseTarget('-oProxyCommand=evil'), /адрес сервера/)
  assert.throws(() => parseTarget('root@-p'), /адрес сервера/)
  assert.throws(() => parseTarget('ro ot@host'), /имя пользователя/)
  assert.throws(() => parseTarget('root@host;rm'), /адрес сервера/)
})

test('defaultName fits the dashboard name rules', () => {
  assert.equal(defaultName('1.2.3.4'), '1.2.3.4')
  assert.equal(defaultName('2a01::1'), '2a01--1')
})

const FETCH =
  `command -v curl >/dev/null 2>&1 || { echo 'airlok: на сервере нет curl' >&2; exit 96; }; ` +
  `s=$(curl -fsSL https://airlok.ru/install.sh) && [ -n "$s" ] || { echo 'airlok: не скачался установщик https://airlok.ru/install.sh' >&2; exit 97; }; `

test('installCommand never carries the token and checks what goes into the shell', () => {
  assert.equal(installCommand('https://app.airlok.ru'), `${FETCH}bash -c "$s" install https://app.airlok.ru`)
  assert.equal(
    installCommand('https://app.airlok.ru', { letsencrypt: true, email: 'a@b.ru', keysOnly: true, root: false }),
    `${FETCH}sudo -n env AIRLOK_SSH_CONFIRM=cli bash -c "$s" install https://app.airlok.ru --letsencrypt a@b.ru --ssh-keys-only`,
  )
  assert.equal(installCommand('https://app.airlok.ru', { root: false }), `${FETCH}sudo -n bash -c "$s" install https://app.airlok.ru`)
  assert.match(installCommand('http://localhost:8080', { letsencrypt: true }), /install http:\/\/localhost:8080 --letsencrypt$/)
  assert.throws(() => installCommand('https://x.ru/$(id)'), /адрес дашборда/)
  assert.throws(() => installCommand('https://x.ru', { email: 'a@b.ru;id' }), /email/)
})

test('installCommand passes the AI agent options and checks them', () => {
  assert.equal(
    installCommand('https://app.airlok.ru', { ai: 'claude,codex', aiSudo: true, aiBypass: true }),
    `${FETCH}bash -c "$s" install https://app.airlok.ru --ai claude,codex --ai-sudo --ai-bypass`,
  )
  assert.match(installCommand('https://app.airlok.ru', { ai: 'gemini' }), / --ai gemini$/)
  assert.throws(() => installCommand('https://x.ru', { ai: 'claude;id' }), /--ai/)
  assert.throws(() => installCommand('https://x.ru', { ai: 'cursor' }), /--ai/)
  assert.throws(() => installCommand('https://x.ru', { aiSudo: true }), /только вместе с --ai/)
})

test('installFailure tells a missing curl and a failed download from the installer itself', () => {
  assert.match(installFailure(96, 'airlok: на сервере нет curl', '1.2.3.4'), /нет curl.*apt install curl/)
  assert.match(installFailure(97, 'curl: (6) Could not resolve host: airlok.ru\nairlok: не скачался установщик', '1.2.3.4'), /не смог скачать установщик.*DNS/)
  assert.equal(installFailure(97, 'Ошибка: что-то в установщике', '1.2.3.4'), null, 'тот же код из install.sh — не про скачивание')
  assert.equal(installFailure(1, 'airlok: что-то', '1.2.3.4'), null)
})

test('sshFailure', () => {
  assert.equal(sshFailure('root@1.2.3.4: Permission denied (publickey,password).'), 'auth')
  assert.equal(sshFailure('ssh: connect to host 1.2.3.4 port 22: Connection timed out'), 'network')
  assert.equal(sshFailure('WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!'), 'hostkey')
  assert.equal(sshFailure('kex_exchange_identification: read: Connection reset by peer'), 'closed')
  assert.equal(sshFailure('Connection closed by 1.2.3.4 port 22'), 'closed')
  assert.equal(sshFailure('ssh: connect to host 1.2.3.4 port 22: Connection refused'), 'network')
  assert.equal(sshFailure('Received disconnect: Too many authentication failures\nConnection closed by 1.2.3.4'), 'auth')
  assert.equal(sshFailure('Bad owner or permissions on ~/.ssh/config'), 'other')
})

function captureIO({ tty = false } = {}) {
  const io = { interactive: tty, stdinIsTTY: tty, outLines: [], errLines: [], out: (s) => io.outLines.push(s), err: (s) => io.errLines.push(s) }
  return io
}

async function fakeDashboard(servers = [], { devices = true } = {}) {
  const state = { servers, created: [], rotated: [], devices: [], upgrades: [], osUpdates: null, afterUpgrade: { total: 0, security: 0, reboot_required: false } }
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : null
    const send = (code, data) => {
      res.writeHead(code, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(data))
    }
    const p = new URL(req.url, 'http://x').pathname
    if (p === '/api/cli/v1/token' && state.scopes) {
      const scope = state.scopes[req.headers.authorization]
      return scope ? send(200, { scope }) : send(401, { error: { code: 'unauthorized', message: 'x' } })
    }
    if (p === '/api/cli/v1/servers' && req.method === 'GET') return send(200, { servers: state.servers })
    if (p === '/api/cli/v1/servers' && req.method === 'POST') {
      state.createdWith = req.headers.authorization
      const s = { id: `id-${body.name}`, name: body.name, last_seen_at: null }
      state.servers.push(s)
      state.created.push(body.name)
      return send(201, { server: s, agent_token: 'airlok_srv_secret' })
    }
    if (devices && p === '/api/cli/v1/devices' && req.method === 'POST') {
      const d = { id: `d-${body.name}`, name: body.name, public_key: body.public_key, server_ids: body.server_ids }
      state.devices.push(d)
      return send(201, d)
    }
    const upgrade = /^\/api\/cli\/v1\/servers\/([^/]+)\/os-upgrade$/.exec(p)
    if (upgrade) {
      if (state.upgradeError) return send(409, { error: { code: state.upgradeError, message: 'x' } })
      const srv = state.servers.find((s) => s.id === upgrade[1])
      const jobId = `job-${state.upgrades.length}`
      state.upgrades.push(body.action)
      srv.os_upgrade = { id: jobId, action: body.action, status: state.upgradeStatus ?? 'success', message: state.upgradeMessage ?? 'Готово: поставлено обновлений: 3' }
      srv.facts = { os_updates: body.action === 'reboot' ? { total: 0, security: 0, reboot_required: false } : state.afterUpgrade }
      return send(202, { id: jobId })
    }
    const rotate = /^\/api\/cli\/v1\/servers\/([^/]+)\/token$/.exec(p)
    if (rotate) {
      state.rotated.push(rotate[1])
      return send(200, { server: state.servers.find((s) => s.id === rotate[1]), agent_token: 'airlok_srv_rotated' })
    }
    send(404, { error: { code: 'not_found', message: p } })
  })
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok))
  const url = `http://127.0.0.1:${server.address().port}`
  return { state, url, close: () => new Promise((ok) => server.close(ok)) }
}

// fakeSystem играет ssh: ответы по очереди на каждый вызов, а установщик «выводит агента на связь».
function fakeSystem(dash, replies) {
  const calls = []
  return {
    calls,
    async run(cmd, args, { input = '', out } = {}) {
      calls.push({ cmd, args, input })
      const reply = replies.shift() ?? { code: 0, output: '' }
      if (reply.online) {
        for (const s of dash.state.servers) {
          s.last_seen_at = '2026-10-28T10:00:00Z'
          s.facts = { os_updates: dash.state.osUpdates ?? { total: 0, security: 0, reboot_required: false } }
        }
      }
      if (out && reply.output) out(Buffer.from(reply.output))
      return { code: reply.code, output: reply.output ?? '' }
    },
    readFile: async () => 'ssh-ed25519 AAAA airlok@test\n',
    sleep: async () => {},
  }
}

async function home() {
  return mkdtemp(join(tmpdir(), 'airlok-home-'))
}

test('server connect with a working key installs without asking anything', async (t) => {
  const dash = await fakeDashboard()
  t.after(dash.close)
  const sys = fakeSystem(dash, [{ code: 0 }, { code: 0, output: 'Сервер готов.', online: true }])
  const io = captureIO()
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }
  const code = await main(['server', 'connect', 'root@1.2.3.4', '--letsencrypt', '--json'], io, env, sys)
  assert.equal(code, 0, io.errLines.join('\n'))
  assert.deepEqual(dash.state.created, ['1.2.3.4'])

  const [probe, install] = sys.calls
  assert.equal(probe.args.at(-1), 'true')
  assert.ok(probe.args.includes('BatchMode=yes'))
  assert.ok(!probe.args.includes('-i'), 'своего ключа Airlok ещё нет — пускают ключи человека')
  assert.equal(install.input, 'airlok_srv_secret\n', 'токен идёт через stdin')
  assert.ok(!install.args.join(' ').includes('airlok_srv_'), 'и не попадает в аргументы')
  assert.equal(install.args.at(-1), `${FETCH}bash -c "$s" install ${dash.url} --letsencrypt`)
  assert.deepEqual(install.args.slice(-3, -1), ['--', 'root@1.2.3.4'])

  const res = JSON.parse(io.outLines[0])
  assert.equal(res.status, 'ok')
  assert.equal(res.ssh, 'ssh root@1.2.3.4')
  assert.equal(res.device, dash.state.devices[0].name)
  assert.deepEqual(dash.state.devices.map((d) => [d.public_key, d.server_ids]), [['ssh-ed25519 AAAA', ['id-1.2.3.4']]],
    'ключ этого компьютера — устройство с доступом к новому серверу')
  assert.ok(!io.outLines.concat(io.errLines).join('\n').includes('airlok_srv_secret'))
})

test('server connect without a key refuses to ask for the password outside a terminal', async (t) => {
  const dash = await fakeDashboard()
  t.after(dash.close)
  const sys = fakeSystem(dash, [{ code: 255, output: 'root@1.2.3.4: Permission denied (publickey,password).' }])
  const io = captureIO()
  const code = await main(['server', 'connect', '1.2.3.4'], io, { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }, sys)
  assert.equal(code, 1)
  assert.match(io.errLines.join('\n'), /пароль или фразу ключа здесь негде.*в своём терминале/s)
  assert.equal(sys.calls.length, 1)
  assert.deepEqual(dash.state.created, [], 'сервер в дашборде не заводится раньше времени')
})

test('server connect in a terminal makes a key, puts it on the server and confirms keys-only login', async (t) => {
  const dash = await fakeDashboard()
  t.after(dash.close)
  const dir = await home()
  const sys = fakeSystem(dash, [
    { code: 255, output: 'Permission denied (publickey,password).' },
    { code: 0 }, // ssh-keygen
    { code: 0 }, // ключ на сервер, пароль спросил ssh
    { code: 0 }, // проверка входа по ключу
    { code: 0, output: 'ВАЖНО: вход по паролю выключен.' },
    { code: 0, online: true }, // confirm-ssh
  ])
  const io = captureIO({ tty: true })
  const code = await main(['server', 'connect', 'root@1.2.3.4', '--name', 'prod', '--ssh-keys-only'], io, { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: dir }, sys)
  assert.equal(code, 0, io.errLines.join('\n'))
  const key = join(dir, '.ssh', 'airlok_ed25519')
  assert.deepEqual(sys.calls.map((c) => c.cmd), ['ssh', 'ssh-keygen', 'ssh', 'ssh', 'ssh', 'ssh'])
  assert.equal(sys.calls[1].args.at(-1), key)
  assert.equal(sys.calls[2].input, 'ssh-ed25519 AAAA airlok@test\n')
  assert.ok(!sys.calls[2].args.includes('BatchMode=yes'), 'здесь ssh спрашивает пароль')
  assert.ok(!sys.calls[2].args.some((a) => a.startsWith('PreferredAuthentications')), 'у кого ключ с фразой, у того пароль не спрашиваем')
  assert.ok(['IdentitiesOnly=yes', 'IdentityAgent=none'].every((o) => sys.calls[3].args.includes(o)), 'проверяем именно ключ Airlok')
  assert.ok(sys.calls.filter((c) => c.cmd === 'ssh').every((c) => c.args.includes('ControlPath=none')), 'и новым соединением')
  assert.ok(sys.calls[4].args.includes(key))
  assert.match(sys.calls[4].args.at(-1), /; env AIRLOK_SSH_CONFIRM=cli bash .* --ssh-keys-only$/)
  assert.match(sys.calls[5].args.at(-1), /confirm-ssh/)
  assert.deepEqual(dash.state.created, ['prod'])
  assert.match(io.errLines.join('\n'), /Вход по паролю закрыт/)
  assert.ok(io.errLines.includes(`Зайти на сервер: ssh -i ${key} -o IdentitiesOnly=yes root@1.2.3.4`), 'команда работает и с полным ssh-agent')
  assert.match(io.errLines.join('\n'), /устройство «.+»/)
})

test('server connect says why ssh did not let in', async (t) => {
  const cases = [
    [['Permission denied (publickey,password).', 'Permission denied, please try again.\nPermission denied (publickey,password).'], /Пароль не подошёл.*сервер не пускает root по паролю.*airlok_ed25519\.pub.*Host 1\.2\.3\.4\n {2}IdentityFile ПУТЬ_К_КЛЮЧУ\n {2}IdentitiesOnly yes/s],
    [['Too many authentication failures', 'Permission denied, please try again.\nToo many authentication failures'], /Пароль не подошёл/],
    [['Too many authentication failures', 'Too many authentication failures'], /ни один ключ этого компьютера не подошёл.*Если только по ключу, добавьте серверу в панели хостера ключ.*IdentityFile/s],
    [['Permission denied (publickey).', 'Permission denied (publickey).'], /пускает только по ключу.*airlok_ed25519\.pub.*IdentityFile/s],
    [['connect to host 1.2.3.4 port 22: Connection refused'], /проверьте адрес и что сервер включён\. Если перед этим не подошёл пароль.*подождите 10 минут/],
    [['Permission denied (publickey,password).', 'kex_exchange_identification: Connection closed by remote host'], /подождите минуту/],
    [['Connection closed by 1.2.3.4 port 22'], /подождите минуту/],
  ]
  for (const [[probe, copy], want] of cases) {
    const dash = await fakeDashboard()
    t.after(dash.close)
    const sys = fakeSystem(dash, [{ code: 255, output: probe }, { code: 0 }, { code: 255, output: copy }])
    const io = captureIO({ tty: true })
    assert.equal(await main(['server', 'connect', '1.2.3.4'], io, { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }, sys), 1)
    assert.match(io.errLines.join('\n'), want)
    assert.deepEqual(dash.state.created, [])
    const agentFull = probe.startsWith('Too many')
    assert.equal(Boolean(sys.calls[2]?.args.includes('PreferredAuthentications=keyboard-interactive,password,publickey')), agentFull,
      'пароль раньше ключей — только когда ключи из ssh-agent исчерпали попытки входа')
  }
})

test('server connect works with a dashboard that has no devices yet', async (t) => {
  const dash = await fakeDashboard([], { devices: false })
  t.after(dash.close)
  const sys = fakeSystem(dash, [{ code: 0 }, { code: 0, online: true }])
  const io = captureIO()
  assert.equal(await main(['server', 'connect', '1.2.3.4', '--json'], io, { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }, sys), 0)
  assert.equal(JSON.parse(io.outLines[0]).device, '')
  assert.doesNotMatch(io.errLines.join('\n'), /не добавился/)
})

test('server connect falls back to the user keys when the Airlok key is from another server', async (t) => {
  const dash = await fakeDashboard()
  t.after(dash.close)
  const dir = await home()
  await mkdir(join(dir, '.ssh'))
  await writeFile(join(dir, '.ssh', 'airlok_ed25519'), 'key')
  const sys = fakeSystem(dash, [
    { code: 255, output: 'Permission denied (publickey).' },
    { code: 0 },
    { code: 0, online: true },
  ])
  const io = captureIO()
  assert.equal(await main(['server', 'connect', '1.2.3.4'], io, { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: dir }, sys), 0, io.errLines.join('\n'))
  const key = join(dir, '.ssh', 'airlok_ed25519')
  assert.deepEqual(sys.calls.slice(0, 3).map((c) => c.args.includes(key)), [true, false, false])
})

test('server connect retries reuse a server that never came online', async (t) => {
  const dash = await fakeDashboard([{ id: 'old', name: '1.2.3.4', last_seen_at: null }])
  t.after(dash.close)
  const dir = await home()
  await mkdir(join(dir, '.ssh'))
  await writeFile(join(dir, '.ssh', 'airlok_ed25519'), 'key')
  const sys = fakeSystem(dash, [{ code: 0 }, { code: 0, online: true }])
  const io = captureIO()
  assert.equal(await main(['server', 'connect', '1.2.3.4'], io, { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: dir }, sys), 0, io.errLines.join('\n'))
  assert.deepEqual(dash.state.rotated, ['old'])
  assert.deepEqual(dash.state.created, [])
  assert.equal(sys.calls[1].input, 'airlok_srv_rotated\n')
  assert.ok(sys.calls[0].args.includes(join(dir, '.ssh', 'airlok_ed25519')), 'свой ключ Airlok уже есть — входим с ним')

  dash.state.servers[0].last_seen_at = '2026-10-28T10:00:00Z'
  const again = captureIO()
  assert.equal(await main(['server', 'connect', '1.2.3.4'], again, { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: dir }, fakeSystem(dash, [{ code: 0 }])), 1)
  assert.match(again.errLines.join('\n'), /уже подключён.*--name/s)
})

test('server connect finds a renamed server by its address', async (t) => {
  const dash = await fakeDashboard([{ id: 's1', name: 'Основной', public_ip: '1.2.3.4', last_seen_at: '2026-10-28T10:00:00Z' }])
  t.after(dash.close)
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }
  const io = captureIO()
  const sys = fakeSystem(dash, [{ code: 0 }])
  assert.equal(await main(['server', 'connect', 'root@1.2.3.4'], io, env, sys), 1)
  assert.match(io.errLines.join('\n'), /1\.2\.3\.4 под именем Основной уже подключён.*--name/s)
  assert.deepEqual(dash.state.created, [])
  assert.deepEqual(dash.state.rotated, [])
  assert.equal(sys.calls.length, 1, 'до установки дело не доходит')
})

test('server connect --name still adds a separate server at the same address', async (t) => {
  const dash = await fakeDashboard([{ id: 's1', name: 'Основной', public_ip: '1.2.3.4', last_seen_at: '2026-10-28T10:00:00Z' }])
  t.after(dash.close)
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }
  const io = captureIO()
  const code = await main(['server', 'connect', 'root@1.2.3.4', '--name', 'second', '--json'], io, env, fakeSystem(dash, [{ code: 0 }, { code: 0, online: true }]))
  assert.equal(code, 0, io.errLines.join('\n'))
  assert.deepEqual(dash.state.created, ['second'])
  assert.equal(JSON.parse(io.outLines[0]).server, 'second')
})

test('server connect --name retries reuse a server that never came online', async (t) => {
  const dash = await fakeDashboard([{ id: 'old', name: 'second', last_seen_at: null }])
  t.after(dash.close)
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }
  const io = captureIO()
  const code = await main(['server', 'connect', 'root@1.2.3.4', '--name', 'second'], io, env, fakeSystem(dash, [{ code: 0 }, { code: 0, online: true }]))
  assert.equal(code, 0, io.errLines.join('\n'))
  assert.deepEqual(dash.state.rotated, ['old'])
  assert.deepEqual(dash.state.created, [])
})

test('server connect explains a failed install and a changed host key', async (t) => {
  const dash = await fakeDashboard()
  t.after(dash.close)
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }
  const failed = captureIO()
  assert.equal(await main(['server', 'connect', '1.2.3.4'], failed, env, fakeSystem(dash, [{ code: 0 }, { code: 1, output: 'Ошибка: Airlok ставится на Ubuntu' }])), 1)
  assert.match(failed.errLines.join('\n'), /Ошибка: Airlok ставится на Ubuntu[\s\S]*Установка не закончилась/)

  const changed = captureIO()
  assert.equal(await main(['server', 'connect', '5.6.7.8'], changed, env, fakeSystem(dash, [{ code: 255, output: 'Host key verification failed.' }])), 1)
  assert.match(changed.errLines.join('\n'), /ssh-keygen -R 5\.6\.7\.8\./)
  const port = captureIO()
  assert.equal(await main(['server', 'connect', '5.6.7.8', '--port', '2201'], port, env, fakeSystem(dash, [{ code: 255, output: 'Host key verification failed.' }])), 1)
  assert.match(port.errLines.join('\n'), /ssh-keygen -R "\[5\.6\.7\.8\]:2201"\./)
  const alias = captureIO()
  const said = 'Host key for [5.6.7.8]:2222 has changed and you have requested strict checking.\nHost key verification failed.'
  assert.equal(await main(['server', 'connect', 'myvps'], alias, env, fakeSystem(dash, [{ code: 255, output: said }])), 1)
  assert.match(alias.errLines.join('\n'), /ssh-keygen -R "\[5\.6\.7\.8\]:2222"\./, 'адрес и порт из ~/.ssh/config')
})

test('server connect stops at once when the server cannot fetch the installer', async (t) => {
  const dash = await fakeDashboard()
  t.after(dash.close)
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }
  const cases = [
    [97, 'curl: (6) Could not resolve host: airlok.ru\nairlok: не скачался установщик https://airlok.ru/install.sh', /не смог скачать установщик https:\/\/airlok\.ru\/install\.sh/],
    [96, 'airlok: на сервере нет curl', /нет curl.*apt install curl/],
  ]
  for (const [code, output, reason] of cases) {
    const io = captureIO()
    const sys = fakeSystem(dash, [{ code: 0 }, { code, output }])
    assert.equal(await main(['server', 'connect', 'root@1.2.3.4', '--ssh-keys-only', '--json'], io, env, sys), 1)
    const err = io.errLines.join('\n')
    assert.match(err, reason)
    assert.doesNotMatch(err, /Установка прошла|Жду, когда агент|Установка не закончилась/)
    assert.equal(sys.calls.length, 2, 'без проверки входа по ключу и ожидания агента')
    const res = JSON.parse(io.outLines[0])
    assert.equal(res.status, 'error')
    assert.match(res.message, reason)
  }
})

async function connectWith(t, { osUpdates, answers = [], tty = false, args = [], ...state }) {
  const dash = await fakeDashboard()
  t.after(dash.close)
  Object.assign(dash.state, { osUpdates }, state)
  const io = captureIO({ tty })
  const asked = []
  io.ask = async (q) => {
    asked.push(q)
    return answers.shift() ?? ''
  }
  const sys = fakeSystem(dash, [{ code: 0 }, { code: 0, output: 'Сервер готов.', online: true }])
  const code = await main(['server', 'connect', 'root@1.2.3.4', ...args], io, { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }, sys)
  return { dash, io, asked, code, err: io.errLines.join('\n') }
}

test('osUpdatesText counts in plain words', () => {
  assert.equal(osUpdatesText({ total: 0, security: 0 }), '')
  assert.match(osUpdatesText({ total: 1, security: 0 }), /не поставлено 1 обновление системы\.$/)
  assert.match(osUpdatesText({ total: 3, security: 2 }), /не поставлены 3 обновления системы, из них исправлений безопасности: 2\.$/)
  assert.match(osUpdatesText({ total: 12, security: 0 }), /не поставлено 12 обновлений/)
  assert.match(osUpdatesText({ total: 84, security: 0 }), /не поставлены 84 обновления/)
})

test('server connect offers updates in a terminal and installs only after yes', async (t) => {
  const { dash, asked, err, code } = await connectWith(t, { tty: true, answers: ['y'], osUpdates: { total: 3, security: 1, reboot_required: false } })
  assert.equal(code, 0, err)
  assert.deepEqual(dash.state.upgrades, ['upgrade'])
  assert.equal(asked.length, 1, 'перезагрузка не нужна — о ней не спрашиваем')
  assert.match(err, /не поставлены 3 обновления системы, из них исправлений безопасности: 1/)
  assert.match(err, /✓ Готово: поставлено обновлений: 3/)
})

test('server connect in a terminal leaves updates alone when the answer is not yes', async (t) => {
  for (const answer of ['', 'n', 'нет']) {
    const { dash, code } = await connectWith(t, { tty: true, answers: [answer], osUpdates: { total: 3, security: 1, reboot_required: false } })
    assert.equal(code, 0)
    assert.deepEqual(dash.state.upgrades, [], `ответ «${answer}»`)
  }
})

test('server connect asks about the reboot separately and never reboots by itself', async (t) => {
  const needsReboot = { total: 0, security: 0, reboot_required: true }
  const declined = await connectWith(t, { tty: true, answers: ['y', 'n'], osUpdates: { total: 3, security: 0, reboot_required: false }, afterUpgrade: needsReboot })
  assert.deepEqual(declined.dash.state.upgrades, ['upgrade'])
  assert.match(declined.err, /server reboot 1\.2\.3\.4/)

  const agreed = await connectWith(t, { tty: true, answers: ['y', 'да'], osUpdates: { total: 3, security: 0, reboot_required: false }, afterUpgrade: needsReboot })
  assert.deepEqual(agreed.dash.state.upgrades, ['upgrade', 'reboot'])

  const onlyReboot = await connectWith(t, { tty: true, answers: ['y'], osUpdates: needsReboot })
  assert.deepEqual(onlyReboot.dash.state.upgrades, ['reboot'])
})

test('server connect does not offer the reboot after a failed upgrade', async (t) => {
  const { dash, asked, err, code } = await connectWith(t, {
    tty: true, answers: ['y'], osUpdates: { total: 3, security: 0, reboot_required: false }, upgradeStatus: 'failed', upgradeMessage: 'на диске кончилось место',
    afterUpgrade: { total: 3, security: 0, reboot_required: true },
  })
  assert.equal(code, 0, 'сам сервер подключён')
  assert.equal(asked.length, 1)
  assert.deepEqual(dash.state.upgrades, ['upgrade'])
  assert.match(err, /✗ Не получилось: на диске кончилось место/)
})

test('server connect without a terminal only reports updates', async (t) => {
  const { dash, io, asked, err } = await connectWith(t, { args: ['--json'], osUpdates: { total: 3, security: 1, reboot_required: true } })
  assert.deepEqual(asked, [])
  assert.deepEqual(dash.state.upgrades, [])
  assert.match(err, /server upgrade 1\.2\.3\.4/)
  assert.deepEqual(JSON.parse(io.outLines[0]).os_updates, { total: 3, security: 1, reboot_required: true })
})

test('server connect with nothing to install says so and asks nothing', async (t) => {
  const { asked, err } = await connectWith(t, { tty: true, osUpdates: { total: 0, security: 0, reboot_required: false } })
  assert.deepEqual(asked, [])
  assert.match(err, /Обновления системы уже стоят/)
})

test('server upgrade reports the result and that a reboot is needed', async (t) => {
  const dash = await fakeDashboard([{ id: 's1', name: 'prod', last_seen_at: '2026-10-28T10:00:00Z' }])
  t.after(dash.close)
  dash.state.afterUpgrade = { total: 0, security: 0, reboot_required: true }
  const io = captureIO()
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }
  assert.equal(await main(['server', 'upgrade', 'prod', '--json'], io, env, fakeSystem(dash, [])), 0, io.errLines.join('\n'))
  assert.deepEqual(dash.state.upgrades, ['upgrade'])
  assert.equal(JSON.parse(io.outLines[0]).status, 'ok')
  assert.match(io.errLines.join('\n'), /server reboot prod/)

  dash.state.upgradeStatus = 'failed'
  assert.equal(await main(['server', 'reboot', 'prod'], captureIO(), env, fakeSystem(dash, [])), 1)
  assert.deepEqual(dash.state.upgrades, ['upgrade', 'reboot'])
})

test('server upgrade explains a busy or offline server and an unknown name', async (t) => {
  const dash = await fakeDashboard([{ id: 's1', name: 'prod', last_seen_at: null }])
  t.after(dash.close)
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 't', HOME: await home() }
  const run = async (name) => {
    const io = captureIO()
    assert.equal(await main(['server', 'upgrade', name], io, env, fakeSystem(dash, [])), 1)
    return io.errLines.join('\n')
  }
  dash.state.upgradeError = 'server_offline'
  assert.match(await run('prod'), /не на связи/)
  dash.state.upgradeError = 'os_upgrade_pending'
  assert.match(await run('prod'), /уже идёт/)
  assert.match(await run('nope'), /Сервера nope нет/)
})

async function savedLogin(url, token) {
  const dir = await home()
  await mkdir(join(dir, 'airlok'), { recursive: true })
  if (token) await writeFile(join(dir, 'airlok', 'config.json'), JSON.stringify({ url, token, login: 'dmitry' }))
  return dir
}

test('server connect takes the saved CLI login over a dashboard token in AIRLOK_TOKEN', async (t) => {
  const dash = await fakeDashboard()
  t.after(dash.close)
  dash.state.scopes = { 'Bearer airlok_pat_ai': 'mcp', 'Bearer airlok_pat_login': 'cli' }
  const sys = fakeSystem(dash, [{ code: 0 }, { code: 0, output: 'Сервер готов.', online: true }])
  const io = captureIO()
  const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 'airlok_pat_ai', HOME: await home(), XDG_CONFIG_HOME: await savedLogin(dash.url, 'airlok_pat_login') }
  assert.equal(await main(['server', 'connect', '1.2.3.4'], io, env, sys), 0, io.errLines.join('\n'))
  assert.equal(dash.state.createdWith, 'Bearer airlok_pat_login')
  assert.match(io.errLines.join('\n'), /беру вход dmitry/)
})

test('server connect stops before ssh when only a dashboard token is there', async (t) => {
  const dash = await fakeDashboard()
  t.after(dash.close)
  dash.state.scopes = { 'Bearer airlok_pat_ai': 'mcp', 'Bearer airlok_pat_old': undefined }
  for (const saved of ['', 'airlok_pat_old']) {
    const sys = fakeSystem(dash, [])
    const io = captureIO()
    const env = { AIRLOK_URL: dash.url, AIRLOK_TOKEN: 'airlok_pat_ai', HOME: await home(), XDG_CONFIG_HOME: await savedLogin(dash.url, saved) }
    assert.equal(await main(['server', 'connect', '1.2.3.4'], io, env, sys), 1)
    assert.deepEqual(sys.calls, [], 'ключ на сервер не кладётся')
    assert.match(io.errLines.join('\n'), /npx @airlok\/cli login/)
  }
  assert.deepEqual(dash.state.created, [])
})

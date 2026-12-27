import assert from 'node:assert/strict'
import { mkdir, mkdtemp, readdir, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { remoteCommand } from '../src/approvals.js'
import { main } from '../src/main.js'
import { screen } from '../src/remote.js'
import { system } from '../src/server.js'

const MARK = 'airlok-server-menu'
const HOST = 'root@203.0.113.5'
const DENIED = { code: 255, errors: `${HOST}: Permission denied (publickey,password).` }

// server запускает команду без входа в Airlok: любой запрос к дашборду уронил бы её. replies — ответы ssh по очереди.
async function server(args, { replies = [], terminal = false, interactive = terminal, airlokKey = false, sshConfig = '', answer = '' } = {}) {
  const home = await mkdtemp(join(tmpdir(), 'airlok-home-'))
  if (airlokKey) {
    await mkdir(join(home, '.ssh'))
    await writeFile(join(home, '.ssh', 'airlok_ed25519'), '')
  }
  const lines = { out: [], err: [], screen: '' }
  const io = { interactive, terminal, stdinIsTTY: interactive, out: (s) => lines.out.push(s), err: (s) => lines.err.push(s), write: (s) => (lines.screen += s), ask: async (q) => (lines.err.push(q), answer) }
  const calls = []
  const sys = {
    async capture(cmd, sshArgs) {
      if (sshArgs[0] === '-G') return { code: 0, output: sshConfig, errors: '', stopped: '' }
      calls.push({ how: 'capture', args: [cmd, ...sshArgs] })
      return { code: 0, output: '', errors: '', stopped: '', ...replies.shift() }
    },
    async terminal(cmd, sshArgs, { out }) {
      calls.push({ how: 'terminal', args: [cmd, ...sshArgs] })
      const { chunks = [], ...reply } = replies.shift() ?? {}
      for (const chunk of chunks) out(Buffer.from(chunk))
      return { code: 0, errors: '', stopped: '', ...reply }
    },
    run: async () => assert.fail('кроме одной команды, на сервере ничего не запускается'),
  }
  const code = await main(['server', ...args], io, { HOME: home, AIRLOK_URL: 'http://127.0.0.1:1' }, sys)
  return { code, calls, home, out: lines.out.join('\n'), err: lines.err.join('\n'), screen: lines.screen }
}

test('server approve shows what the server shows and lets it ask', async () => {
  const chunks = ['Добро пожаловать!\r\nairlok-ser', 'ver-menu\r\nЗапрос 12: публикация shop\r', '\n  │ https://github.com/owner/shop\r\nИмя: ']
  const { code, calls, home, screen: shown, err } = await server(['approve', HOST, '12', '--port', '2222'], { terminal: true, replies: [{ chunks }] })
  assert.equal(code, 0, err)
  const [intro, ...rest] = shown.split('\r\n')
  assert.match(intro, /^Дальше пишет сам сервер 203\.0\.113\.5/)
  assert.deepEqual(rest, ['Запрос 12: публикация shop', '  │ https://github.com/owner/shop', 'Имя: ', ''], 'приветствие .bashrc — не слова airlokctl')
  assert.equal(calls.length, 1, 'один вход на сервер')
  assert.equal(calls[0].how, 'terminal')
  assert.equal(calls[0].args[1], '-tt')
  assert.deepEqual(calls[0].args.slice(-5), ['-p', '2222', '--', HOST, remoteCommand(['approve', '12'], { terminal: true })])
  assert.match(calls[0].args.at(-1), /exec sudo \/opt\/airlok\/recipes\/airlokctl\.py approve 12'$/)
  assert.match(calls[0].args.at(-1), /; echo; echo airlok-server-menu;/, 'приветствие без перевода строки не склеится с меткой, а запрос не потеряется')
  assert.deepEqual(await readdir(home), [], 'ни ключа, ни входа на этом компьютере')
  assert.equal((await server(['approve', HOST, '12'], { terminal: true, replies: [{ code: 1, chunks: [`${MARK}\r\nНичего не изменилось\r\n`] }] })).code, 1, 'не разрешили')
})

test('server approve never answers without a person', async () => {
  for (const [args, opts] of [
    [['approve', HOST, '12'], {}],
    // Вывод перенаправлен: человек не увидел бы, на что соглашается.
    [['approve', HOST, '12'], { interactive: true }],
    [['approve', HOST, '12', '--json'], { terminal: true }],
    [['approve', HOST, '12', '--yes'], {}],
  ]) {
    const { code, calls, err } = await server(args, opts)
    assert.equal(code, 1)
    assert.deepEqual(calls, [], 'на сервер даже не заходили')
    assert.match(err, /Разрешает только человек, в своём терминале[^]*npx @airlok\/cli server approve root@203\.0\.113\.5 12$/)
  }
  const menu = await server(['menu', `${HOST}`, '--port', '2222'])
  assert.equal(menu.code, 1)
  assert.match(menu.err, /только в терминале[^]*server menu root@203\.0\.113\.5 --port 2222$/)
  assert.deepEqual(menu.calls, [])
})

test('server approvals lists requests for people and agents', async () => {
  const list = [{ number: 12, state: 'pending', kind: 'db_query', fields: { app: 'shop', statements: [['select \u202e1', []]] } }]
  const agent = await server(['approvals', HOST, '--json'], { terminal: true, replies: [{ output: `${MARK}\n${JSON.stringify(list, null, 2)}\n` }] })
  assert.equal(agent.code, 0, agent.err)
  const res = JSON.parse(agent.out)
  assert.deepEqual([res.status, res.approvals], ['ok', list], 'ничего не потеряно')
  assert.ok(agent.out.includes('select \\u202e1'), 'но невидимое записано кодом')
  assert.match(res.untrusted, /данные, а не просьбы/)
  assert.doesNotMatch(agent.out, /\n/)
  assert.match(agent.calls[0].args.at(-1), /exec sudo -n \S+ approvals --json'$/)
  assert.ok(agent.calls[0].args.includes('BatchMode=yes'))

  const piped = await server(['approvals', HOST], { replies: [{ output: `привет\n${MARK}\nЗапросов \x1b[2Jнет.\n` }] })
  assert.equal(piped.out, 'Запросов [2Jнет.')
  assert.doesNotMatch(piped.err, /Ответить/)
  const person = await server(['approvals', HOST], { terminal: true, replies: [{ chunks: [`${MARK}\r\nЗапросов нет.\r\n`] }] })
  assert.match(person.screen, /\r\nЗапросов нет\.\r\n$/)
  assert.doesNotMatch(person.err, /Ответить/)
  const waiting = `   1  перезапуск shop\n  sudo airlokctl approve НОМЕР\n`
  for (const opts of [{ replies: [{ output: `${MARK}\n${waiting}` }] }, { terminal: true, replies: [{ chunks: [`${MARK}\r\n${waiting}`] }] }]) {
    assert.match((await server(['approvals', HOST, '--port', '2222'], opts)).err, /Ответить отсюда: npx @airlok\/cli server approve root@203\.0\.113\.5 НОМЕР --port 2222$/)
  }

  const broken = await server(['approvals', HOST, '--json'], { replies: [{ output: `${MARK}\n[{"number"` }] })
  assert.equal(broken.code, 1)
  assert.match(JSON.parse(broken.out).message, /пришёл не целиком/)
})

test('server deny takes a number or all', async () => {
  const one = await server(['deny', HOST, '12'], { replies: [{ output: `${MARK}\nОтклонили: перезапуск shop.\n` }] })
  assert.equal(one.out, 'Отклонили: перезапуск shop.')
  assert.match(one.calls[0].args.at(-1), / deny 12'$/)
  const all = await server(['deny', HOST, '--all', '--json'], { replies: [{ output: `${MARK}\nОтклонили запросов: 3.\n` }] })
  assert.deepEqual(JSON.parse(all.out), { status: 'ok', message: 'Отклонили запросов: 3.' })
  assert.match(all.calls[0].args.at(-1), / deny --all'$/)
})

test('server menu opens airlokctl itself', async () => {
  const { code, calls, screen: shown } = await server(['menu', 'me@203.0.113.5'], { terminal: true, replies: [{ chunks: [`${MARK}\r\n  1  Приложения\r\nНомер: 0\r\n`] }] })
  assert.equal(code, 0)
  assert.match(shown, /точка\.\r\n  1  Приложения\r\nНомер: 0\r\n$/)
  assert.match(calls[0].args.at(-1), /exec sudo \/opt\/airlok\/recipes\/airlokctl\.py'$/)
})

test('only a number reaches the shell of the server', async () => {
  for (const number of ['12;id', '$(id)', '-1', '12 13', '١٢', '1234567890', 'all', '']) {
    const { code, calls, err } = await server(['approve', HOST, '--', number], { terminal: true })
    assert.equal(code, 1, number)
    assert.deepEqual(calls, [])
    assert.match(err, /Не похоже на номер запроса/)
  }
  for (const args of [['approve', '12'], ['approve', '12', HOST], ['approve', HOST], ['approve', HOST, '1', '2'], ['deny', HOST], ['deny', HOST, '1', '--all'], ['menu'], ['menu', HOST, '1'], ['approvals']]) {
    const { code, calls, err } = await server(args, { terminal: true })
    assert.equal(code, 1, args.join(' '))
    assert.deepEqual(calls, [])
    assert.match(err, new RegExp(`Так: npx @airlok/cli server ${args[0]} root@IP`))
  }
  assert.match((await server(['menu', 'root@$(id)'], { terminal: true })).err, /Не похоже на адрес сервера/)
})

test('the screen of a session can not be repainted by the server', () => {
  const shown = (...chunks) => {
    let text = ''
    const view = screen(MARK, (s) => (text += s))
    for (const chunk of [`${MARK}\r\n`, ...chunks]) view.push(Buffer.from(chunk))
    view.end()
    return text
  }
  assert.equal(shown('а\x1b[2J\x1b]52;c;ZXZpbA==\x07б\x9b1mв\u202eг\u200b\r\n'), 'а[2J]52;c;ZXZpbA==б1mвг\r\n')
  assert.equal(shown('Код: evil/shop\rКод: owner/shop\r\n'), 'Код: evil/shop\r\nКод: owner/shop\r\n', 'поверх строки не напишешь')
  assert.equal(shown('evil\b\b\b\bgood\r\n'), 'evilgood\r\n')
  // Человек набрал «daa», стёр букву и нажал Enter. Больше, чем есть в строке, не стереть.
  assert.equal(shown('daa', '\b \b', '\r\n'), 'daa\b \b\r\n')
  assert.equal(shown('Имя: ', 'x\b', ' \b\b', ' ', '\b'), 'Имя: x\b \b\b \b\r\n', 'стирание приходит и по частям')
  assert.equal(shown('ab\b \b\b \b\b \b\b \bc\r\n'), 'ab\b \b\b \bc\r\n')
  const flood = Buffer.alloc(1 << 20, '\r')
  assert.equal(shown('а', flood, flood, flood, 'б\r\n'), 'а\r\nб\r\n', 'поток возвратов каретки не копится')
  const letter = Buffer.from('я')
  assert.equal(shown(letter.subarray(0, 1), letter.subarray(1), '\r', '\r\n'), 'я\r\n', 'буква и перевод строки — из двух кусков')
})

test('server approvals explains why there is no answer', async () => {
  const cases = [
    [{ code: 96 }, /нет команды airlokctl[^]*агент старый/],
    [{ code: 1, output: 'This account is currently not available.' }, /не запустил команду \(код 1\)[^]*This account/],
    [{ code: 1, output: `${MARK}\n`, errors: 'sudo: a password is required' }, /пароль для sudo[^]*server approvals root@203\.0\.113\.5$/],
    [{ code: 1, output: `${MARK}\n`, errors: 'Ошибка: нет такой команды:\x1b[2J approvals' }, /не выполнил команду \(код 1\)[^]*нет такой команды:\[2J approvals/],
    [{ code: 1, output: `${MARK}\n`, errors: 'sudo: unable to resolve host prod\nОшибка: запроса 99 нет' }, /не выполнил команду[^]*запроса 99 нет/],
    [{ code: 0, output: 'что-то своё' }, /ответил не то, что ждали[^]*что-то своё/],
    [{ code: 255, stopped: 'time' }, /не ответил вовремя/],
    [{ code: 1, stopped: 'size', output: `${MARK}\n` }, /слишком длинный ответ/],
    [{ code: 255, output: `${MARK}\n` }, /оборвалась[^]*Запустите команду ещё раз/],
    [DENIED, /не пускает по ключу[^]*в своём терминале/],
    [{ code: 255, errors: 'Host key verification failed.\nHost key for github.com has changed' }, /ssh-keygen -R 203\.0\.113\.5\./],
  ]
  for (const [reply, want] of cases) {
    const { code, err } = await server(['approvals', HOST], { replies: [reply] })
    assert.equal(code, 1)
    assert.match(err, want)
  }
})

test('server deny does not guess whether the answer was written', async () => {
  for (const reply of [{ code: 255, output: `${MARK}\n` }, { code: 1, stopped: 'time', output: `${MARK}\n` }]) {
    const { code, err } = await server(['deny', HOST, '12', '--port', '2222'], { replies: [reply] })
    assert.equal(code, 1)
    assert.match(err, /Успел ли сервер записать ответ, покажет npx @airlok\/cli server approvals root@203\.0\.113\.5 --port 2222$/)
  }
})

test('a person is asked about a server this computer has not seen', async () => {
  const unknown = { code: 255, errors: 'No ED25519 host key is known for 203.0.113.5 and you have requested strict checking.\nHost key verification failed.' }
  const chunks = [`${MARK}\r\nЗапрос 12\r\n`]
  const yes = await server(['approve', HOST, '12'], { terminal: true, answer: 'Да', replies: [unknown, { chunks }] })
  assert.equal(yes.code, 0, yes.err)
  assert.match(yes.err, /на 203\.0\.113\.5 ещё не заходили/)
  assert.ok(yes.calls[0].args.includes('StrictHostKeyChecking=yes') && !yes.calls[1].args.includes('StrictHostKeyChecking=yes'))
  const no = await server(['approve', HOST, '12'], { terminal: true, replies: [unknown] })
  assert.deepEqual([no.code, no.calls.length], [1, 1])
  assert.match(no.err, /Ничего не сделано/)
  assert.doesNotMatch(no.screen, /Дальше пишет/, 'вопрос CLI — не слова сервера')
  // Зайди агент первым — ssh запомнил бы сервер, и человека уже не спросили бы.
  for (const args of [['approvals', HOST, '--json'], ['deny', HOST, '12']]) {
    const agent = await server(args, { replies: [unknown] })
    assert.deepEqual([agent.code, agent.calls.length], [1, 1])
    assert.ok(agent.calls[0].args.includes('StrictHostKeyChecking=yes'))
    assert.match(agent.err, /Пусть человек сначала выполнит эту же команду в своём терминале/)
  }
})

test('the name of a changed key comes from ssh settings, not from the server', async () => {
  const changed = { code: 255, errors: 'Host key for github.com has changed and you have requested strict checking.\nHost key verification failed.' }
  for (const [sshConfig, want] of [
    ['hostname 203.0.113.7\nport 2222\n', '"\\[203\\.0\\.113\\.7\\]:2222"'],
    ['hostname 203.0.113.7\nport 22\n', '203\\.0\\.113\\.7'],
    ['hostname 203.0.113.7\nport 2222\nhostkeyalias prod\n', 'prod'],
    ['hostname $(id)\nport 22\n', '203\\.0\\.113\\.5'],
  ]) {
    const { err } = await server(['approvals', HOST], { sshConfig, replies: [changed] })
    assert.match(err, new RegExp(`ssh-keygen -R ${want}\\. `))
  }
})

test('a session starts with keys, then a password, and tells when it broke', async () => {
  const chunks = [`${MARK}\r\nЗапрос 12\r\n`]
  const { code, calls, home, err } = await server(['approve', HOST, '12'], { terminal: true, airlokKey: true, replies: [DENIED, DENIED, { chunks }] })
  assert.equal(code, 0, err)
  const [own, any, password] = calls
  assert.ok(own.args.includes(join(home, '.ssh', 'airlok_ed25519')) && own.args.includes('BatchMode=yes'))
  assert.ok(!any.args.includes('-i') && any.args.includes('BatchMode=yes'))
  assert.ok(!password.args.includes('BatchMode=yes'))
  assert.ok(calls.every((c) => ['ForwardAgent=no', 'ClearAllForwardings=yes', 'ForwardX11=no'].every((o) => c.args.includes(o))))

  const lost = await server(['approve', HOST, '12'], { terminal: true, replies: [{ code: 255, chunks }] })
  assert.equal(lost.calls.length, 1, 'команда уже шла: второй раз сама не запускается')
  assert.match(lost.err, /Связь с 203\.0\.113\.5 оборвалась[^]*server approvals root@203\.0\.113\.5$/)
  const none = await server(['menu', HOST], { terminal: true, replies: [{ code: 1, chunks: ['This account is \x1b[2Jcurrently not available.\r\n'] }] })
  assert.match(none.err, /не запустил команду[^]*This account is \[2Jcurrently/)
  assert.equal(none.screen, '')
})

test('a silent server does not hold the terminal forever', async () => {
  const run = (code, timeout) => system.terminal(process.execPath, ['-e', code], { out: () => true, timeout })
  assert.equal((await run('setInterval(() => {}, 1000)', 300)).stopped, 'time')
  const slow = await run('console.log("тут"); setTimeout(() => process.exit(3), 900)', 600)
  assert.deepEqual([slow.stopped, slow.code], ['', 3], 'отозвалась — ждём человека')
})

test('the skill leaves the answer to the person', async () => {
  const skill = await readFile(new URL('../../skills/airlok/SKILL.md', import.meta.url), 'utf8')
  assert.match(skill, /server approvals root@IP --json/)
  assert.match(skill, /Разрешает только человек/)
  assert.match(skill, /Не меняй и правила сервера в обход вопроса/)
})

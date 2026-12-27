// Общее для команд, которые заходят на сервер обычным SSH человека: вход и показ того, что ответил сервер.
// Сервер может быть взломан, поэтому его вывод идёт на экран только через clean или screen.

import { stat } from 'node:fs/promises'
import { join } from 'node:path'

import { explainFailure, explainRefusal, KEY_NAME, ServerError, sshArgs, sshFailure } from './server.js'

// LogLevel: приветствие сервера до входа и «ключ добавлен в known_hosts» сошли бы за причину отказа.
// Остальное — чтобы ~/.ssh/config не открыл взломанному серверу ключи из ssh-agent, порты и экран этого компьютера.
const SSH_OPTIONS = ['-o', 'LogLevel=ERROR', '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o', 'ForwardX11=no']

const INVISIBLE = /(?![\t\n])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu

// clean — вывод сервера без управляющих и невидимых символов: ими чужой сервер переписал бы экран или спрятал текст.
export const clean = (text) => text.replace(INVISIBLE, '')

// safeJSON — JSON одной строкой, где такие символы записаны кодом: на экран они не попадут, но видно, что они были.
export const safeJSON = (value) =>
  JSON.stringify(value).replace(INVISIBLE, (c) => Array.from({ length: c.length }, (_, i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, '0')}`).join(''))

// screen — то же для программы с вопросами: её вывод приходит кусками и попадает в терминал, где ssh уже включил
// посимвольный режим. До строки mark ничего не показывается: там пишет .bashrc сервера, оно остаётся в before. intro —
// строка самого CLI перед первой строкой сервера.
export function screen(mark, write, intro = '') {
  const start = new RegExp(`(?:^|\\n)${mark}\\r*\\n`)
  const decoder = new TextDecoder()
  let before = ''
  let entered = false
  let rest = ''
  // Сколько знаков сервер вывел в текущей строке: стирать можно только их.
  let column = 0
  const show = (text) => {
    const shown = text.replace(/\r*\n|\r+|\x08 \x08|\x08 ?$|\x08|[^\r\n\x08]+/gu, (part, at) => {
      // Перевод строки и стирание могли прийти не целиком: ждём продолжения.
      if (/^(\r+|\x08 ?)$/.test(part) && at + part.length === text.length) {
        rest = part[0] === '\r' ? '\r' : part
        return ''
      }
      // Возврат каретки без перевода строки позволил бы написать поверх уже показанного.
      if (/^[\r\n]/.test(part)) {
        column = 0
        return '\r\n'
      }
      // Тройкой «назад, пробел, назад» терминал сервера стирает букву, когда человек нажал Backspace.
      if (part[0] === '\b') {
        if (part.length === 1 || !column) return ''
        column -= 1
        return part
      }
      const visible = clean(part)
      column += [...visible].length
      return visible
    })
    if (shown) write(shown)
  }
  return {
    // push возвращает, дошла ли программа до mark.
    push(chunk) {
      let text = rest + decoder.decode(chunk, { stream: true })
      rest = ''
      if (!entered) {
        before = (before + text).slice(-(64 << 10))
        const m = start.exec(before)
        if (!m) return false
        text = before.slice(m.index + m[0].length)
        entered = true
        if (intro) write(`${intro}\r\n`)
      }
      show(text)
      return true
    },
    // end — программа закончилась: следующая строка CLI начинается с новой строки экрана.
    end() {
      if (column) write('\r\n')
      column = 0
    },
    get entered() {
      return entered
    },
    get before() {
      return before
    },
  }
}

// savedName — имя, под которым ssh хранит ключ сервера: адрес, порт и имя бывают и в ~/.ssh/config. Из вывода ssh его брать
// нельзя: туда пишет и сам сервер. '' — не узнали.
async function savedName(sys, target, port) {
  const { code, output } = await sys.capture('ssh', ['-G', ...sshArgs('', target, { port })], { limit: 1 << 20, timeout: 10_000 })
  if (code !== 0) return ''
  const conf = Object.fromEntries(output.split('\n').map((line) => [line.split(' ', 1)[0], line.slice(line.indexOf(' ') + 1).trim()]))
  const host = conf.hostkeyalias || conf.hostname || ''
  if (!/^[\w:][\w.:-]*$/.test(host)) return ''
  return conf.hostkeyalias || !/^\d+$/.test(conf.port) || conf.port === '22' ? host : `[${host}]:${conf.port}`
}

// signIn — сначала ключи, без вопросов; пароль — последним и только в терминале человека. Каждая попытка сразу выполняет
// команду: лишний вход сервер мог бы посчитать за подбор. run запускает ssh с этими аргументами и возвращает
// { code, errors, stopped, entered, ms }; entered — команда на сервере уже началась, и 255 — не отказ во входе.
// askNew — на сервер, куда с этого компьютера ещё не заходили, пускать только с согласия человека: адрес мог подсунуть кто
// угодно. Без терминала — отказ: иначе ssh запомнил бы сервер, и потом человека уже никто не спросил бы.
export async function signIn(run, { target, port, io, home, sys, askNew = false }) {
  let strict = askNew ? ['-o', 'StrictHostKeyChecking=yes'] : []
  const attempt = async (args, err) => {
    let result = await run([...SSH_OPTIONS, ...strict, ...args], err)
    if (strict.length && failed(result) && /No \S+ host key is known for/i.test(result.errors)) {
      const unseen = `С этого компьютера на ${target.host} ещё не заходили.`
      if (!io.interactive) throw new ServerError(`${unseen} Пусть человек сначала выполнит эту же команду в своём терминале и подтвердит, что сервер его.`, 'ssh_hostkey')
      io.err(`${unseen} Сверьте адрес с тем, что дал хостер: по чужому адресу пароль спросит чужой сервер.`)
      if (!/^(да|д|yes|y)$/i.test(await io.ask('Это ваш сервер? да или нет: '))) throw new ServerError('Ничего не сделано.')
      strict = []
      result = await run([...SSH_OPTIONS, ...args], err)
    }
    return { ...result, errors: clean(result.errors) }
  }
  const failed = (r) => r.code === 255 && !r.entered && !r.stopped
  const known = async (r) => (sshFailure(r.errors) === 'hostkey' ? (await savedName(sys, target, port)) || (port && port !== 22 ? `[${target.host}]:${port}` : target.host) : '')
  const key = join(home, '.ssh', KEY_NAME)
  const hasKey = Boolean(await stat(key).catch(() => null))
  let refused = ''
  for (const used of hasKey ? [key, ''] : ['']) {
    const result = await attempt(sshArgs(used, target, { port }))
    if (!failed(result)) return result
    explainFailure(result.errors, target, port, await known(result))
    refused = result.errors
  }
  if (!io.interactive) {
    throw new ServerError(
      `Сервер ${target.host} не пускает по ключу, а ввести пароль или фразу ключа здесь негде.\n` +
        'Пусть человек выполнит эту же команду в своём терминале (Терминал на macOS, PowerShell на Windows): ssh спросит пароль от сервера или фразу ключа. ' +
        'Ключ на сервер эта команда не кладёт.',
      'ssh_auth',
    )
  }
  // Фразу ключа ssh спрашивает на этом компьютере. Поддельный сервер мог бы попросить её сам, поэтому не «сервер спросит».
  io.err('Дальше ssh спросит пароль от сервера или фразу вашего ключа.')
  const passwordFirst = /Too many authentication failures/i.test(refused)
  const result = await attempt(sshArgs('', target, { port, batch: false, passwordFirst }), (chunk) => io.err(clean(chunk.toString('utf8')).replace(/\n$/, '')))
  if (failed(result)) explainRefusal({ output: result.errors, ms: result.ms }, refused, target, port, hasKey ? key : '', await known(result))
  return result
}

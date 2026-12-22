// Ход подключения сервера для дашборда, пока за него не взялся установщик: вошли ли по SSH и почему встали. Уходят
// номер попытки, шаг, код причины и время — без текста ошибок, адреса, имени компьютера и пользователя. Контракт —
// docs/agent-api.md бэкенда, POST /install/v1/events.

const TIMEOUT_MS = 3000
const INSTALL_ID = /^[A-Z2-7]{26}$/

// telemetryOn — как у установщика: выключает любое значение, кроме on.
export const telemetryOn = (env) => (env.AIRLOK_TELEMETRY || 'on') === 'on'

// startProgress заводит попытку. Подключению она не мешает: дашборд старый или не ответил — номера и событий нет.
async function startProgress(api, enabled) {
  const run = Math.floor(Date.now() / 1000)
  let id = ''
  let deadline = Infinity
  let queue = Promise.resolve()

  const use = (next) => {
    if (enabled && INSTALL_ID.test(next)) id = next
  }
  // События уходят по одному: «вошли», отставшее от сбоя, его бы сняло.
  const send = (status, extra) => {
    if (!id) return
    const event = { install_id: id, run, step: 'ssh', status, ...extra }
    queue = queue.then(() => {
      const ms = Math.min(TIMEOUT_MS, deadline - Date.now())
      return ms > 0 ? api.installEvent(event, AbortSignal.timeout(ms)) : undefined
    }).catch(() => {})
  }
  const took = () => ({ duration_sec: Math.max(0, Math.floor(Date.now() / 1000) - run) })

  if (enabled) use(await api.beginInstall(AbortSignal.timeout(TIMEOUT_MS)).catch(() => ''))
  return {
    // id — номер для установщика на сервере; пусто — сообщать нечем.
    id: () => id,
    // use — дальше события идут по номеру, который дашборд вернул вместе с сервером: прежний мог перестать действовать.
    use,
    started: () => send('started'),
    done: () => send('done', took()),
    // failed ждёт, пока событие уйдёт: после него программа завершается.
    failed(reason = 'unknown') {
      deadline = Date.now() + TIMEOUT_MS
      send('failed', { reason, ...took() })
      return queue
    },
  }
}

// withProgress выполняет work и сообщает дашборду, если подключение не удалось или его прервали. Код причины — в
// reasonCode ошибки.
export async function withProgress(api, enabled, sys, work) {
  const progress = await startProgress(api, enabled)
  let interrupted = false
  const forget = sys.onInterrupt(async (signal) => {
    // npx пересылает Ctrl+C ещё раз: второй сигнал не должен оборвать отправку.
    if (interrupted) return
    interrupted = true
    await progress.failed('interrupted')
    forget()
    sys.exitBy(signal)
  })
  // Тот же сигнал обрывает и ssh. Это не сбой: ошибку о нём не печатаем и новых команд не запускаем.
  const run = async (...args) => {
    const res = interrupted ? null : await sys.run(...args)
    return interrupted ? new Promise(() => {}) : res
  }
  progress.started()
  try {
    return await work(progress, { ...sys, run })
  } catch (err) {
    await progress.failed(err.reasonCode)
    throw err
  } finally {
    forget()
  }
}

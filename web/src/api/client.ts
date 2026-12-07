// Único sitio que llama a fetch. Cada petición lleva la cabecera X-GoSniffer
// (sin ella el servidor la rechaza: así otra web abierta en el navegador no
// puede lanzar capturas) y, si el servidor escucha en la red, la clave.
import type { StreamMessage } from '@/types'

const TOKEN_KEY = 'gosniffer.token'

/** Guarda la clave de la URL (#token=…) y la quita de la barra de direcciones. */
export function takeTokenFromHash() {
  const m = location.hash.match(/(?:^#|&)token=([0-9a-zA-Z_-]+)/)
  if (!m) return
  sessionStorage.setItem(TOKEN_KEY, m[1])
  history.replaceState(null, '', location.pathname + location.search + '#/')
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

function headers(extra: Record<string, string> = {}): Record<string, string> {
  const h: Record<string, string> = { 'X-GoSniffer': '1', ...extra }
  const token = sessionStorage.getItem(TOKEN_KEY)
  if (token) h.Authorization = `Bearer ${token}`
  return h
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, {
      method,
      headers: headers(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError('goSniffer no responde: ¿se cerró la consola donde corre «ui»?', 0)
  }
  if (res.status === 204) return null as T
  const text = await res.text()
  let data: unknown = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    /* texto plano */
  }
  if (!res.ok) {
    const msg = (data as { error?: string } | null)?.error || text || `HTTP ${res.status}`
    throw new ApiError(msg, res.status)
  }
  return data as T
}

export const api = {
  get: <T>(p: string) => request<T>('GET', p),
  post: <T>(p: string, body: unknown = {}) => request<T>('POST', p, body),
  put: <T>(p: string, body: unknown) => request<T>('PUT', p, body),
  del: <T>(p: string) => request<T>('DELETE', p),
}

/**
 * Lee la salida de una ejecución (JSON Lines) desde la línea `from`. Si la
 * conexión se pierde antes del final, se reconecta desde donde iba.
 * Devuelve la función que corta la lectura.
 */
export function streamRun(
  id: string,
  from: number,
  onMessage: (m: StreamMessage) => void,
  onError?: (e: ApiError) => void,
): () => void {
  const ctl = new AbortController()
  let next = from
  let ended = false

  async function once() {
    const res = await fetch(`/api/runs/${id}/stream?from=${next}`, { headers: headers(), signal: ctl.signal })
    if (!res.ok) {
      const t = await res.text()
      let msg = t
      try {
        msg = JSON.parse(t).error
      } catch {
        /* */
      }
      throw new ApiError(msg || `HTTP ${res.status}`, res.status)
    }
    const reader = res.body!.getReader()
    const dec = new TextDecoder()
    let buf = ''
    for (;;) {
      const { value, done } = await reader.read()
      if (done) break
      buf += dec.decode(value, { stream: true })
      let i
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i)
        buf = buf.slice(i + 1)
        if (!line) continue
        const msg = JSON.parse(line) as StreamMessage
        if (msg.lines) next += (msg.skipped || 0) + msg.lines.length
        if (msg.end) ended = true
        onMessage(msg)
      }
    }
  }

  void (async () => {
    let wait = 500
    while (!ended && !ctl.signal.aborted) {
      try {
        await once()
        wait = 500
      } catch (e) {
        if (ctl.signal.aborted) return
        if (e instanceof ApiError && e.status === 404) {
          onError?.(e)
          return
        }
        await new Promise((r) => setTimeout(r, wait))
        wait = Math.min(wait * 2, 5000)
      }
    }
  })()
  return () => ctl.abort()
}

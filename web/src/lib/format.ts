// Formatos de fecha, duración y tamaño para la interfaz (hora local del
// equipo que captura: es la misma que usan los ficheros y los registros).

export const timeFmt = new Intl.DateTimeFormat('es-CO', { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })
export const dateTimeFmt = new Intl.DateTimeFormat('es-CO', { dateStyle: 'short', timeStyle: 'medium', hourCycle: 'h23' })

export function clock(iso: string | undefined): string {
  return iso ? timeFmt.format(new Date(iso)) : ''
}

export function duration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000))
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const ss = s % 60
  if (h) return `${h} h ${String(m).padStart(2, '0')} min`
  if (m) return `${m} min ${String(ss).padStart(2, '0')} s`
  return `${ss} s`
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`
  const u = ['KB', 'MB', 'GB', 'TB']
  let i = -1
  do {
    n /= 1024
    i++
  } while (n >= 1024 && i < u.length - 1)
  return `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`
}

export function count(n: number): string {
  return n.toLocaleString('es-CO')
}

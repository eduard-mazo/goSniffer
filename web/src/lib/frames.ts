// Agrupa la salida de un comando en registros: una trama compacta con sus
// líneas de valores, un bloque detallado entre reglas «====», el resumen
// final o una línea de estado (stderr). Así buscar o filtrar avisos muestra
// tramas enteras y no líneas sueltas. Sin DOM: lib/console.ts lo dibuja.
import type { Line } from '@/types'

export const HEAVY = /^={20,}$/
export const LIGHT = /^-{20,}$/
export const HEAD = /^(\d\d:\d\d:\d\d\.\d{3}) (#\d+\s*) (\S+)(\s+)(.*)$/
export const WARN = '⚠'

export type RecordKind = 'frame' | 'block' | 'summary' | 'status' | 'error' | 'gap' | 'text'

export interface OutRecord {
  kind: RecordKind
  lines: string[]
  warn: boolean
  lower: string
  /** Nodo dibujado (lo gestiona lib/console.ts). */
  el?: HTMLElement | null
}

export const isFrame = (r: OutRecord) => r.kind === 'frame' || r.kind === 'block'

export class FrameParser {
  records: OutRecord[] = []
  frames = 0
  /** Tramas vistas desde el principio, también las que ya salieron (para el ritmo). */
  seen = 0
  warnings = 0
  /** Registros que salieron por el límite. */
  dropped = 0
  /** Registros nuevos o con líneas nuevas que falta dibujar. */
  dirty = new Set<OutRecord>()
  private cur: OutRecord | null = null
  private afterRule = false

  maxRecords: number

  constructor(maxRecords = 5000) {
    this.maxRecords = maxRecords
  }

  private open(kind: RecordKind): OutRecord {
    const r: OutRecord = { kind, lines: [], warn: false, lower: '' }
    this.records.push(r)
    if (isFrame(r)) {
      this.frames++
      this.seen++
    }
    this.cur = kind === 'status' || kind === 'error' || kind === 'gap' ? null : r
    return r
  }

  private add(r: OutRecord, text: string) {
    r.lines.push(text)
    r.lower += (r.lower ? '\n' : '') + text.toLowerCase()
    if (!r.warn && text.includes(WARN)) {
      r.warn = true
      this.warnings++
    }
    this.dirty.add(r)
  }

  /** Añade un lote del flujo del servidor; devuelve los registros que salieron. */
  push(lines: Line[], skipped = 0): OutRecord[] {
    if (skipped) {
      this.add(this.open('gap'), `Se perdieron ${skipped.toLocaleString('es-CO')} líneas antiguas: el servidor guarda las 20 000 últimas de cada ejecución.`)
    }
    for (const { e, t } of lines) {
      if (e) {
        if (t.trim()) this.add(this.open(/^Error:/.test(t) ? 'error' : 'status'), t)
        continue
      }
      if (HEAVY.test(t)) {
        this.cur = null
        this.afterRule = true
        continue
      }
      if (!t.trim()) continue
      if (HEAD.test(t)) {
        this.afterRule = false
        this.add(this.open('frame'), t)
        continue
      }
      if (this.afterRule) {
        this.afterRule = false
        this.add(this.open(t.startsWith('Frame:') ? 'block' : 'summary'), t)
        continue
      }
      this.add(this.cur ?? this.open('text'), t)
    }
    return this.trim()
  }

  private trim(): OutRecord[] {
    const over = this.records.length - this.maxRecords
    if (over <= 0) return []
    const gone = this.records.splice(0, over)
    for (const r of gone) {
      this.dirty.delete(r)
      if (isFrame(r)) this.frames--
      if (r.warn) this.warnings--
    }
    this.dropped += over
    return gone
  }

  /** Si un registro pasa la búsqueda (en minúsculas) y el filtro de avisos. */
  static matches(r: OutRecord, query: string, warnOnly: boolean): boolean {
    if (r.kind === 'error' || r.kind === 'gap') return true
    if (warnOnly && !r.warn) return false
    return !query || r.lower.includes(query)
  }

  /** Texto plano de lo que hay en memoria, para descargarlo. */
  text(): string {
    const out: string[] = []
    for (const r of this.records) {
      if (r.kind === 'block' || r.kind === 'summary') out.push('='.repeat(60))
      out.push(...r.lines)
    }
    return out.join('\n') + '\n'
  }
}

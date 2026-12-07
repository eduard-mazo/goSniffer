// Dibuja la salida de lib/frames.ts. Se hace a mano y no con Vue: una
// captura larga son decenas de miles de líneas, y hacerlas reactivas
// ralentizaría el navegador. Todo se inserta como texto, nunca como HTML:
// la salida contiene datos de la red.
import { FrameParser, HEAD, LIGHT, WARN, isFrame, type OutRecord } from './frames'
import type { Line } from '@/types'

const KEYVAL = /^(\s*)([A-Za-z][^:]{0,40}:)(\s+)(.*)$/

export interface ConsoleOptions {
  maxRecords: number
  onStats?: (s: ConsoleStats) => void
  onScroll?: (atBottom: boolean) => void
}

export interface ConsoleStats {
  frames: number
  seen: number
  warnings: number
  shown: number
  filtered: boolean
}

function protoClass(p: string) {
  const u = p.toUpperCase()
  if (u.startsWith('IEC')) return 't-proto t-proto--iec'
  if (u.startsWith('MODBUS')) return 't-proto t-proto--modbus'
  return 't-proto t-proto--tcp'
}

export class OutputConsole {
  parser: FrameParser
  query = ''
  warnOnly = false
  follow = true
  private wasBottom = true
  private scheduled = false
  private gapEl: HTMLElement | null = null
  private placeholder: Node | null = null

  private el: HTMLElement
  private opts: ConsoleOptions

  constructor(el: HTMLElement, opts: ConsoleOptions) {
    this.el = el
    this.opts = opts
    this.parser = new FrameParser(opts.maxRecords)
    el.addEventListener('scroll', () => {
      const bottom = this.atBottom()
      if (bottom !== this.wasBottom) {
        this.wasBottom = bottom
        opts.onScroll?.(bottom)
      }
    })
  }

  get isEmpty() {
    return this.parser.records.length === 0
  }

  reset() {
    this.parser = new FrameParser(this.opts.maxRecords)
    this.el.textContent = ''
    this.gapEl = null
    this.wasBottom = true
    this.placeholder = null
    this.stats()
  }

  /** Nodo que se muestra mientras no hay salida. */
  setPlaceholder(node: Node | null) {
    if (this.placeholder && this.placeholder.parentNode === this.el) this.el.removeChild(this.placeholder)
    this.placeholder = node
    if (node && this.isEmpty) this.el.append(node)
  }

  atBottom() {
    const e = this.el
    return e.scrollHeight - e.scrollTop - e.clientHeight < 40
  }

  scrollToEnd() {
    this.el.scrollTop = this.el.scrollHeight
  }

  push(lines: Line[], skipped = 0) {
    for (const r of this.parser.push(lines, skipped)) r.el?.remove()
    this.schedule()
  }

  setQuery(q: string) {
    this.query = q.trim().toLowerCase()
    this.rerender()
  }

  setWarnOnly(on: boolean) {
    this.warnOnly = on
    this.rerender()
  }

  text() {
    return this.parser.text()
  }

  private matches(r: OutRecord) {
    return FrameParser.matches(r, this.query, this.warnOnly)
  }

  private schedule() {
    if (this.scheduled) return
    this.scheduled = true
    requestAnimationFrame(() => this.flush())
  }

  private flush() {
    this.scheduled = false
    const follow = this.follow && this.wasBottom
    if (!this.isEmpty) this.setPlaceholder(null)
    this.renderGap()
    for (const r of this.parser.dirty) {
      if (!this.matches(r)) {
        r.el?.remove()
        continue
      }
      const fresh = this.render(r)
      if (r.el?.isConnected) r.el.replaceWith(fresh)
      else this.el.append(fresh)
      r.el = fresh
    }
    this.parser.dirty.clear()
    this.stats()
    if (follow) this.scrollToEnd()
  }

  /** Vuelve a dibujar todo (al cambiar la búsqueda o el filtro de avisos). */
  private rerender() {
    const keep = this.atBottom()
    this.el.textContent = ''
    this.gapEl = null
    if (this.isEmpty && this.placeholder) this.el.append(this.placeholder)
    this.renderGap()
    const frag = document.createDocumentFragment()
    for (const r of this.parser.records) {
      r.el = null
      if (!this.matches(r)) continue
      r.el = this.render(r)
      frag.append(r.el)
    }
    this.el.append(frag)
    this.parser.dirty.clear()
    this.stats()
    if (keep || this.query || this.warnOnly) this.scrollToEnd()
  }

  private renderGap() {
    if (!this.parser.dropped) return
    if (!this.gapEl) {
      this.gapEl = document.createElement('div')
      this.gapEl.className = 'rec rec--gap'
      this.el.prepend(this.gapEl)
    }
    this.gapEl.textContent = `Se muestran los ${this.parser.maxRecords.toLocaleString('es-CO')} últimos registros; los anteriores salieron de la vista (Ajustes, Consola).`
  }

  private stats() {
    const p = this.parser
    const filtered = !!(this.query || this.warnOnly)
    let shown = p.frames
    if (filtered) {
      shown = 0
      for (const r of p.records) if (isFrame(r) && this.matches(r)) shown++
    }
    this.opts.onStats?.({ frames: p.frames, seen: p.seen, warnings: p.warnings, shown, filtered })
  }

  // ── Dibujo ────────────────────────────────────────────────────────────

  private render(r: OutRecord): HTMLElement {
    const div = document.createElement('div')
    div.className = `rec rec--${r.kind}` + (r.warn ? ' rec--warn' : '')
    r.lines.forEach((line, i) => {
      // Una línea por bloque: al ajustarse, el resto queda sangrado debajo.
      const ln = document.createElement('span')
      ln.className = 'ln'
      this.renderLine(ln, r, line, i)
      div.append(ln)
    })
    return div
  }

  private text_(parent: HTMLElement, text: string, cls?: string) {
    let target = parent
    if (cls) {
      target = document.createElement('span')
      target.className = cls
      parent.append(target)
    }
    const q = this.query
    if (!q) {
      target.append(text)
      return
    }
    const low = text.toLowerCase()
    let at = 0
    for (;;) {
      const i = low.indexOf(q, at)
      if (i < 0) break
      if (i > at) target.append(text.slice(at, i))
      const m = document.createElement('mark')
      m.textContent = text.slice(i, i + q.length)
      target.append(m)
      at = i + q.length
    }
    if (at < text.length) target.append(text.slice(at))
  }

  private renderLine(ln: HTMLElement, r: OutRecord, line: string, i: number) {
    if (r.kind === 'status' || r.kind === 'error' || r.kind === 'gap' || r.kind === 'text') return this.text_(ln, line)
    if (line.includes(WARN) && !(r.kind === 'frame' && i === 0)) return this.text_(ln, line, 't-warn')
    if (r.kind === 'frame') {
      if (i > 0) return this.text_(ln, line, 't-cont')
      const m = line.match(HEAD)
      if (!m) return this.text_(ln, line)
      const [, time, num, proto, sp, rest] = m
      this.text_(ln, time, 't-time')
      ln.append(' ')
      this.text_(ln, num, 't-num')
      ln.append(' ')
      this.text_(ln, proto, protoClass(proto))
      ln.append(sp)
      // direcciones, [sentido], resumen
      const parts = rest.split(/(\s{2,})/)
      parts.forEach((p, k) => {
        if (k % 2 === 1) ln.append(p)
        else if (k === 2 && parts.length > 4 && p.includes('→')) this.text_(ln, p, 't-dir')
        else if (p.includes(WARN)) this.text_(ln, p, 't-warn')
        else this.text_(ln, p)
      })
      return
    }
    // Bloques detallados y resúmenes
    if (LIGHT.test(line)) {
      const s = document.createElement('span')
      s.className = 't-rule'
      ln.append(s)
      return
    }
    const kv = line.match(KEYVAL)
    if (kv) {
      const [, lead, key, sp, val] = kv
      ln.append(lead)
      this.text_(ln, key, 't-key')
      ln.append(sp)
      this.text_(ln, val)
      return
    }
    if (!/^\s/.test(line)) return this.text_(ln, line, 't-title')
    this.text_(ln, line)
  }
}

import { describe, expect, it } from 'vitest'
import { FrameParser } from './frames'
import type { Line } from '@/types'

let n = 0
const out = (...t: string[]): Line[] => t.map((x) => ({ n: n++, t: x }))
const err = (t: string): Line => ({ n: n++, e: true, t })

describe('FrameParser', () => {
  it('agrupa una trama compacta con sus valores', () => {
    const p = new FrameParser()
    p.push([err('📂 Leyendo demo.pcap')])
    p.push(out(
      '03:04:05.008 #8      IEC104  10.10.0.20:2404 → 10.10.0.5:51000  Slave → Master  I-frame  M_ME_NC_1 (13)',
      '    IOA 1001    Val: 230.5  Q: good',
      '03:04:05.018 #18     IEC104  10.10.0.20:2404 → 10.10.0.5:51000  Slave → Master  I-frame',
      '    ⚠ N(S) sequence gap: expected 8, got 9',
    ))
    expect(p.records.map((r) => [r.kind, r.lines.length, r.warn])).toEqual([
      ['status', 1, false],
      ['frame', 2, false],
      ['frame', 2, true],
    ])
    expect(p.frames).toBe(2)
    expect(p.warnings).toBe(1)
  })

  it('separa los bloques detallados y el resumen por las reglas', () => {
    const p = new FrameParser()
    p.push(out('='.repeat(60), 'Frame:        #4', 'PDU', '   Function: 03', '-'.repeat(60), 'Data'))
    p.push(out('='.repeat(60), 'Frame:        #5', '', '='.repeat(60), 'Modbus/TCP summary', '   Requests: 9'))
    expect(p.records.map((r) => [r.kind, r.lines.length])).toEqual([
      ['block', 5],
      ['block', 1],
      ['summary', 2],
    ])
    expect(p.text()).toContain('====\nFrame:        #5')
  })

  it('una trama sigue abierta entre lotes', () => {
    const p = new FrameParser()
    p.push(out('03:04:05.001 #1      Modbus  a → b  Request'))
    p.push(out('   [100]    0x0000'))
    expect(p.records).toHaveLength(1)
    expect(p.records[0].lines).toHaveLength(2)
  })

  it('filtra tramas enteras; los errores siempre se ven', () => {
    const p = new FrameParser()
    p.push([...out('03:04:05.001 #1      IEC104  a → b  x', '    IOA 1001', '03:04:05.002 #2      IEC104  a → b  y', '    IOA 2000'), err('Error: --filter: bad')])
    const shown = (q: string, w = false) =>
      p.records.filter((r) => FrameParser.matches(r, q, w)).map((r) => (r.kind === 'error' ? 'error' : r.lines[0].match(/#\d+/)![0]))
    expect(shown('ioa 1001')).toEqual(['#1', 'error'])
    expect(shown('', true)).toEqual(['error'])
    expect(p.records[2].kind).toBe('error')
  })

  it('respeta el máximo de registros y descuenta lo que sale', () => {
    const p = new FrameParser(2)
    const gone = p.push(out('03:04:05.001 #1  TCP  a → b  ⚠ gap', '03:04:05.002 #2  TCP  a → b  x', '03:04:05.003 #3  TCP  a → b  y'))
    expect(gone).toHaveLength(1)
    expect(p.dropped).toBe(1)
    expect(p.frames).toBe(2)
    expect(p.seen).toBe(3)
    expect(p.warnings).toBe(0)
  })

  it('avisa de las líneas que el servidor ya no tiene', () => {
    const p = new FrameParser()
    p.push(out('03:04:05.001 #1  TCP  a → b  x'), 25000)
    expect(p.records[0].kind).toBe('gap')
    expect(p.records[0].lines[0]).toMatch(/25\.000|25,000|25 000/)
  })
})

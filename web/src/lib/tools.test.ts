import { describe, expect, it } from 'vitest'
import { argsToValues, buildArgs, changedIn, commandLine, describeSource, missing, toolById } from './tools'
import type { Command } from '@/types'

// Un trozo del esquema real de `sniff modbus` (/api/info).
const modbus: Command = {
  path: 'sniff modbus',
  short: '',
  flags: [
    { name: 'ip', type: 'string', default: '', usage: '' },
    { name: 'iface', short: 'i', type: 'string', default: '', usage: '' },
    { name: 'read', short: 'r', type: 'string', default: '', usage: '' },
    { name: 'port', short: 'p', type: 'string', default: '502', usage: '' },
    { name: 'bpf', type: 'string', default: '', usage: '' },
    { name: 'compact', short: 'c', type: 'bool', default: 'false', usage: '' },
    { name: 'rtu', type: 'bool', default: 'false', usage: '' },
    { name: 'float32', type: 'string', default: 'cdab', usage: '' },
    { name: 'func', type: 'string', default: '', usage: '' },
    { name: 'brand-new', type: 'string', default: 'x', usage: '' },
  ],
}
const tool = toolById.modbus

describe('buildArgs', () => {
  it('solo incluye lo que difiere del valor por defecto', () => {
    expect(buildArgs(tool, modbus, { _mode: 'live', iface: 'Ethernet 2', port: '502', float32: 'cdab' })).toEqual([
      'sniff', 'modbus', '--iface', 'Ethernet 2',
    ])
  })

  it('omite los campos del otro origen', () => {
    const v = { _mode: 'file' as const, iface: 'eth0', bpf: 'not port 22', read: 'a.pcap', rtu: true, port: '4001' }
    expect(buildArgs(tool, modbus, v)).toEqual(['sniff', 'modbus', '--read', 'a.pcap', '--port', '4001', '--rtu'])
  })

  it('incluye opciones que el formulario no coloca, y booleanos apagados', () => {
    const v = { _mode: 'live' as const, ip: '10.0.0.1', 'brand-new': 'y' }
    expect(buildArgs(tool, modbus, v)).toEqual(['sniff', 'modbus', '--ip', '10.0.0.1', '--brand-new', 'y'])
    const on: Command = { ...modbus, flags: [{ name: 'open', type: 'bool', default: 'true', usage: '' }] }
    expect(buildArgs(tool, on, { open: false })).toEqual(['sniff', 'modbus', '--open=false'])
  })

  it('vuelve al formulario sin perder nada', () => {
    const v = { _mode: 'file' as const, read: 'C:\\pcap\\a b.pcap', compact: true, func: '3,16', float32: 'abcd' }
    const back = argsToValues(modbus, buildArgs(tool, modbus, v))
    expect(back).toEqual(v)
    expect(argsToValues(modbus, ['sniff', 'modbus', '-i', 'eth0', '-c', '--port=503'])).toEqual({ _mode: 'live', iface: 'eth0', compact: true, port: '503' })
  })
})

describe('formulario', () => {
  it('cuenta los cambios de cada grupo', () => {
    const source = tool.groups.find((g) => g.id === 'source')!
    expect(changedIn(source, modbus, { _mode: 'live', iface: 'eth0', rtu: true, read: 'x' })).toBe(2)
  })

  it('pide un origen', () => {
    expect(missing({ _mode: 'live' })).toMatch(/interfaz/)
    expect(missing({ _mode: 'live', ip: '10.0.0.1' })).toBe('')
    expect(missing({ _mode: 'file', iface: 'eth0' })).toMatch(/fichero/)
  })
})

describe('línea de comandos', () => {
  it('cita lo que lo necesita', () => {
    expect(commandLine('104Scan.exe', ['sniff', 'iec104', '--iface', 'Ethernet 2', '--points', '', '--json', 'C:\\v\\a.jsonl'])).toBe(
      '104Scan.exe sniff iec104 --iface "Ethernet 2" --points "" --json C:\\v\\a.jsonl',
    )
  })

  it('describe el origen de una ejecución', () => {
    expect(describeSource(['sniff', 'iec104', '--read', 'C:\\pcap\\x.pcap'])).toBe('x.pcap')
    expect(describeSource(['record', '-i', 'eth1'])).toBe('eth1')
    expect(describeSource(['service', 'install', 'gs', '--', 'record', '--iface', 'eth1'])).toBe('')
  })
})

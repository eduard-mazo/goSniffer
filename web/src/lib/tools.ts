// Formularios de cada comando. Los valores por defecto y los textos de ayuda
// vienen de la propia CLI (/api/info → commands); aquí solo se decide cómo
// se agrupan y con qué control se editan. Una opción que la CLI tenga y este
// fichero no mencione aparece igualmente en «Otras opciones».
import type { Command, Flag, FormValues } from '@/types'

export type FieldKind = 'text' | 'path' | 'iface' | 'bool' | 'select' | 'chips'

export interface Field {
  flag: string
  label: string
  kind: FieldKind
  /** Solo en este origen. */
  mode?: 'live' | 'file'
  mono?: boolean
  half?: boolean
  placeholder?: string
  /** Ayuda propia; '' la oculta. Sin ella se usa la de la CLI. */
  help?: string
  pick?: 'file' | 'dir' | 'save'
  ext?: string[]
  suggest?: string
  options?: [string, string][]
  chips?: { value: string; label: string; code?: string }[]
}

export interface Group {
  id: string
  title: string
  open?: boolean
  note?: string
  fields: Field[]
}

export interface Tool {
  id: string
  path: string
  name: string
  sub: string
  lede: string
  groups: Group[]
}

const PCAP = ['.pcap', '.pcapng', '.cap']

const IEC_CATEGORIES: [string, string][] = [
  ['analog', 'Medidas'],
  ['digital', 'Simples'],
  ['double', 'Dobles'],
  ['counter', 'Contadores'],
  ['step', 'Tomas'],
  ['bitstring', 'Bitstring'],
  ['protection', 'Protección'],
  ['control', 'Comandos'],
  ['system', 'Sistema'],
  ['parameter', 'Parámetros'],
  ['file', 'Ficheros'],
  ['link', 'Tramas S y U'],
]

const MODBUS_FUNCS: [string, string, string][] = [
  ['1', '01', 'Coils'],
  ['2', '02', 'Discrete inputs'],
  ['3', '03', 'Holding'],
  ['4', '04', 'Input registers'],
  ['5', '05', 'Write coil'],
  ['6', '06', 'Write register'],
  ['15', '15', 'Write coils'],
  ['16', '16', 'Write registers'],
  ['23', '23', 'Read/write'],
]

const BYTE_ORDERS: [string, string][] = [
  ['abcd', 'abcd, big-endian'],
  ['cdab', 'cdab, palabras intercambiadas'],
  ['badc', 'badc, bytes intercambiados'],
  ['dcba', 'dcba, little-endian'],
  ['none', 'No mostrar'],
]

const iface: Field = { flag: 'iface', label: 'Interfaz', kind: 'iface', mode: 'live' }
const ip: Field = { flag: 'ip', label: 'IP local', kind: 'text', mode: 'live', mono: true, placeholder: '192.168.1.10' }
const read: Field = { flag: 'read', label: 'Fichero de captura', kind: 'path', pick: 'file', ext: PCAP, mode: 'file' }
const port: Field = { flag: 'port', label: 'Puertos', kind: 'text', mono: true, half: true }
const target: Field = { flag: 'target', label: 'Equipo remoto', kind: 'text', mono: true, half: true, placeholder: '10.0.0.5' }
const bpf: Field = { flag: 'bpf', label: 'Filtro BPF adicional', kind: 'text', mono: true, mode: 'live', placeholder: 'not host 10.0.0.9' }
const snaplen: Field = { flag: 'snaplen', label: 'Bytes por paquete', kind: 'text', mono: true, half: true }
const hold: Field = { flag: 'reorder-hold', label: 'Espera por desorden TCP', kind: 'text', mono: true, half: true }

const display = (extra: Field[] = []): Group => ({
  id: 'display',
  title: 'Presentación',
  open: true,
  fields: [
    { flag: 'compact', label: 'Una línea por trama', kind: 'bool', help: 'Con los valores de cada trama debajo. Sin esto, cada trama en bloque detallado.' },
    ...extra,
    { flag: 'raw', label: 'Trama completa en hexadecimal', kind: 'bool', help: '' },
    { flag: 'show-acks', label: 'Mostrar ACK TCP sin datos', kind: 'bool', help: '' },
    { flag: 'quiet', label: 'Solo el resumen final', kind: 'bool', help: 'Sin tramas en pantalla: lo normal para registrar valores o como servicio.' },
  ],
})

const values = (proto: string): Group => ({
  id: 'values',
  title: 'Valores de proceso',
  note: 'Nombres, unidades y escalado salen del mapa de señales. Las rutas relativas se guardan en la carpeta desde la que se abrió goSniffer.',
  fields: [
    { flag: 'signals', label: 'Mapa de señales', kind: 'path', pick: 'file', ext: ['.csv'] },
    { flag: 'json', label: 'Registro JSON Lines', kind: 'path', pick: 'save', suggest: `${proto}.jsonl` },
    { flag: 'points-out', label: 'Tabla de puntos CSV', kind: 'path', pick: 'save', suggest: `points-${proto}.csv` },
    { flag: 'points-every', label: 'Reescribir la tabla cada', kind: 'text', mono: true, half: true },
  ],
})

const rotation = (title: string, note: string, extra: Field[] = []): Group => ({
  id: 'rotation',
  title,
  note,
  fields: [
    ...extra,
    { flag: 'rotate-size', label: 'Fichero nuevo al llegar a', kind: 'text', mono: true, half: true, placeholder: '100MB' },
    { flag: 'rotate-every', label: 'Fichero nuevo cada', kind: 'text', mono: true, half: true, placeholder: '1h' },
    { flag: 'keep', label: 'Borrar los de más de', kind: 'text', mono: true, half: true, placeholder: '7d' },
    { flag: 'max-files', label: 'Máximo de ficheros', kind: 'text', mono: true, half: true },
    { flag: 'max-disk', label: 'Máximo en disco', kind: 'text', mono: true, half: true, placeholder: '20GB' },
  ],
})

const writeRaw: Field = { flag: 'write', label: 'Grabar pcap en la carpeta', kind: 'path', pick: 'dir' }
const sizeOpts = (std: string, others: string[]): [string, string][] => [[std, `${std} (104 estándar)`], ...others.map((o): [string, string] => [o, o])]

export const TOOLS: Tool[] = [
  {
    id: 'iec104',
    path: 'sniff iec104',
    name: 'IEC 104',
    sub: 'Decodificar IEC 60870-5-104',
    lede: 'APCI I, S y U, todos los tipos ASDU, control de secuencia N(S)/N(R) y filtros por tipo, punto y dirección común.',
    groups: [
      { id: 'source', title: 'Origen', open: true, fields: [iface, ip, read, port, target] },
      {
        id: 'filters',
        title: 'Filtros',
        open: true,
        fields: [
          { flag: 'filter', label: 'Tipos', kind: 'chips', mono: true, placeholder: 'analog, M_ME_NC_1, 13', chips: IEC_CATEGORIES.map(([value, label]) => ({ value, label })) },
          { flag: 'points', label: 'Puntos IOA', kind: 'text', mono: true, placeholder: '100-200, 305' },
          { flag: 'ca', label: 'Dirección común (CA)', kind: 'text', mono: true, placeholder: '1-10' },
        ],
      },
      display(),
      values('iec104'),
      rotation('Grabación en bruto y rotación', 'La rotación se aplica a la grabación en bruto y al registro JSON.', [writeRaw]),
      {
        id: 'advanced',
        title: 'Avanzado',
        fields: [
          bpf, snaplen, hold,
          { flag: 'k', label: 'Parámetro k', kind: 'text', mono: true, half: true },
          { flag: 'cot-size', label: 'Octetos COT', kind: 'select', half: true, options: sizeOpts('2', ['1']) },
          { flag: 'ca-size', label: 'Octetos CA', kind: 'select', half: true, options: sizeOpts('2', ['1']) },
          { flag: 'ioa-size', label: 'Octetos IOA', kind: 'select', half: true, options: sizeOpts('3', ['2', '1']) },
        ],
      },
    ],
  },
  {
    id: 'modbus',
    path: 'sniff modbus',
    name: 'Modbus',
    sub: 'Decodificar Modbus TCP, UDP y RTU',
    lede: 'Todas las funciones públicas, excepciones, emparejado petición y respuesta con su tiempo, y peticiones sin respuesta.',
    groups: [
      {
        id: 'source',
        title: 'Origen',
        open: true,
        fields: [
          iface, ip, read, port, target,
          { flag: 'udp', label: 'Modbus sobre UDP', kind: 'bool', help: '' },
          { flag: 'rtu', label: 'RTU encapsulado', kind: 'bool', help: 'Sin cabecera MBAP y con CRC, como en las pasarelas serie-Ethernet.' },
        ],
      },
      {
        id: 'filters',
        title: 'Filtros',
        open: true,
        fields: [
          { flag: 'unit', label: 'Unit ID', kind: 'text', mono: true, placeholder: '1, 2-4' },
          { flag: 'func', label: 'Funciones', kind: 'chips', mono: true, placeholder: '3, 16', chips: MODBUS_FUNCS.map(([value, code, label]) => ({ value, code, label })) },
          { flag: 'addr', label: 'Direcciones', kind: 'text', mono: true, placeholder: '100-120, 400' },
        ],
      },
      display([
        { flag: 'float32', label: 'Pares de registros como float32', kind: 'select', options: BYTE_ORDERS, half: true },
        { flag: 'int32', label: 'Pares de registros como int32', kind: 'select', options: BYTE_ORDERS, half: true },
        { flag: 'max-items', label: 'Máximo de registros por trama', kind: 'text', mono: true, half: true },
      ]),
      values('modbus'),
      rotation('Grabación en bruto y rotación', 'La rotación se aplica a la grabación en bruto y al registro JSON.', [writeRaw]),
      { id: 'advanced', title: 'Avanzado', fields: [bpf, snaplen, hold, { flag: 'timeout', label: 'Espera de respuesta', kind: 'text', mono: true, half: true }] },
    ],
  },
  {
    id: 'record',
    path: 'record',
    name: 'Grabación',
    sub: 'Guardar el tráfico en pcap rotados',
    lede: 'Graba en disco, sin decodificar, el tráfico de los puertos indicados. Solo escucha: nunca transmite. Los ficheros se abren después aquí, con «Fichero», o en Wireshark.',
    groups: [
      {
        id: 'source',
        title: 'Origen',
        open: true,
        fields: [iface, ip, { ...read, label: 'Fichero a trocear' }, { ...port, help: 'Puertos TCP y UDP separados por comas, o all para todo el tráfico.' }, target],
      },
      {
        id: 'output',
        title: 'Destino',
        open: true,
        fields: [
          { flag: 'out', label: 'Carpeta', kind: 'path', pick: 'dir' },
          { flag: 'prefix', label: 'Prefijo de los ficheros', kind: 'text', mono: true, half: true },
          { flag: 'status', label: 'Progreso cada', kind: 'text', mono: true, half: true, mode: 'live' },
        ],
      },
      rotation('Rotación y retención', ''),
      { id: 'advanced', title: 'Avanzado', fields: [bpf, snaplen] },
    ],
  },
]

export const toolById: Record<string, Tool> = Object.fromEntries(TOOLS.map((t) => [t.id, t]))

const isBool = (f: Flag) => f.type === 'bool'
const truthy = (v: unknown) => v === true || v === 'true'

/** Valor efectivo de una opción: el del formulario o el de la CLI. */
export function valueOf(values: FormValues, flag: Flag): string | boolean {
  const v = values[flag.name]
  return v === undefined ? flag.default : v
}

export function modeOf(values: FormValues): 'live' | 'file' {
  return values._mode === 'file' ? 'file' : 'live'
}

export function fieldVisible(field: Field, mode: 'live' | 'file'): boolean {
  return !field.mode || field.mode === mode
}

/** Las opciones que el formulario coloca a mano. */
export function placedFlags(tool: Tool): Set<string> {
  const set = new Set<string>()
  for (const g of tool.groups) for (const f of g.fields) set.add(f.flag)
  return set
}

/** Grupos del formulario, más «Otras opciones» con lo que la CLI tenga de más. */
export function groupsFor(tool: Tool, cmd: Command): Group[] {
  const placed = placedFlags(tool)
  const others = cmd.flags.filter((f) => !placed.has(f.name))
  if (!others.length) return tool.groups
  return [
    ...tool.groups,
    {
      id: 'other',
      title: 'Otras opciones',
      fields: others.map((f) => ({ flag: f.name, label: f.name, kind: isBool(f) ? 'bool' : 'text', mono: true })),
    },
  ]
}

export function isChanged(flag: Flag, values: FormValues): boolean {
  const v = valueOf(values, flag)
  if (isBool(flag)) return truthy(v) !== (flag.default === 'true')
  return String(v ?? '').trim() !== flag.default
}

/**
 * Argumentos para la CLI: solo las opciones que difieren de su valor por
 * defecto, en el orden del formulario.
 */
export function buildArgs(tool: Tool, cmd: Command, values: FormValues): string[] {
  const mode = modeOf(values)
  const byName = new Map(cmd.flags.map((f) => [f.name, f]))
  const order: string[] = []
  for (const g of tool.groups) for (const f of g.fields) if (fieldVisible(f, mode)) order.push(f.flag)
  const placed = placedFlags(tool)
  for (const f of cmd.flags) if (!placed.has(f.name)) order.push(f.name)

  const args = cmd.path.split(' ')
  for (const name of order) {
    const flag = byName.get(name)
    if (!flag) continue
    const v = valueOf(values, flag)
    if (isBool(flag)) {
      const on = truthy(v)
      if (on !== (flag.default === 'true')) args.push(on ? `--${name}` : `--${name}=false`)
    } else {
      const s = String(v ?? '').trim()
      if (s !== flag.default) args.push(`--${name}`, s)
    }
  }
  return args
}

/** Lee una línea de argumentos de vuelta a valores de formulario. */
export function argsToValues(cmd: Command, args: string[]): FormValues {
  const words = cmd.path.split(' ').length
  const v: FormValues = { _mode: 'live' }
  for (let i = words; i < args.length; i++) {
    const a = args[i]
    if (a === '--') break
    if (!a.startsWith('-')) continue
    let name = a.replace(/^--?/, '')
    let val: string | undefined
    const eq = name.indexOf('=')
    if (eq >= 0) {
      val = name.slice(eq + 1)
      name = name.slice(0, eq)
    }
    const flag = cmd.flags.find((f) => f.name === name || (a.length === 2 && f.short === name))
    if (!flag) continue
    if (isBool(flag)) v[flag.name] = val === undefined ? true : val === 'true'
    else v[flag.name] = val ?? args[++i] ?? ''
  }
  if (v.read) v._mode = 'file'
  return v
}

/** Cuántas opciones de un grupo difieren de su valor por defecto. */
export function changedIn(group: Group, cmd: Command, values: FormValues): number {
  const mode = modeOf(values)
  let n = 0
  for (const f of group.fields) {
    if (!fieldVisible(f, mode)) continue
    const flag = cmd.flags.find((x) => x.name === f.flag)
    if (flag && isChanged(flag, values)) n++
  }
  return n
}

/** Qué falta para poder lanzar el comando, o '' si nada. */
export function missing(values: FormValues): string {
  if (modeOf(values) === 'file') return String(values.read ?? '').trim() ? '' : 'Elija el fichero de captura.'
  if (!String(values.iface ?? '').trim() && !String(values.ip ?? '').trim()) return 'Elija la interfaz o escriba la IP local.'
  return ''
}

export function startLabel(tool: Tool, values: FormValues): string {
  const file = modeOf(values) === 'file'
  if (tool.id === 'record') return file ? 'Trocear fichero' : 'Iniciar grabación'
  return file ? 'Decodificar fichero' : 'Iniciar captura'
}

/** Cita un argumento para mostrarlo (y copiarlo) en una consola. */
export function quoteArg(a: string): string {
  if (a === '') return '""'
  if (/^[\w@%+=:,./\\-]+$/.test(a)) return a
  return `"${a.replace(/"/g, '\\"')}"`
}

export function commandLine(exe: string, args: string[]): string {
  return [exe, ...args].map(quoteArg).join(' ')
}

/** Valor de --name (o -short) en una línea de argumentos. */
export function argValue(args: string[], name: string, short?: string): string {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--') break
    if ((args[i] === `--${name}` || (short && args[i] === `-${short}`)) && i + 1 < args.length) return args[i + 1]
    if (args[i].startsWith(`--${name}=`)) return args[i].slice(name.length + 3)
  }
  return ''
}

/** Lo que identifica una ejecución en la lista: interfaz o fichero. */
export function describeSource(args: string[]): string {
  const r = argValue(args, 'read', 'r')
  if (r) return r.split(/[\\/]/).pop() || r
  return argValue(args, 'iface', 'i') || argValue(args, 'ip')
}

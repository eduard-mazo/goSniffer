// Lo que sirve el paquete Go internal/webui (server.go, runs.go, files.go).

export interface Flag {
  name: string
  short?: string
  type: string // string, bool, int, duration...
  default: string
  usage: string
}

export interface Command {
  path: string // "sniff iec104"
  short: string
  flags: Flag[]
}

export interface Info {
  exe: string
  goos: string
  host: string
  workdir: string
  settings: string
  sep: string
  commands: Command[]
}

export interface Interface {
  name: string
  friendly?: string
  description?: string
  addresses?: string[]
}

export type RunState = 'running' | 'done' | 'failed' | 'stopped' | 'guarded'

/** Estado del equipo según el vigía (internal/guard) y las ejecuciones. */
export interface Health {
  state: 'ok' | 'warn' | 'stop'
  reason?: string
  mem: number // % de memoria del equipo en uso, -1 si no se sabe
  cpu: number // % de CPU del equipo, -1 si no se sabe
  self: number // memoria de goSniffer (ui)
  disks?: { path: string; free: number; freePct: number }[]
  running: number
  maxRunning: number
  limits?: string[]
}

export interface RunInfo {
  id: string
  tool: string
  args: string[]
  start: string
  end?: string
  state: RunState
  exit: number
  error?: string
  lines: number
  dropped?: number
}

export interface Line {
  n: number
  e?: boolean // stderr
  t: string
}

export interface StreamMessage {
  lines?: Line[]
  skipped?: number
  end?: RunInfo
  ping?: boolean
}

export interface FileEntry {
  name: string
  dir: boolean
  size: number
  mod: string
}

export interface FileListing {
  dir: string
  parent: string
  roots: string[]
  entries: FileEntry[]
}

export interface PointsTable {
  path: string
  mod: string
  header: string[]
  rows: string[][]
  truncated: boolean
}

/** Valores de un formulario: opción → valor; _mode es el origen. */
export type FormValues = Record<string, string | boolean> & { _mode?: 'live' | 'file' }

export interface Preset {
  id: string
  name: string
  tool: string
  values: FormValues
}

export interface ServiceForm {
  name: string
  source: string // form:<tool> | preset:<id>
  display: string
  description: string
  log: string
  workdir: string
  manual: boolean
  start: boolean
}

/** Ajustes del usuario: el servidor los guarda tal cual (ui-settings.json). */
export interface Settings {
  version: number
  forms: Record<string, FormValues>
  presets: Preset[]
  defaults: { iface: string; signals: string; dataDir: string }
  console: { size: 'small' | 'normal' | 'large'; max: number; follow: boolean; wrap: boolean }
  services: { name: string }[]
  svcForm?: ServiceForm
  open: Record<string, boolean>
}

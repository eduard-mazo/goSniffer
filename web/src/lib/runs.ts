import { toolById } from './tools'
import { clock } from './format'
import type { RunInfo } from '@/types'

export const RUN_STATE: Record<RunInfo['state'], string> = {
  running: 'En marcha',
  done: 'Terminada',
  failed: 'Terminó con error',
  stopped: 'Detenida',
  guarded: 'Detenida para proteger el equipo',
}

export const DOT: Record<RunInfo['state'], string> = {
  running: 'bg-epm-citric shadow-[0_0_0_3px_var(--color-epm-citric-50)]',
  done: 'bg-epm-gray-300',
  failed: 'bg-warning-dot',
  stopped: 'bg-epm-gray-400',
  guarded: 'bg-warning-dot',
}

export function runName(r: RunInfo): string {
  if (toolById[r.tool]) return toolById[r.tool].name
  if (r.args[0] === 'service') return `Servicio: ${r.args[1]}`
  return r.args.slice(0, 2).join(' ')
}

/** Página donde se ve una ejecución. */
export function runRoute(r: RunInfo) {
  const page = toolById[r.tool] ? `/${r.tool}` : '/services'
  return { path: page, query: { run: r.id } }
}

export function stateLabel(r: RunInfo): string {
  if (r.state === 'failed' && r.exit > 0) return `Terminó con error (código ${r.exit})`
  return RUN_STATE[r.state]
}

export function stateLine(r: RunInfo): string {
  if (r.state === 'running') return `Desde las ${clock(r.start)}`
  if (r.state === 'failed' || r.state === 'guarded') return stateLabel(r)
  return `${RUN_STATE[r.state]} a las ${clock(r.end)}`
}

/** Etiqueta corta de una ejecución para elegirla en una lista. */
export function runOption(r: RunInfo, source: string): string {
  const what = source || r.args.slice(0, 2).join(' ')
  return `${clock(r.start)}  ${what}${r.state === 'running' ? '  (en marcha)' : ''}`
}

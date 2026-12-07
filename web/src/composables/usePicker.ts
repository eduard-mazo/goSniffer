import { shallowRef } from 'vue'

// Selector de ficheros del equipo que captura (no del navegador): las rutas
// de --read, --signals, --out... son de ese equipo. FilePicker.vue, montado
// una vez en AppShell, atiende las peticiones.

export interface PickRequest {
  mode: 'file' | 'dir' | 'save'
  ext?: string[]
  start?: string
  suggest?: string
  resolve: (path: string | null) => void
}

export const pickRequest = shallowRef<PickRequest | null>(null)

export function pickPath(opts: Omit<PickRequest, 'resolve'>): Promise<string | null> {
  pickRequest.value?.resolve(null)
  return new Promise((resolve) => {
    pickRequest.value = { ...opts, resolve }
  })
}

export function dirOf(p: string): string {
  const i = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'))
  return i > 0 ? p.slice(0, i) : ''
}

import { defineStore } from 'pinia'
import { computed, reactive, ref, watch } from 'vue'
import { api, ApiError } from '@/api/client'
import type { Command, FormValues, Health, Info, Interface, RunInfo, Settings } from '@/types'

const CONSOLE_SIZES = { small: '11.5px', normal: '12.5px', large: '14px' } as const

function withDefaults(s: Partial<Settings>): Settings {
  return {
    version: 1,
    ...s,
    forms: s.forms ?? {},
    presets: s.presets ?? [],
    defaults: { iface: '', signals: '', dataDir: '', ...s.defaults },
    console: { size: 'normal', max: 5000, follow: true, wrap: true, ...s.console },
    services: s.services ?? [],
    open: s.open ?? {},
  }
}

/**
 * Estado común: lo que sirve el binario (/api/info), los ajustes del
 * usuario, las ejecuciones y las interfaces de captura. AppShell lo carga
 * una vez y consulta las ejecuciones cada 2 s.
 */
export const useAppStore = defineStore('app', () => {
  const info = ref<Info | null>(null)
  const commands = computed<Record<string, Command>>(() =>
    Object.fromEntries((info.value?.commands ?? []).map((c) => [c.path, c])),
  )
  const settings = reactive<Settings>(withDefaults({}))
  const runs = ref<RunInfo[]>([])
  const interfaces = ref<Interface[] | null>(null)
  const interfacesError = ref('')
  const bootError = ref<ApiError | null>(null)
  const problem = ref('')
  const saveState = ref<'idle' | 'saving' | 'saved' | 'error'>('idle')
  /** La ejecución que se ve en la consola. */
  const shownRun = ref<string | null>(null)
  /** Estado del equipo (protección de recursos); null hasta la primera consulta. */
  const health = ref<Health | null>(null)
  /** Sin respuesta de goSniffer: se sigue intentando. */
  const offline = ref(false)

  let loaded = false
  let saveTimer: ReturnType<typeof setTimeout> | undefined

  // Cualquier cambio en los ajustes se guarda solo, agrupado.
  watch(
    settings,
    () => {
      if (!loaded) return
      saveState.value = 'saving'
      clearTimeout(saveTimer)
      saveTimer = setTimeout(async () => {
        try {
          await api.put('/api/settings', settings)
          saveState.value = 'saved'
        } catch (e) {
          saveState.value = 'error'
          problem.value = `No se guardaron los ajustes: ${(e as Error).message}`
        }
      }, 400)
    },
    { deep: true },
  )

  watch(
    () => settings.console.size,
    (size) => document.documentElement.style.setProperty('--console-size', CONSOLE_SIZES[size] ?? CONSOLE_SIZES.normal),
  )

  async function boot() {
    try {
      const [i, s, r] = await Promise.all([
        api.get<Info>('/api/info'),
        api.get<Partial<Settings>>('/api/settings'),
        api.get<RunInfo[]>('/api/runs'),
      ])
      info.value = i
      Object.assign(settings, withDefaults(s ?? {}))
      runs.value = r
      document.documentElement.style.setProperty('--console-size', CONSOLE_SIZES[settings.console.size] ?? CONSOLE_SIZES.normal)
      document.title = `goSniffer, ${i.host}`
      // Lo cargado no cuenta como cambio.
      queueMicrotask(() => (loaded = true))
      void loadInterfaces()
    } catch (e) {
      bootError.value = e instanceof ApiError ? e : new ApiError(String(e), 0)
    }
  }

  /** Ejecuciones y estado del equipo; AppShell lo llama cada 2 s. */
  async function pollRuns() {
    try {
      const [r, h] = await Promise.all([api.get<RunInfo[]>('/api/runs'), api.get<Health>('/api/health')])
      runs.value = r
      health.value = h
      offline.value = false
    } catch (e) {
      if ((e as ApiError).status === 0) offline.value = true
      else problem.value = (e as Error).message
    }
  }

  function updateRun(r: RunInfo) {
    const i = runs.value.findIndex((x) => x.id === r.id)
    if (i >= 0) runs.value[i] = r
    else runs.value.unshift(r)
  }

  async function loadInterfaces(force = false) {
    if (interfaces.value && !force) return
    try {
      interfaces.value = await api.get<Interface[]>('/api/interfaces')
      interfacesError.value = ''
    } catch (e) {
      interfaces.value = []
      interfacesError.value = (e as Error).message
    }
  }

  /** Por qué no hay interfaces que elegir, o ''. */
  const interfacesHint = computed(() => {
    if (interfacesError.value) {
      return info.value?.goos === 'windows'
        ? 'No se pudieron listar las interfaces: ¿está instalado Npcap y se abrió goSniffer como Administrador?'
        : `No se pudieron listar las interfaces (${interfacesError.value}). Pruebe con sudo o «make setcap».`
    }
    if (interfaces.value && !interfaces.value.length) return 'No hay interfaces de captura visibles con los permisos actuales.'
    return ''
  })

  function freshForm(toolId: string): FormValues {
    const v: FormValues = { _mode: 'live' }
    if (settings.defaults.iface) v.iface = settings.defaults.iface
    if (settings.defaults.signals && toolId !== 'record') v.signals = settings.defaults.signals
    return v
  }

  /** Formulario guardado de una herramienta (lo crea con los valores por defecto). */
  function formOf(toolId: string): FormValues {
    if (!settings.forms[toolId]) settings.forms[toolId] = freshForm(toolId)
    return settings.forms[toolId]
  }

  async function startRun(tool: string, args: string[]): Promise<RunInfo> {
    const r = await api.post<RunInfo>('/api/runs', { tool, args })
    updateRun(r)
    return r
  }

  function joinPath(dir: string, name: string): string {
    const sep = info.value?.sep || '/'
    if (!dir) return name
    return dir.endsWith(sep) || dir.endsWith('/') ? dir + name : dir + sep + name
  }

  const running = computed(() => runs.value.filter((r) => r.state === 'running').length)

  return {
    info, commands, settings, runs, interfaces, interfacesError, interfacesHint, bootError, problem, saveState, running, shownRun,
    health, offline,
    boot, pollRuns, updateRun, loadInterfaces, freshForm, formOf, startRun, joinPath,
  }
})

import { reactive } from 'vue'

// Un único aviso flotante para toda la interfaz (AppShell lo dibuja).
export const toastState = reactive({ text: '', warn: false, visible: false })
let timer: ReturnType<typeof setTimeout> | undefined

export function toast(text: string, warn = false) {
  Object.assign(toastState, { text, warn, visible: true })
  clearTimeout(timer)
  timer = setTimeout(() => (toastState.visible = false), warn ? 6000 : 2800)
}

export async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text)
  } catch {
    // Sin contexto seguro (acceso por IP desde la red) no hay clipboard API.
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.cssText = 'position:fixed;opacity:0'
    document.body.append(ta)
    ta.select()
    document.execCommand('copy')
    ta.remove()
  }
  toast('Copiado al portapapeles')
}

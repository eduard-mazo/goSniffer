import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { createAppRouter } from './router'
import App from './App.vue'
import { takeTokenFromHash } from './api/client'
import { useAppStore } from './stores/app'
import { toast } from './composables/useToast'
import '@fontsource-variable/source-sans-3'
import '@fontsource-variable/jetbrains-mono'
import './style.css'

// La clave (#token=…) se lee antes de crear el router, que reescribe el #.
takeTokenFromHash()
const app = createApp(App)

// Un fallo de la página no la deja en blanco: se avisa y se sigue. La
// captura corre en el servidor, así que nunca se pierde por esto.
let lastNotice = 0
function notice(e: unknown) {
  console.error(e)
  if (Date.now() - lastNotice < 5000) return
  lastNotice = Date.now()
  toast(`Algo falló en la página (${e instanceof Error ? e.message : String(e)}). Si persiste, recárguela: las capturas siguen.`, true)
}
app.config.errorHandler = (e) => notice(e)
window.addEventListener('error', (e) => notice(e.error ?? e.message))
window.addEventListener('unhandledrejection', (e) => notice(e.reason))

app.use(createPinia())
void useAppStore().boot()
app.use(createAppRouter())
app.mount('#app')

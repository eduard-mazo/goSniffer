import { createRouter, createWebHashHistory } from 'vue-router'

// Historial con # : el binario solo sirve la página en «/», y así una
// recarga en cualquier página funciona sin reglas en el servidor.
export function createAppRouter() {
  return createRouter({
    history: createWebHashHistory(),
    routes: [
      { path: '/', redirect: '/iec104' },
      { path: '/:tool(iec104|modbus|record)', name: 'tool', component: () => import('@/views/ToolView.vue') },
      { path: '/interfaces', name: 'interfaces', component: () => import('@/views/InterfacesView.vue') },
      { path: '/services', name: 'services', component: () => import('@/views/ServicesView.vue') },
      { path: '/settings', name: 'settings', component: () => import('@/views/SettingsView.vue') },
      { path: '/:pathMatch(.*)*', redirect: '/iec104' },
    ],
  })
}

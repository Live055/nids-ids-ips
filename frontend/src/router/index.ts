import { createRouter, createWebHistory } from 'vue-router'
import AppLayout from '../layouts/AppLayout.vue'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', name: 'login', component: () => import('../views/Login.vue') },
    {
      path: '/',
      component: AppLayout,
      children: [
        { path: '', name: 'dashboard', component: () => import('../views/Dashboard.vue') },
        { path: 'detect/single', name: 'detect-single', component: () => import('../views/DetectSingle.vue') },
        { path: 'detect/batch', name: 'detect-batch', component: () => import('../views/DetectBatch.vue') },
        { path: 'fusion', name: 'fusion', component: () => import('../views/FusionRules.vue') },
        { path: 'defense', name: 'defense', component: () => import('../views/DefenseBans.vue') },
        { path: 'whitelist', name: 'whitelist', component: () => import('../views/Whitelist.vue') },
        { path: 'logs', name: 'logs', component: () => import('../views/LogAudit.vue') },
        { path: 'config', name: 'config', component: () => import('../views/Config.vue') },
      ],
    },
  ],
})

let authRequired: boolean | null = null
async function getAuthRequired(): Promise<boolean> {
  if (authRequired !== null) return authRequired
  try {
    const resp = await fetch('/api/auth/status')
    const body = await resp.json()
    authRequired = Boolean(body?.data?.required)
  } catch {
    authRequired = false
  }
  return authRequired
}

router.beforeEach(async (to) => {
  if (to.path === '/login') return true
  const required = await getAuthRequired()
  const token = localStorage.getItem('nids_token')
  if (required && !token) return { path: '/login' }
  return true
})

export default router

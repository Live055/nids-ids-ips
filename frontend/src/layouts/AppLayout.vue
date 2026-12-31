<template>
  <div class="layout">
    <aside class="app-sidebar">
      <div class="brand">
        <span class="brand-mark">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M12 2.5 4 6v5.5c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6l-8-3.5Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
            <path d="M8.5 12.2 11 14.7l4.7-5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </span>
        <span>NIDS 控制台<span class="brand-sub">入侵检测与防御</span></span>
      </div>

      <div class="nav-group-title">总览</div>
      <router-link class="nav-item" to="/" exact-active-class="router-link-active">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"><rect x="3.5" y="3.5" width="7" height="7" rx="1.5" stroke="currentColor" stroke-width="1.6"/><rect x="13.5" y="3.5" width="7" height="4.5" rx="1.5" stroke="currentColor" stroke-width="1.6"/><rect x="13.5" y="11" width="7" height="9.5" rx="1.5" stroke="currentColor" stroke-width="1.6"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5" stroke="currentColor" stroke-width="1.6"/></svg>
        仪表盘
      </router-link>

      <div class="nav-group-title">流量检测</div>
      <router-link class="nav-item" to="/detect/single">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="6.5" stroke="currentColor" stroke-width="1.6"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/></svg>
        单条检测
      </router-link>
      <router-link class="nav-item" to="/detect/batch">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"><path d="M12 15V4m0 0L8 8m4-4 4 4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/><path d="M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
        批量检测
      </router-link>

      <div class="nav-group-title">策略与防御</div>
      <router-link class="nav-item" to="/fusion">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"><path d="M4 7h10M18 7h2M4 17h2M10 17h10M4 12h5M13 12h7" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="16" cy="7" r="2" stroke="currentColor" stroke-width="1.6"/><circle cx="8" cy="17" r="2" stroke="currentColor" stroke-width="1.6"/><circle cx="11" cy="12" r="2" stroke="currentColor" stroke-width="1.6"/></svg>
        风险规则
      </router-link>
      <router-link class="nav-item" to="/defense">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"><path d="M12 3 5 6v5.2c0 4.3 2.9 7.5 7 8.8 4.1-1.3 7-4.5 7-8.8V6l-7-3Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M9 12h6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
        封禁记录
      </router-link>
      <router-link class="nav-item" to="/whitelist">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"><circle cx="8" cy="12" r="3.5" stroke="currentColor" stroke-width="1.6"/><path d="M11.5 12H21m-4 0v3m-3-3v2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
        白名单
      </router-link>

      <div class="nav-group-title">审计与配置</div>
      <router-link class="nav-item" to="/logs">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"><path d="M5 4.5h14a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1v-13a1 1 0 0 1 1-1Z" stroke="currentColor" stroke-width="1.6"/><path d="M7.5 9h9M7.5 12.5h9M7.5 16h5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
        日志审计
      </router-link>
      <router-link class="nav-item" to="/config">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="2.6" stroke="currentColor" stroke-width="1.6"/><path d="M12 3.5v2.2M12 18.3v2.2M20.5 12h-2.2M5.7 12H3.5M18 6l-1.6 1.6M7.6 16.4 6 18M18 18l-1.6-1.6M7.6 7.6 6 6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
        系统配置
      </router-link>

      <div class="sidebar-foot">
        <div class="sidebar-foot-label">INTRUSION DEFENSE</div>
        <div class="sidebar-foot-row"><span class="pulse-dot" :style="{ opacity: apiOk ? 1 : 0.35 }"></span>{{ apiOk ? '服务在线' : '服务离线' }}</div>
      </div>
    </aside>

    <header class="app-header">
      <div class="header-left">
        <span class="header-crumb">控制台</span>
        <span class="header-sep">/</span>
        <span class="header-title">{{ pageTitle }}</span>
      </div>
      <div class="header-right">
        <RunModeBadge :mode="mode" />
        <router-link v-if="!loggedIn" class="header-link" to="/login">登录</router-link>
        <button v-else class="header-logout" @click="logout">退出登录</button>
      </div>
    </header>

    <main class="app-main">
      <router-view v-slot="{ Component }">
        <transition name="page" mode="out-in">
          <component :is="Component" />
        </transition>
      </router-view>
    </main>

    <footer class="app-statusbar">
      <span>{{ healthText }}</span>
      <span>/api · 127.0.0.1:8000</span>
    </footer>
  </div>
</template>
<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api/client'
import RunModeBadge from '../components/RunModeBadge.vue'

const route = useRoute()
const router = useRouter()
const mode = ref('simulated')
const apiOk = ref(true)
const healthText = ref('检测服务状态检查中…')
const loggedIn = ref(Boolean(localStorage.getItem('nids_token')))

const titles: Record<string, string> = {
  dashboard: '仪表盘',
  'detect-single': '单条检测',
  'detect-batch': '批量检测',
  fusion: '风险规则',
  defense: '封禁记录',
  whitelist: '白名单',
  logs: '日志审计',
  config: '系统配置',
}
const pageTitle = computed(() => titles[String(route.name || 'dashboard')] || '控制台')

function logout() {
  localStorage.removeItem('nids_token')
  loggedIn.value = false
  router.push('/login')
}

async function loadHealth() {
  try {
    const d = await api('/api/health')
    mode.value = d.mode
    apiOk.value = true
    healthText.value = `API 正常 · ${d.mode === 'real' ? 'real 真实下发' : 'simulated 模拟模式'}`
  } catch (e: any) {
    apiOk.value = false
    healthText.value = `API 异常：${e.message}`
  }
}
onMounted(loadHealth)
</script>

<template>
  <div class="login-page">
    <div class="login-bg-grid" aria-hidden="true"></div>
    <div class="login-card">
      <div class="login-brand">
        <span class="brand-mark login-mark">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M12 2.5 4 6v5.5c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6l-8-3.5Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
            <path d="M8.5 12.2 11 14.7l4.7-5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </span>
        <div>
          <div class="login-title">NIDS 控制台</div>
          <div class="login-sub">企业网络入侵检测与防御系统</div>
        </div>
      </div>

      <div v-if="checking" class="muted" style="padding: 18px 0">正在检查服务状态…</div>
      <template v-else>
        <div v-if="!required" class="login-note">
          <span class="pulse-dot"></span>
          本地演示模式：未启用 Token 鉴权，可直接进入控制台。
        </div>
        <template v-else>
          <label>访问 Token</label>
          <input
            v-model="token"
            type="password"
            placeholder="请输入 NIDS_API_TOKEN"
            autocomplete="off"
            @keyup.enter="submit"
          />
          <div class="muted" style="font-size: 12px; margin-top: 6px">
            由服务端启动时的环境变量 NIDS_API_TOKEN 配置提供。
          </div>
        </template>
        <div v-if="error" class="error-box" style="margin-top: 14px">{{ error }}</div>
        <button class="primary login-btn" :disabled="busy" @click="submit">
          {{ busy ? '验证中…' : required ? '登录控制台' : '进入控制台' }}
        </button>
      </template>
      <div class="login-foot">
        <span>XGBoost 15 类分类</span>
        <span>Isolation Forest 异常检测</span>
        <span>结构化融合 · nftables 防御</span>
      </div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'

const router = useRouter()
const checking = ref(true)
const required = ref(false)
const token = ref(localStorage.getItem('nids_token') || '')
const error = ref('')
const busy = ref(false)

onMounted(async () => {
  try {
    const resp = await fetch('/api/auth/status')
    const body = await resp.json()
    required.value = Boolean(body?.data?.required)
  } catch {
    required.value = false
  } finally {
    checking.value = false
  }
})

async function submit() {
  error.value = ''
  if (required.value && !token.value.trim()) {
    error.value = '请输入访问 Token'
    return
  }
  busy.value = true
  try {
    if (required.value) {
      const resp = await fetch('/api/whitelist', {
        headers: { Authorization: `Bearer ${token.value.trim()}` },
      })
      if (!resp.ok) {
        error.value = 'Token 不正确，请重新输入'
        return
      }
    }
    if (token.value.trim()) localStorage.setItem('nids_token', token.value.trim())
    else localStorage.removeItem('nids_token')
    router.push('/')
  } catch (e: any) {
    error.value = `无法连接后端服务：${e.message}`
  } finally {
    busy.value = false
  }
}
</script>

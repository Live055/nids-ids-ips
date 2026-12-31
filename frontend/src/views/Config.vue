<template>
  <div>
    <h1 class="page-title">系统配置</h1>
    <div v-if="error" class="error-box">{{ error }}</div>
    <div v-if="message" class="ok-box">{{ message }}</div>

    <div class="panel">
      <h2>运行模式</h2>
      <div class="kv">
        <div class="k">当前模式</div><div><RunModeBadge :mode="mode" /></div>
        <div class="k">可选值</div>
        <div class="row" style="max-width: 420px">
          <select v-model="selectedMode">
            <option value="simulated">simulated（模拟，仅写库与审计）</option>
            <option value="real">real（真实下发 nftables）</option>
          </select>
          <button class="shrink primary" @click="saveMode">保存模式</button>
        </div>
      </div>
      <div class="warn-box" style="margin-top: 12px">
        切换到 real 模式属于高危操作：真实 nftables 将被修改；白名单优先；后端未配置真实防火墙后端时检测会被安全拒绝；所有失败会写审计。
      </div>
    </div>

    <div class="panel">
      <h2>封禁时长</h2>
      <div class="grid-4">
        <div><label>默认封禁分钟数</label><input v-model.number="ban.default_minutes" type="number" min="1" /></div>
        <div><label>低风险（分钟）</label><input v-model.number="ban.by_risk_level.low" type="number" min="1" /></div>
        <div><label>中风险（分钟）</label><input v-model.number="ban.by_risk_level.medium" type="number" min="1" /></div>
        <div><label>高风险（分钟）</label><input v-model.number="ban.by_risk_level.high" type="number" min="1" /></div>
      </div>
      <div style="margin-top: 12px">
        <button class="primary" @click="saveBan">保存封禁时长</button>
      </div>
      <div class="muted" style="margin-top: 8px">上限由后端 defense.max_ban_seconds 控制（当前配置 1440 分钟 / 24 小时）；超限保存会被拒绝。</div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api } from '../api/client'
import RunModeBadge from '../components/RunModeBadge.vue'

const mode = ref('simulated')
const selectedMode = ref('simulated')
const error = ref('')
const message = ref('')
const ban = reactive({
  default_minutes: 60,
  by_risk_level: { low: 60, medium: 60, high: 60 },
})

async function load() {
  error.value = ''
  try {
    const [m, b] = await Promise.all([
      api('/api/config/run-mode'),
      api('/api/config/ban-duration'),
    ])
    mode.value = m.mode
    selectedMode.value = m.mode
    ban.default_minutes = b.default_minutes
    ban.by_risk_level = { ...b.by_risk_level }
  } catch (e: any) {
    error.value = `加载配置失败：${e.message}`
  }
}

async function saveMode() {
  error.value = ''
  message.value = ''
  if (selectedMode.value === 'real') {
    const ok = confirm(
      '确认切换到 real 模式？\n\n将真实修改 nftables 防火墙规则；白名单优先；操作失败会写入审计。请确认处于隔离实验环境。'
    )
    if (!ok) return
  }
  try {
    const res = await api('/api/config/run-mode', { method: 'PUT', body: JSON.stringify({ mode: selectedMode.value }) })
    mode.value = res.mode
    message.value = `运行模式已切换为 ${res.mode}`
  } catch (e: any) {
    error.value = `切换失败：${e.message}`
  }
}

async function saveBan() {
  error.value = ''
  message.value = ''
  try {
    const res = await api('/api/config/ban-duration', { method: 'PUT', body: JSON.stringify(ban) })
    ban.default_minutes = res.default_minutes
    ban.by_risk_level = { ...res.by_risk_level }
    message.value = '封禁时长已保存'
  } catch (e: any) {
    error.value = `保存失败：${e.message}`
  }
}

onMounted(load)
</script>

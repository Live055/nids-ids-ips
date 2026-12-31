<template>
  <div>
    <h1 class="page-title">封禁记录</h1>
    <div v-if="error" class="error-box">{{ error }}</div>
    <div v-if="message" class="ok-box">{{ message }}</div>
    <div v-if="mode === 'real'" class="warn-box">当前为 real 模式：解封/回滚会真实修改防火墙规则，请确认影响 IP。</div>

    <div class="panel">
      <h2>手动封禁</h2>
      <div class="row">
        <div><label>IP</label><input v-model="banForm.ip" placeholder="例如 198.51.100.10" /></div>
        <div><label>风险等级（必填）</label>
          <select v-model="banForm.risk_level">
            <option value="high">high</option><option value="medium">medium</option><option value="low">low</option>
          </select>
        </div>
        <div><label>时长（分钟；留空=永久）</label><input v-model="banForm.duration_minutes" placeholder="例如 60" /></div>
        <div><label>原因</label><input v-model="banForm.reason" placeholder="手动封禁原因" /></div>
        <div class="shrink"><button class="primary" @click="createBan">提交封禁</button></div>
      </div>
    </div>

    <div class="panel">
      <h2>批量回滚（按封禁时间范围）</h2>
      <div class="row">
        <div><label>开始时间（UTC ISO）</label><input v-model="rollback.start_time" placeholder="2026-12-31T00:00:00Z" /></div>
        <div><label>结束时间（UTC ISO）</label><input v-model="rollback.end_time" placeholder="2026-12-31T23:59:59Z" /></div>
        <div><label>原因</label><input v-model="rollback.reason" /></div>
        <div class="shrink"><label>仅试运行</label>
          <select v-model="rollback.dry_run">
            <option :value="true">是（dry_run=true）</option><option :value="false">否（真实执行）</option>
          </select>
        </div>
        <div class="shrink"><button class="danger" @click="doRollback">执行回滚</button></div>
      </div>
      <div v-if="rollbackResult" class="ok-box" style="margin-top: 10px">
        {{ rollbackResult.dry_run ? '试运行结果' : '已执行回滚' }}：将影响/已回滚 {{ rollbackResult.reverted_count }} 条，
        封禁 ID：{{ rollbackResult.reverted_ban_ids.join(', ') || '无' }}
      </div>
    </div>

    <div class="panel">
      <div class="row" style="margin-bottom: 10px">
        <div><label>状态</label>
          <select v-model="filters.status">
            <option value="">全部</option><option value="active">active</option><option value="released">released</option>
          </select>
        </div>
        <div><label>IP</label><input v-model="filters.ip" /></div>
        <div><label>风险等级</label>
          <select v-model="filters.risk_level">
            <option value="">全部</option><option value="low">low</option><option value="medium">medium</option><option value="high">high</option>
          </select>
        </div>
        <div><label>操作员</label>
          <select v-model="filters.operator">
            <option value="">全部</option><option value="auto">auto</option><option value="manual">manual</option>
          </select>
        </div>
        <div class="shrink"><button @click="load(1)">查询</button></div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>封禁 ID</th><th>IP</th><th>关联检测</th><th>风险</th><th>原因</th><th>状态</th>
              <th>操作员</th><th>模式</th><th>封禁时间</th><th>到期时间</th><th>实际解封时间</th><th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="b in bans" :key="b.ban_id">
              <td>{{ b.ban_id }}</td>
              <td>{{ b.ip }}</td>
              <td>{{ b.detection_id ?? '—' }}</td>
              <td><RiskBadge :level="b.risk_level" /></td>
              <td>{{ b.reason }}</td>
              <td><span class="badge" :class="b.status">{{ b.status }}</span></td>
              <td>{{ b.operator }}</td>
              <td><RunModeBadge :mode="b.run_mode" /></td>
              <td><TimeCell :value="b.created_at" /></td>
              <td><TimeCell :value="b.absolute_expire_at" /></td>
              <td><TimeCell :value="b.released_at" /></td>
              <td>
                <button v-if="b.status === 'active'" class="danger" @click="releaseBan(b)">解封</button>
                <span v-else class="muted">—</span>
              </td>
            </tr>
            <tr v-if="!bans.length"><td colspan="12" class="muted">无封禁记录</td></tr>
          </tbody>
        </table>
      </div>
      <PaginationBar :page="page" :page-size="pageSize" :total="total"
        @update:page="(p) => load(p)"
        @update:page-size="(s) => { pageSize = s; load(1) }" />
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, qs } from '../api/client'
import type { BanItem } from '../types'
import RiskBadge from '../components/RiskBadge.vue'
import RunModeBadge from '../components/RunModeBadge.vue'
import TimeCell from '../components/TimeCell.vue'
import PaginationBar from '../components/PaginationBar.vue'

const bans = ref<BanItem[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const error = ref('')
const message = ref('')
const mode = ref('simulated')

const filters = reactive({ status: '', ip: '', risk_level: '', operator: '' })
const banForm = reactive({ ip: '', risk_level: 'high', duration_minutes: '', reason: '' })
const rollback = reactive({ start_time: '', end_time: '', reason: '批量回滚', dry_run: true })
const rollbackResult = ref<any>(null)

async function load(p = page.value) {
  error.value = ''
  page.value = p
  try {
    const data = await api(`/api/defense/bans${qs({ ...filters, page: page.value, page_size: pageSize.value })}`)
    bans.value = data.items
    total.value = data.total
  } catch (e: any) {
    error.value = `加载封禁列表失败：${e.message}`
  }
}

async function createBan() {
  error.value = ''
  message.value = ''
  try {
    const body: any = { ip: banForm.ip.trim(), risk_level: banForm.risk_level, reason: banForm.reason.trim() }
    body.duration_minutes = banForm.duration_minutes === '' ? null : Number(banForm.duration_minutes)
    const res = await api('/api/defense/bans', { method: 'POST', body: JSON.stringify(body) })
    message.value = `封禁成功：ban_id=${res.ban_id}`
    await load(1)
  } catch (e: any) {
    error.value = `封禁失败：${e.message}`
  }
}

async function releaseBan(b: BanItem) {
  if (!confirm(`确认解封 ${b.ip}（封禁 ID ${b.ban_id}）？\n当前模式：${b.run_mode}`)) return
  error.value = ''
  message.value = ''
  try {
    await api(`/api/defense/bans/${b.ban_id}${qs({ reason: '页面手动解封' })}`, { method: 'DELETE' })
    message.value = `已解封 ${b.ip}`
    await load()
  } catch (e: any) {
    error.value = `解封失败：${e.message}`
  }
}

async function doRollback() {
  error.value = ''
  rollbackResult.value = null
  if (!rollback.dry_run) {
    if (!confirm(`确认真实执行回滚（${rollback.start_time} ~ ${rollback.end_time}）？\n当前模式：${mode.value}`)) return
  }
  try {
    rollbackResult.value = await api('/api/defense/rollback', {
      method: 'POST',
      body: JSON.stringify({ ...rollback, reason: rollback.reason.trim() }),
    })
    if (!rollback.dry_run) await load()
  } catch (e: any) {
    error.value = `回滚失败：${e.message}`
  }
}

onMounted(async () => {
  try { mode.value = (await api('/api/health')).mode } catch { /* ignore */ }
  await load(1)
})
</script>

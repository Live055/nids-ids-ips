<template>
  <div>
    <h1 class="page-title">日志审计</h1>
    <div class="tabs">
      <button :class="{ on: tab === 'detection' }" @click="tab = 'detection'; load(1)">检测日志</button>
      <button :class="{ on: tab === 'defense' }" @click="tab = 'defense'; load(1)">防御审计</button>
    </div>
    <div v-if="error" class="error-box">{{ error }}</div>

    <div class="panel">
      <div class="row" style="margin-bottom: 10px">
        <template v-if="tab === 'detection'">
          <div><label>风险等级</label>
            <select v-model="filters.risk_level">
              <option value="">全部</option><option value="low">low</option><option value="medium">medium</option><option value="high">high</option>
            </select>
          </div>
          <div><label>xgb_label</label><input v-model="filters.xgb_label" /></div>
        </template>
        <template v-else>
          <div><label>动作</label>
            <select v-model="filters.action">
              <option value="">全部</option>
              <option value="add_rule">add_rule</option><option value="delete_rule">delete_rule</option>
              <option value="unban">unban</option><option value="rollback">rollback</option>
            </select>
          </div>
          <div><label>IP</label><input v-model="filters.ip" /></div>
          <div><label>operator</label>
            <select v-model="filters.operator"><option value="">全部</option><option value="auto">auto</option><option value="manual">manual</option></select>
          </div>
        </template>
        <div><label>开始时间（UTC ISO）</label><input v-model="filters.start_time" placeholder="2026-12-31T00:00:00Z" /></div>
        <div><label>结束时间（UTC ISO）</label><input v-model="filters.end_time" placeholder="2026-12-31T23:59:59Z" /></div>
        <div class="shrink"><button @click="load(1)">查询</button></div>
      </div>

      <div v-if="tab === 'detection'" class="table-wrap">
        <table>
          <thead>
            <tr><th>记录 ID</th><th>批次</th><th>时间</th><th>src_ip</th><th>XGB 标签</th><th>置信度</th><th>异常度</th><th>风险</th><th>命中规则</th><th>模式</th></tr>
          </thead>
          <tbody>
            <tr v-for="r in detections" :key="r.record_id">
              <td>{{ r.record_id }}</td>
              <td>{{ r.batch_id ?? '—' }}</td>
              <td><TimeCell :value="r.detect_time" /></td>
              <td>{{ r.src_ip || '—' }}</td>
              <td>{{ r.xgb_label }}</td>
              <td>{{ r.xgb_confidence.toFixed(4) }}</td>
              <td>{{ r.if_anomaly_score.toFixed(4) }}</td>
              <td><RiskBadge :level="r.risk_level" /></td>
              <td>{{ r.hit_rule.join(', ') }}</td>
              <td><RunModeBadge :mode="r.run_mode" /></td>
            </tr>
            <tr v-if="!detections.length"><td colspan="10" class="muted">暂无检测记录</td></tr>
          </tbody>
        </table>
      </div>

      <div v-else class="table-wrap">
        <table>
          <thead>
            <tr><th>日志 ID</th><th>时间</th><th>动作</th><th>封禁 ID</th><th>目标 IP</th><th>结果</th><th>操作员</th><th>模式</th><th>详情</th></tr>
          </thead>
          <tbody>
            <tr v-for="a in audits" :key="a.log_id">
              <td>{{ a.log_id }}</td>
              <td><TimeCell :value="a.created_at" /></td>
              <td>{{ a.action }}</td>
              <td>{{ a.defense_rule_id ?? '—' }}</td>
              <td>{{ a.ip }}</td>
              <td><span class="badge" :class="a.result">{{ a.result }}</span></td>
              <td>{{ a.operator }}</td>
              <td><RunModeBadge :mode="a.run_mode" /></td>
              <td style="max-width: 420px; word-break: break-all">{{ a.detail }}</td>
            </tr>
            <tr v-if="!audits.length"><td colspan="9" class="muted">暂无防御审计</td></tr>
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
import type { AuditItem, DetectionItem } from '../types'
import RiskBadge from '../components/RiskBadge.vue'
import RunModeBadge from '../components/RunModeBadge.vue'
import TimeCell from '../components/TimeCell.vue'
import PaginationBar from '../components/PaginationBar.vue'

const tab = ref<'detection' | 'defense'>('detection')
const error = ref('')
const detections = ref<DetectionItem[]>([])
const audits = ref<AuditItem[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const filters = reactive({
  risk_level: '', xgb_label: '', action: '', ip: '', operator: '', start_time: '', end_time: '',
})

async function load(p = 1) {
  error.value = ''
  page.value = p
  try {
    if (tab.value === 'detection') {
      const params: Record<string, any> = {
        risk_level: filters.risk_level, xgb_label: filters.xgb_label,
        start_time: filters.start_time, end_time: filters.end_time,
        page: page.value, page_size: pageSize.value,
      }
      const data = await api(`/api/log/detection${qs(params)}`)
      detections.value = data.items
      total.value = data.total
    } else {
      const params: Record<string, any> = {
        action: filters.action, ip: filters.ip, operator: filters.operator,
        start_time: filters.start_time, end_time: filters.end_time,
        page: page.value, page_size: pageSize.value,
      }
      const data = await api(`/api/log/defense${qs(params)}`)
      audits.value = data.items
      total.value = data.total
    }
  } catch (e: any) {
    error.value = `查询失败：${e.message}`
  }
}
onMounted(() => load(1))
</script>

<template>
  <div>
    <h1 class="page-title">批量检测</h1>
    <div v-if="error" class="error-box">{{ error }}</div>
    <div class="panel">
      <h2>上传 CSV（需包含 24 个 FeatureSchema 特征列；可附带 src_ip/dst_ip/src_port/dst_port/protocol）</h2>
      <div class="row">
        <div>
          <label>CSV 文件</label>
          <input type="file" accept=".csv,text/csv" @change="onFile" />
        </div>
        <div class="shrink">
          <button class="primary" :disabled="!file || loading" @click="upload">
            {{ loading ? '提交中…' : '提交批量检测' }}
          </button>
        </div>
      </div>
    </div>

    <div v-if="batch" class="panel">
      <h2>批次状态</h2>
      <div class="kv">
        <div class="k">批次 ID</div><div>{{ batch.batch_id }}</div>
        <div class="k">状态</div><div>{{ batch.batch_status }}</div>
        <div class="k">进度</div><div>{{ (batch.progress * 100).toFixed(1) }}%（已处理 {{ batch.processed_rows }} / {{ batch.accepted_rows }}）</div>
        <div class="k">总行数 / 接受 / 失败</div><div>{{ batch.total_rows }} / {{ batch.accepted_rows }} / {{ batch.failed_rows }}</div>
        <div class="k">创建时间</div><div><TimeCell :value="batch.created_at" /></div>
        <div class="k">完成时间</div><div><TimeCell :value="batch.finished_at" /></div>
        <div v-if="batch.error_message" class="k">错误</div>
        <div v-if="batch.error_message" style="color: var(--high)">{{ batch.error_message }}</div>
      </div>
    </div>

    <div v-if="batch" class="panel">
      <h2>批次结果</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th><th>时间</th><th>src_ip</th><th>XGB 标签</th><th>置信度</th>
              <th>异常度</th><th>风险</th><th>命中规则</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in items" :key="r.record_id">
              <td>{{ r.record_id }}</td>
              <td><TimeCell :value="r.detect_time" /></td>
              <td>{{ r.src_ip || '—' }}</td>
              <td>{{ r.xgb_label }}</td>
              <td>{{ r.xgb_confidence.toFixed(4) }}</td>
              <td>{{ r.if_anomaly_score.toFixed(4) }}</td>
              <td><RiskBadge :level="r.risk_level" /></td>
              <td>{{ r.hit_rule.join(', ') }}</td>
            </tr>
            <tr v-if="!items.length"><td colspan="8" class="muted">暂无结果</td></tr>
          </tbody>
        </table>
      </div>
      <PaginationBar
        :page="page" :page-size="pageSize" :total="total"
        @update:page="(p) => { page = p; loadResults() }"
        @update:page-size="(s) => { pageSize = s; page = 1; loadResults() }"
      />
    </div>
  </div>
</template>
<script setup lang="ts">
import { ref } from 'vue'
import { api, qs } from '../api/client'
import type { DetectionItem } from '../types'
import RiskBadge from '../components/RiskBadge.vue'
import TimeCell from '../components/TimeCell.vue'
import PaginationBar from '../components/PaginationBar.vue'

const file = ref<File | null>(null)
const loading = ref(false)
const error = ref('')
const batch = ref<any>(null)
const items = ref<DetectionItem[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)

function onFile(e: Event) {
  const f = (e.target as HTMLInputElement).files?.[0]
  file.value = f || null
}

async function loadResults() {
  if (!batch.value) return
  error.value = ''
  try {
    const data = await api(`/api/detect/results${qs({ batch_id: batch.value.batch_id, page: page.value, page_size: pageSize.value })}`)
    items.value = data.items
    total.value = data.total
  } catch (e: any) {
    error.value = `结果查询失败：${e.message}`
  }
}

async function refreshBatch(id: number) {
  batch.value = await api(`/api/detect/batches/${id}`)
}

async function upload() {
  if (!file.value) return
  error.value = ''
  loading.value = true
  try {
    const form = new FormData()
    form.append('file', file.value)
    form.append('run_mode', 'simulated')
    const res = await api('/api/detect/batch', { method: 'POST', body: form })
    await refreshBatch(res.batch_id)
    page.value = 1
    await loadResults()
  } catch (e: any) {
    error.value = `提交失败：${e.message}`
  } finally {
    loading.value = false
  }
}
</script>

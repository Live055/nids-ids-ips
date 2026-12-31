<template>
  <div>
    <h1 class="page-title">单条检测</h1>
    <div v-if="error" class="error-box">{{ error }}</div>
    <div class="panel">
      <h2>特征输入（FeatureSchema 24 项，全部必填）</h2>
      <div class="feature-grid">
        <div v-for="f in FEATURE_SCHEMA" :key="f">
          <label>{{ f }}</label>
          <input v-model="features[f]" type="text" inputmode="decimal" />
        </div>
      </div>
    </div>

    <div class="panel">
      <h2>流元数据（可选；离线检测可留空）</h2>
      <div class="grid-3">
        <div><label>src_ip</label><input v-model="meta.src_ip" placeholder="例如 198.51.100.10" /></div>
        <div><label>dst_ip</label><input v-model="meta.dst_ip" /></div>
        <div><label>protocol</label>
          <select v-model="meta.protocol">
            <option value="">（空）</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
          </select>
        </div>
        <div><label>src_port</label><input v-model="meta.src_port" placeholder="0~65535" /></div>
        <div><label>dst_port</label><input v-model="meta.dst_port" placeholder="0~65535" /></div>
        <div><label>run_mode</label><input :value="currentMode" disabled /></div>
      </div>
      <div class="row" style="margin-top: 14px">
        <button class="primary shrink" :disabled="loading" @click="submit">
          {{ loading ? '检测中…' : '开始检测' }}
        </button>
        <button class="shrink" @click="fillExample">填充示例值</button>
        <button class="shrink" @click="resetZero">全部清零</button>
      </div>
    </div>

    <div v-if="result" class="panel">
      <h2>检测结果</h2>
      <div class="grid-3" style="margin-bottom: 12px">
        <div class="result-card">
          <h3>XGBoost（已知攻击分类）</h3>
          <div class="kv">
            <div class="k">预测标签</div><div><b>{{ result.xgb_label }}</b></div>
            <div class="k">类别置信度</div><div>{{ fmt(result.xgb_confidence) }}</div>
            <div class="k">攻击分数 1-P(BENIGN)</div><div>{{ result.xgb_attack_score == null ? '—' : fmt(result.xgb_attack_score) }}</div>
          </div>
        </div>
        <div class="result-card">
          <h3>Isolation Forest（异常检测）</h3>
          <div class="kv">
            <div class="k">原始决策分数</div><div>{{ fmt(result.if_raw_score) }}<div class="muted">原始决策分数，越小越异常</div></div>
            <div class="k">校准异常度</div><div>{{ fmt(result.if_anomaly_score) }}<div class="muted">相对正常参考分布的校准异常度，越大越异常（不是攻击概率，也不是 p 值）</div></div>
            <div class="k">是否异常</div><div>{{ result.if_is_anomaly ? '是（≥ 阈值）' : '否' }}</div>
          </div>
        </div>
        <div class="result-card">
          <h3>最终风险</h3>
          <div class="kv">
            <div class="k">风险等级</div><div><RiskBadge :level="result.risk_level" /></div>
            <div class="k">命中规则 ID</div><div>{{ result.hit_rule.join(', ') }}</div>
            <div class="k">检测记录 ID</div><div>{{ result.record_id }}</div>
            <div class="k">检测时间</div><div><TimeCell :value="result.detect_time" /></div>
            <div class="k">运行模式</div><div><RunModeBadge :mode="result.run_mode" /></div>
          </div>
        </div>
      </div>
      <div v-if="result.risk_level === 'high'" class="warn-box">
        高风险：若填写了 src_ip 且不在白名单中，模拟模式下已自动执行封禁（可在“封禁记录”查看）。
      </div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api } from '../api/client'
import { FEATURE_SCHEMA } from '../types'
import RiskBadge from '../components/RiskBadge.vue'
import RunModeBadge from '../components/RunModeBadge.vue'
import TimeCell from '../components/TimeCell.vue'

const features = reactive<Record<string, string>>({})
const meta = reactive({ src_ip: '', dst_ip: '', src_port: '', dst_port: '', protocol: '' })
const result = ref<any>(null)
const error = ref('')
const loading = ref(false)
const currentMode = ref('simulated')

function resetZero() {
  for (const f of FEATURE_SCHEMA) features[f] = '0'
}
function fillExample() {
  const example: Record<string, string> = {
    'Flow Duration': '120000', 'Total Fwd Packets': '10', 'Total Backward Packets': '8',
    'Total Length of Fwd Packets': '600', 'Total Length of Bwd Packets': '5000',
    'Fwd Packet Length Mean': '60', 'Bwd Packet Length Mean': '625',
    'Fwd Packet Length Std': '10', 'Bwd Packet Length Std': '100',
    'Flow Bytes/s': '46666.7', 'Flow Packets/s': '150',
    'Flow IAT Mean': '6000', 'Flow IAT Std': '4000', 'Fwd IAT Mean': '8000', 'Fwd IAT Std': '5000',
    'SYN Flag Count': '1', 'ACK Flag Count': '8', 'FIN Flag Count': '1', 'RST Flag Count': '0',
    'Destination Port': '80', 'Fwd Header Length': '200', 'Bwd Packet Length Max': '1400',
    'Flow IAT Max': '20000', 'Init_Win_bytes_forward': '29200',
  }
  for (const f of FEATURE_SCHEMA) features[f] = example[f] ?? '0'
}

function fmt(v: number | null | undefined) {
  if (v == null) return '—'
  return Number(v).toFixed(4)
}

async function submit() {
  error.value = ''
  result.value = null
  const feat: Record<string, number> = {}
  for (const f of FEATURE_SCHEMA) {
    const v = Number(features[f])
    if (features[f] === '' || Number.isNaN(v) || !Number.isFinite(v)) {
      error.value = `特征 ${f} 必须是有限数值`
      return
    }
    feat[f] = v
  }
  const body: Record<string, any> = { features: feat, run_mode: currentMode.value }
  if (meta.src_ip.trim()) body.src_ip = meta.src_ip.trim()
  if (meta.dst_ip.trim()) body.dst_ip = meta.dst_ip.trim()
  if (meta.protocol) body.protocol = meta.protocol
  if (meta.src_port !== '') body.src_port = Number(meta.src_port)
  if (meta.dst_port !== '') body.dst_port = Number(meta.dst_port)
  loading.value = true
  try {
    result.value = await api('/api/detect/single', { method: 'POST', body: JSON.stringify(body) })
  } catch (e: any) {
    error.value = `检测失败：${e.message}`
  } finally {
    loading.value = false
  }
}

onMounted(async () => {
  resetZero()
  try {
    const h = await api('/api/health')
    currentMode.value = h.mode
  } catch { /* 状态栏会提示 */ }
})
</script>

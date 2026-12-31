<template>
  <div>
    <h1 class="page-title">风险规则（结构化融合规则矩阵）</h1>
    <div v-if="error" class="error-box">{{ error }}</div>
    <div v-if="message" class="ok-box">{{ message }}</div>
    <div v-if="warnings.length" class="warn-box">
      可达性警告（以下规则在枚举网格上未作为首个命中，可能被高优先级规则遮蔽）：
      {{ warnings.join('、') }}
    </div>

    <div class="panel">
      <div class="row" style="align-items:center; margin-bottom: 10px">
        <div class="muted">
          规则按 priority 升序匹配，首条命中的规则决定风险等级；必须保留一条 any/any 无附加条件的兜底规则，且 priority 最大。
          不做加权求和，不显示融合分数。
        </div>
        <button class="shrink" @click="addRule">+ 新增规则</button>
        <button class="shrink primary" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存规则矩阵' }}</button>
      </div>

      <div v-for="(r, idx) in rules" :key="idx" class="rule-card" :class="{ disabled: !r.enabled }">
        <div class="grid-4">
          <div><label>规则名 name</label><input v-model="r.name" /></div>
          <div><label>priority（启用内唯一）</label><input v-model.number="r.priority" type="number" /></div>
          <div>
            <label>XGB 判定</label>
            <select v-model="r.xgb_decision">
              <option value="any">any</option><option value="attack">attack</option><option value="normal">normal</option>
            </select>
          </div>
          <div>
            <label>IF 判定</label>
            <select v-model="r.if_decision">
              <option value="any">any</option><option value="anomaly">anomaly</option><option value="normal">normal</option>
            </select>
          </div>
        </div>
        <div class="grid-4" style="margin-top: 10px">
          <div>
            <label>min_xgb_confidence（0~1，留空不限）</label>
            <input :value="r.min_xgb_confidence ?? ''" type="number" step="0.01" min="0" max="1"
              @input="r.min_xgb_confidence = numOrNull(($event.target as HTMLInputElement).value)" />
          </div>
          <div>
            <label>min_if_anomaly_score（0~1，留空不限）</label>
            <input :value="r.min_if_anomaly_score ?? ''" type="number" step="0.01" min="0" max="1"
              @input="r.min_if_anomaly_score = numOrNull(($event.target as HTMLInputElement).value)" />
          </div>
          <div>
            <label>risk_level</label>
            <select v-model="r.risk_level">
              <option value="low">low</option><option value="medium">medium</option><option value="high">high</option>
            </select>
          </div>
          <div>
            <label>启用 enabled</label>
            <select v-model="r.enabled">
              <option :value="true">启用</option><option :value="false">停用</option>
            </select>
          </div>
        </div>
        <div style="margin-top: 10px">
          <label>attack_classes（仅 xgb_decision=attack 时生效；空=任意类别；提交保存 canonical_label）</label>
          <div class="chips">
            <span
              v-for="c in CANONICAL_LABELS" :key="c" class="chip"
              :class="{ on: r.attack_classes.includes(c) }"
              :title="`${CANONICAL_TO_RAW[c]} → ${c}`"
              @click="toggleClass(r, c)"
            >
              {{ CANONICAL_TO_RAW[c] }}
            </span>
          </div>
        </div>
        <div style="text-align: right; margin-top: 8px">
          <button class="danger" @click="rules.splice(idx, 1)">删除此规则</button>
        </div>
      </div>
      <div v-if="!rules.length" class="muted">暂无规则</div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../api/client'
import { CANONICAL_LABELS, CANONICAL_TO_RAW, type FusionRuleItem } from '../types'

const rules = ref<FusionRuleItem[]>([])
const error = ref('')
const message = ref('')
const warnings = ref<string[]>([])
const saving = ref(false)

function numOrNull(s: string): number | null {
  if (s === '') return null
  const n = Number(s)
  return Number.isNaN(n) ? null : n
}
function toggleClass(r: FusionRuleItem, c: string) {
  const i = r.attack_classes.indexOf(c)
  if (i >= 0) r.attack_classes.splice(i, 1)
  else r.attack_classes.push(c)
}
function addRule() {
  rules.value.push({
    name: `custom-rule-${rules.value.length + 1}`,
    xgb_decision: 'any', if_decision: 'any',
    min_xgb_confidence: null, min_if_anomaly_score: null,
    attack_classes: [], risk_level: 'medium', priority: 90, enabled: true,
  })
}

async function load() {
  error.value = ''
  try {
    const data = await api('/api/fusion/rules')
    rules.value = data.items.map((it: any) => ({
      name: it.name, xgb_decision: it.xgb_decision, if_decision: it.if_decision,
      min_xgb_confidence: it.min_xgb_confidence, min_if_anomaly_score: it.min_if_anomaly_score,
      attack_classes: [...it.attack_classes], risk_level: it.risk_level,
      priority: it.priority, enabled: it.enabled,
    }))
  } catch (e: any) {
    error.value = `加载规则失败：${e.message}`
  }
}

async function save() {
  error.value = ''
  message.value = ''
  warnings.value = []
  saving.value = true
  try {
    const payload = rules.value.map((r) => ({
      name: r.name,
      xgb_decision: r.xgb_decision,
      if_decision: r.if_decision,
      min_xgb_confidence: r.min_xgb_confidence,
      min_if_anomaly_score: r.min_if_anomaly_score,
      attack_classes: r.attack_classes,
      risk_level: r.risk_level,
      priority: Number(r.priority),
      enabled: Boolean(r.enabled),
    }))
    const data = await api('/api/fusion/rules', { method: 'PUT', body: JSON.stringify(payload) })
    warnings.value = data.warnings || []
    message.value = '规则已保存'
    await load()
  } catch (e: any) {
    error.value = `保存失败：${e.message}`
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

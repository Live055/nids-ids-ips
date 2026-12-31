<template>
  <div>
    <div v-if="error" class="error-box">{{ error }}</div>

    <div class="bento">
      <!-- Hero tile -->
      <div class="hero bento-hero">
        <div class="hero-copy">
          <div class="hero-kicker">NETWORK DEFENSE CONSOLE</div>
          <h1>网络防御态势</h1>
          <p>XGBoost 已知攻击分类 + Isolation Forest 异常检测，经结构化规则矩阵输出风险等级，高风险自动进入防御流程。</p>
          <div class="hero-status">
            <span class="pulse-dot"></span>
            <span>检测服务{{ error ? '异常' : '在线' }}</span>
            <RunModeBadge :mode="mode" />
          </div>
        </div>
        <div class="hero-visual" aria-hidden="true">
          <div class="radar-axis-h"></div>
          <div class="radar-axis-v"></div>
          <div class="radar">
            <div class="radar-sweep"></div>
            <div class="radar-core">MONITORING</div>
          </div>
        </div>
      </div>

      <!-- Metric tiles -->
      <div class="metric-card bento-total">
        <div class="label">检测记录总数</div>
        <div class="value">{{ stats.detections }}</div>
        <div class="hint">detection records</div>
      </div>
      <div class="metric-card bento-high">
        <div class="label">高风险记录</div>
        <div class="value" style="color: var(--high)">{{ stats.high }}</div>
        <div class="hint">risk_level = high</div>
      </div>
      <div class="metric-card bento-bans">
        <div class="label">生效中封禁</div>
        <div class="value" style="color: var(--medium)">{{ stats.activeBans }}</div>
        <div class="hint">status = active</div>
      </div>
      <div class="metric-card bento-wl">
        <div class="label">白名单条目</div>
        <div class="value">{{ stats.whitelist }}</div>
        <div class="hint">ip / cidr</div>
      </div>

      <!-- Recent detections tile -->
      <div class="bento-item bento-recent">
        <div class="bento-head">
          <h2>最近检测</h2>
          <router-link class="bento-more" to="/logs">查看全部 →</router-link>
        </div>
        <div v-if="recent.length" class="recent-list">
          <div v-for="r in recent" :key="r.record_id" class="recent-row">
            <RiskBadge :level="r.risk_level" />
            <span class="recent-label">{{ r.xgb_label }}</span>
            <span class="recent-conf">{{ r.xgb_confidence.toFixed(3) }}</span>
            <span class="recent-time"><TimeCell :value="r.detect_time" /></span>
          </div>
        </div>
        <div v-else class="empty-hint">
          <span>暂无检测记录</span>
          <router-link to="/detect/single">去发起一次单条检测</router-link>
        </div>
      </div>

      <!-- Quick actions tile -->
      <div class="bento-item bento-quick">
        <div class="bento-head"><h2>快捷入口</h2></div>
        <router-link class="quick-link" to="/detect/single">
          <span class="quick-ico">◉</span>
          <span><b>单条检测</b><small>输入特征实时判定</small></span>
        </router-link>
        <router-link class="quick-link" to="/detect/batch">
          <span class="quick-ico">⇪</span>
          <span><b>批量检测</b><small>上传 CSV 批量分析</small></span>
        </router-link>
        <router-link class="quick-link" to="/fusion">
          <span class="quick-ico">⌘</span>
          <span><b>风险规则</b><small>编辑融合规则矩阵</small></span>
        </router-link>
        <router-link class="quick-link" to="/defense">
          <span class="quick-ico">⛨</span>
          <span><b>封禁记录</b><small>查看与解封 / 回滚</small></span>
        </router-link>
      </div>
    </div>

    <div class="panel" style="margin-top: 18px">
      <h2>当前状态</h2>
      <div class="kv">
        <div class="k">运行模式</div>
        <div><RunModeBadge :mode="mode" /></div>
        <div class="k">模式说明</div>
        <div class="muted">simulated 模式只写数据库与审计，不动防火墙；real 模式需在隔离环境配置真实 nftables 后端。</div>
      </div>
      <div class="warn-box" style="margin-top: 14px">
        当前 API 未提供趋势聚合接口，本页只展示真实总数与最近记录，不显示伪造的趋势图。
      </div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api } from '../api/client'
import type { DetectionItem } from '../types'
import RunModeBadge from '../components/RunModeBadge.vue'
import RiskBadge from '../components/RiskBadge.vue'
import TimeCell from '../components/TimeCell.vue'

const mode = ref('simulated')
const error = ref('')
const recent = ref<DetectionItem[]>([])
const stats = reactive({ detections: 0, high: 0, activeBans: 0, whitelist: 0 })

async function load() {
  error.value = ''
  try {
    const health = await api('/api/health')
    mode.value = health.mode
    const [all, high, bans, wl, rec] = await Promise.all([
      api('/api/detect/results?page=1&page_size=1'),
      api('/api/detect/results?risk_level=high&page=1&page_size=1'),
      api('/api/defense/bans?status=active&page=1&page_size=1'),
      api('/api/whitelist'),
      api('/api/detect/results?page=1&page_size=5'),
    ])
    stats.detections = all.total
    stats.high = high.total
    stats.activeBans = bans.total
    stats.whitelist = (wl.items || []).length
    recent.value = rec.items || []
  } catch (e: any) {
    error.value = `加载失败：${e.message}`
  }
}
onMounted(load)
</script>

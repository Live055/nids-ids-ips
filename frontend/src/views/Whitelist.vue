<template>
  <div>
    <h1 class="page-title">白名单</h1>
    <div v-if="error" class="error-box">{{ error }}</div>
    <div v-if="message" class="ok-box">{{ message }}</div>
    <div class="muted" style="margin-bottom: 12px">类型只允许 ip 或 cidr（仅 IPv4），不支持 domain；白名单优先于封禁。</div>

    <div class="panel">
      <h2>新增白名单</h2>
      <div class="row">
        <div><label>类型</label>
          <select v-model="form.type"><option value="ip">ip</option><option value="cidr">cidr</option></select>
        </div>
        <div><label>值</label><input v-model="form.value" placeholder="例如 192.168.1.10 或 10.0.0.0/24" /></div>
        <div><label>备注</label><input v-model="form.remark" /></div>
        <div><label>启用</label>
          <select v-model="form.enabled"><option :value="true">启用</option><option :value="false">停用</option></select>
        </div>
        <div class="shrink"><button class="primary" @click="add">添加</button></div>
      </div>
    </div>

    <div class="panel">
      <h2>白名单列表</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>ID</th><th>类型</th><th>值</th><th>备注</th><th>启用</th><th>创建时间</th><th>更新时间</th><th>操作</th></tr>
          </thead>
          <tbody>
            <tr v-for="item in items" :key="item.item_id">
              <td>{{ item.item_id }}</td>
              <td>{{ item.type }}</td>
              <td>{{ item.value }}</td>
              <td>{{ item.remark || '—' }}</td>
              <td><span class="badge" :class="item.enabled ? 'success' : 'low'">{{ item.enabled ? '启用' : '停用' }}</span></td>
              <td><TimeCell :value="item.created_at" /></td>
              <td><TimeCell :value="item.updated_at" /></td>
              <td>
                <button @click="toggle(item)">{{ item.enabled ? '停用' : '启用' }}</button>
                <button class="danger" style="margin-left: 6px" @click="remove(item)">删除</button>
              </td>
            </tr>
            <tr v-if="!items.length"><td colspan="8" class="muted">暂无白名单</td></tr>
          </tbody>
        </table>
      </div>
      <div class="muted" style="margin-top: 10px">说明：当前无白名单变更审计接口，因此不显示变更历史。</div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api } from '../api/client'
import type { WhitelistItem } from '../types'
import TimeCell from '../components/TimeCell.vue'

const items = ref<WhitelistItem[]>([])
const error = ref('')
const message = ref('')
const form = reactive({ type: 'ip', value: '', remark: '', enabled: true })

async function load() {
  error.value = ''
  try {
    const data = await api('/api/whitelist')
    items.value = data.items
  } catch (e: any) {
    error.value = `加载白名单失败：${e.message}`
  }
}

async function add() {
  error.value = ''
  message.value = ''
  try {
    await api('/api/whitelist', { method: 'POST', body: JSON.stringify(form) })
    form.value = ''
    form.remark = ''
    message.value = '已添加'
    await load()
  } catch (e: any) {
    error.value = `添加失败：${e.message}`
  }
}

async function toggle(item: WhitelistItem) {
  error.value = ''
  try {
    await api(`/api/whitelist/${item.item_id}`, { method: 'PUT', body: JSON.stringify({ enabled: !item.enabled }) })
    await load()
  } catch (e: any) {
    error.value = `更新失败：${e.message}`
  }
}

async function remove(item: WhitelistItem) {
  if (!confirm(`确认删除白名单 ${item.value}？`)) return
  error.value = ''
  try {
    await api(`/api/whitelist/${item.item_id}`, { method: 'DELETE' })
    message.value = '已删除'
    await load()
  } catch (e: any) {
    error.value = `删除失败：${e.message}`
  }
}

onMounted(load)
</script>

export const FEATURE_SCHEMA: string[] = [
  'Flow Duration',
  'Total Fwd Packets',
  'Total Backward Packets',
  'Total Length of Fwd Packets',
  'Total Length of Bwd Packets',
  'Fwd Packet Length Mean',
  'Bwd Packet Length Mean',
  'Fwd Packet Length Std',
  'Bwd Packet Length Std',
  'Flow Bytes/s',
  'Flow Packets/s',
  'Flow IAT Mean',
  'Flow IAT Std',
  'Fwd IAT Mean',
  'Fwd IAT Std',
  'SYN Flag Count',
  'ACK Flag Count',
  'FIN Flag Count',
  'RST Flag Count',
  'Destination Port',
  'Fwd Header Length',
  'Bwd Packet Length Max',
  'Flow IAT Max',
  'Init_Win_bytes_forward',
]

// 冻结标签映射（与后端 contracts.py 一致；界面展示原始标签，提交用 canonical_label）
export const RAW_TO_CANONICAL: Record<string, string> = {
  'BENIGN': 'BENIGN',
  'DoS Hulk': 'DOS_HULK',
  'DoS GoldenEye': 'DOS_GOLDENEYE',
  'DoS slowloris': 'DOS_SLOWLORIS',
  'DoS Slowhttptest': 'DOS_SLOWHTTPTEST',
  'DDoS': 'DDOS',
  'PortScan': 'PORTSCAN',
  'Web Attack \u2013 Brute Force': 'WEB_ATTACK_BRUTE_FORCE',
  'Web Attack \u2013 XSS': 'WEB_ATTACK_XSS',
  'Web Attack \u2013 Sql Injection': 'WEB_ATTACK_SQL_INJECTION',
  'Bot': 'BOT',
  'Infiltration': 'INFILTRATION',
  'FTP-Patator': 'FTP_PATATOR',
  'SSH-Patator': 'SSH_PATATOR',
  'Heartbleed': 'HEARTBLEED',
}

export const CANONICAL_LABELS: string[] = Object.values(RAW_TO_CANONICAL)
export const CANONICAL_TO_RAW: Record<string, string> = Object.fromEntries(
  Object.entries(RAW_TO_CANONICAL).map(([r, c]) => [c, r])
)

export interface DetectionItem {
  record_id: number
  batch_id?: number | null
  xgb_model_id?: number | null
  if_model_id?: number | null
  xgb_label: string
  xgb_confidence: number
  xgb_attack_score?: number | null
  if_raw_score: number
  if_anomaly_score: number
  if_is_anomaly: boolean
  risk_level: 'low' | 'medium' | 'high'
  hit_rule: number[]
  detect_time: string
  run_mode: 'simulated' | 'real'
  src_ip?: string | null
  dst_ip?: string | null
  src_port?: number | null
  dst_port?: number | null
  protocol?: string | null
}

export interface BanItem {
  ban_id: number
  detection_id: number | null
  ip: string
  risk_level: string
  reason: string
  status: 'active' | 'released'
  operator: 'auto' | 'manual'
  run_mode: 'simulated' | 'real'
  created_at: string
  absolute_expire_at: string | null
  released_at: string | null
}

export interface WhitelistItem {
  item_id: number
  type: 'ip' | 'cidr'
  value: string
  remark: string | null
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface FusionRuleItem {
  rule_id?: number
  name: string
  xgb_decision: 'any' | 'normal' | 'attack'
  if_decision: 'any' | 'normal' | 'anomaly'
  min_xgb_confidence: number | null
  min_if_anomaly_score: number | null
  attack_classes: string[]
  risk_level: 'low' | 'medium' | 'high'
  priority: number
  enabled: boolean
  updated_at?: string
}

export interface AuditItem {
  log_id: number
  action: string
  defense_rule_id: number | null
  ip: string
  result: 'success' | 'failed'
  detail: string | null
  operator: string
  run_mode: string
  created_at: string
}

export function formatUTC(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString()
}

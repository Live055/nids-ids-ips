// 统一 API 客户端：所有接口返回 {code, message, data}
export interface ApiResponse<T = any> {
  code: number
  message: string
  data: T
  // 兼容分页/数组返回
  items?: any[]
  total?: number
  page?: number
  page_size?: number
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T = any>(
  path: string,
  options: RequestInit = {},
  rawAll = false
): Promise<any> {
  const token = localStorage.getItem('nids_token') || ''
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string> || {}),
  }
  if (token) headers['Authorization'] = `Bearer ${token}`
  if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }
  const resp = await fetch(path, { ...options, headers })
  let body: any = null
  try {
    body = await resp.json()
  } catch {
    body = null
  }
  if (!resp.ok) {
    const msg = body?.message || body?.detail || `请求失败（HTTP ${resp.status}）`
    throw new ApiError(resp.status, typeof msg === 'string' ? msg : JSON.stringify(msg))
  }
  if (body && typeof body === 'object' && 'code' in body) {
    if (body.code !== 0) throw new ApiError(resp.status, body.message || '请求失败')
    return rawAll ? body.data : body.data
  }
  return body
}

export function qs(params: Record<string, any>): string {
  const s = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') s.append(k, String(v))
  }
  const text = s.toString()
  return text ? `?${text}` : ''
}

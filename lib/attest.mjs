/**
 * Key Attestation 吊销校验（离线优先）。
 *
 * 背景：Google 的硬件密钥证明靠设备 TEE 里的密钥签证书链。刷机圈会塞一份泄漏的
 * keybox.xml 让 attestation 继续「通过」。那些 keybox 里的证书很多已被 Google 吊销。
 *
 * 本模块做三件事：
 *   1. 解析 keybox.xml 里的证书（base64 DER → X509 → 序列号）
 *   2. 加载 Google 的吊销清单（entries: 序列号 → REVOKED/SUSPENDED）
 *   3. 比对，给出「这个 keybox 的证书是否已被吊销」
 *
 * 网络说明：android.googleapis.com 在部分网络不可达（本机实测 CONNECT_TIMEOUT）。
 * 所以默认离线：只做本地解析；吊销清单要么用 --attest-file 导入，要么等网络可达。
 * 拿不到清单时如实报「未校验」，不报「通过」。
 */
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
export const STATUS_URL = 'https://android.googleapis.com/attestation/status'
const CACHE = path.join(ROOT, 'cache', 'attest-status.json')

/** 从 keybox.xml 里抽出证书（base64 的 DER）。 */
export function parseKeybox(xml) {
  const out = []
  if (!xml || typeof xml !== 'string') return out
  const re = /<Certificate[^>]*>([\s\S]*?)<\/Certificate>/gi
  let m
  while ((m = re.exec(xml))) {
    const b64 = m[1].replace(/\s+/g, '')
    if (!b64) continue
    out.push(b64)
  }
  return out
}

/** base64 DER → 证书摘要。失败返回 null，不抛。 */
export function readCert(b64) {
  try {
    const der = Buffer.from(b64, 'base64')
    const cert = new crypto.X509Certificate(der)
    return {
      serial: cert.serialNumber.toUpperCase().replace(/[^0-9A-F]/g, ''),
      serialColon: cert.serialNumber.toUpperCase(),
      subject: cert.subject.replace(/\n/g, ' ').slice(0, 90),
      issuer: cert.issuer.replace(/\n/g, ' ').slice(0, 90),
      validFrom: cert.validFrom,
      validTo: cert.validTo,
      expiresSoon: (() => {
        const t = Date.parse(cert.validTo)
        return Number.isFinite(t) ? t - Date.now() < 90 * 86400_000 : false
      })(),
    }
  } catch {
    return null
  }
}

/** 把吊销清单规范化成 { SERIAL: STATE }。兼容有无冒号两种写法。 */
export function normalizeEntries(json) {
  const entries = json?.entries || {}
  const out = new Map()
  for (const [k, v] of Object.entries(entries)) {
    const key = String(k).toUpperCase().replace(/[^0-9A-F]/g, '')
    if (key) out.set(key, String(v).toUpperCase())
  }
  return out
}

/** 读缓存的清单。 */
export function loadCachedStatus() {
  try {
    const j = JSON.parse(fs.readFileSync(CACHE, 'utf8'))
    return { ok: true, source: `缓存 ${j.fetchedAt || '?'}`, entries: normalizeEntries(j), raw: j }
  } catch {
    return { ok: false, source: '无缓存', entries: new Map() }
  }
}

/**
 * 尝试联网拉取。不可达就返回 ok:false —— 调用方据此报「未校验」，而不是「通过」。
 * 支持镜像：DSH_ATTEST_URL 覆盖地址（自建代理/镜像）。
 */
export async function fetchStatus({ url = process.env.DSH_ATTEST_URL || STATUS_URL, timeoutMs = 12_000 } = {}) {
  try {
    const ac = new AbortController()
    const timer = setTimeout(() => ac.abort(), timeoutMs)
    const res = await fetch(url, { signal: ac.signal, headers: { Accept: 'application/json' } })
    clearTimeout(timer)
    if (!res.ok) return { ok: false, source: `HTTP ${res.status}`, entries: new Map() }
    const json = await res.json()
    const entries = normalizeEntries(json)
    try {
      fs.mkdirSync(path.dirname(CACHE), { recursive: true })
      fs.writeFileSync(CACHE, JSON.stringify({ fetchedAt: new Date().toISOString(), url, entries: Object.fromEntries(entries) }))
    } catch {
      /* 缓存写不了不影响本次结果 */
    }
    return { ok: true, source: `在线 ${new URL(url).host}`, entries }
  } catch (error) {
    return { ok: false, source: `不可达（${error.cause?.code || error.name}）`, entries: new Map() }
  }
}

/** 从文件导入清单（离线用）。 */
export function loadStatusFile(file) {
  try {
    const j = JSON.parse(fs.readFileSync(file, 'utf8'))
    return { ok: true, source: `文件 ${path.basename(file)}`, entries: normalizeEntries(j) }
  } catch (error) {
    return { ok: false, source: `读不了 ${file}：${error.message}`, entries: new Map() }
  }
}

/**
 * 主入口：给定 keybox 文本 + 可选的清单来源，返回校验结果。
 *
 * @param {string} xml          keybox.xml 内容（读不到就传空）
 * @param {{online?: boolean, file?: string}} [opts]
 */
export async function verifyKeybox(xml, opts = {}) {
  const certs = parseKeybox(xml).map(readCert).filter(Boolean)
  if (!certs.length) {
    return { state: 'skip', reason: xml ? 'keybox 里没有可解析的证书' : '读不到 keybox.xml（需要 root）', certs: [] }
  }

  let list
  if (opts.file) list = loadStatusFile(opts.file)
  else if (opts.online) list = await fetchStatus()
  else list = loadCachedStatus()
  if (!list.ok && opts.online === false) list = loadCachedStatus()

  const revoked = []
  const suspended = []
  if (list.ok) {
    for (const c of certs) {
      const st = list.entries.get(c.serial)
      if (!st) continue
      if (st.startsWith('REVOKED')) revoked.push(c)
      else if (st.startsWith('SUSPENDED')) suspended.push(c)
    }
  }

  const base = {
    certs,
    source: list.source,
    checked: list.ok,
    entries: list.entries.size,
  }
  if (!list.ok) {
    return { ...base, state: 'skip', reason: `吊销清单不可用（${list.source}），本次只解析了 ${certs.length} 张证书` }
  }
  if (revoked.length) {
    return { ...base, state: 'fail', reason: `${revoked.length} 张证书已被 Google 吊销：${revoked.map((c) => c.serialColon.slice(0, 23)).join(', ')}` }
  }
  if (suspended.length) {
    return { ...base, state: 'fail', reason: `${suspended.length} 张证书被暂停：${suspended.map((c) => c.serialColon.slice(0, 23)).join(', ')}` }
  }
  return { ...base, state: 'pass', reason: `${certs.length} 张证书均未出现在吊销清单（清单 ${base.entries} 条，来源 ${list.source}）` }
}

/** 给检查项用的同步包装：不联网时立即返回缓存结果。 */
export function verifyKeyboxSync(xml) {
  const certs = parseKeybox(xml).map(readCert).filter(Boolean)
  if (!certs.length) {
    return { state: 'skip', reason: xml ? 'keybox 里没有可解析的证书' : '读不到 keybox.xml（需要 root）', certs: [] }
  }
  const list = loadCachedStatus()
  if (!list.ok) {
    return { state: 'skip', reason: `已解析 ${certs.length} 张证书，但没有吊销清单（用 --attest 联网或 --attest-file 导入）`, certs, source: list.source }
  }
  const revoked = certs.filter((c) => (list.entries.get(c.serial) || '').startsWith('REVOKED'))
  const suspended = certs.filter((c) => (list.entries.get(c.serial) || '').startsWith('SUSPENDED'))
  if (revoked.length) return { state: 'fail', reason: `${revoked.length} 张证书已被吊销`, certs, source: list.source }
  if (suspended.length) return { state: 'fail', reason: `${suspended.length} 张证书被暂停`, certs, source: list.source }
  return { state: 'pass', reason: `${certs.length} 张证书均未吊销（清单 ${list.entries.size} 条）`, certs, source: list.source }
}

/**
 * 版本检查与自我更新。
 *
 * 做两件事：
 *   1. 比对：本地 package.json 的 version ↔ 仓库最新 release 的 tag，语义版本比较
 *   2. 更新：拉仓库 tarball → 覆盖本插件文件 → 备份旧版 → 提示重启引擎
 *
 * 设计取舍：
 *   · 只检查「版本号」，不下载、不执行任何远程代码逻辑；更新是整包文件替换
 *   · 结果缓存 12 小时（cache/update.json），避免每次启动都打一次 API
 *   · 网络不可达时返回 ok:false 并说明原因，绝不当成「已是最新」
 *   · 更新前备份到 backups/<版本>-<时间戳>/；失败可回滚
 *   · 更新后必须重启引擎才生效（运行中的模块还是旧的）
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const CACHE_DIR = path.join(ROOT, 'cache')
const CACHE_FILE = path.join(CACHE_DIR, 'update.json')
const BACKUP_DIR = path.join(ROOT, 'backups')
const CACHE_TTL = 12 * 3600_000

export const DEFAULT_REPO = 'Yangchengen-hub/dsh-go-native-check'
/** 仓库名：每次调用时读环境变量，便于测试与自建镜像。 */
export const repo = () => process.env.DSH_NATIVE_CHECK_REPO || DEFAULT_REPO
/** 兼容旧引用。 */
export const REPO = DEFAULT_REPO

/** 本地版本。 */
export function currentVersion() {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version || '0.0.0'
  } catch {
    return '0.0.0'
  }
}

/** 语义版本比较：a>b 返回 1，a<b 返回 -1，相等 0。 */
export function compareVersions(a, b) {
  const norm = (v) => String(v || '').replace(/^v/i, '').split(/[.\-+]/).map((x) => Number(x) || 0)
  const A = norm(a)
  const B = norm(b)
  for (let i = 0; i < Math.max(A.length, B.length); i += 1) {
    const x = A[i] || 0
    const y = B[i] || 0
    if (x > y) return 1
    if (x < y) return -1
  }
  return 0
}

function readCache() {
  try {
    const j = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'))
    if (!j.at || Date.now() - Date.parse(j.at) > CACHE_TTL) return null
    return j
  } catch {
    return null
  }
}

function writeCache(data) {
  try {
    fs.mkdirSync(CACHE_DIR, { recursive: true })
    fs.writeFileSync(CACHE_FILE, JSON.stringify({ ...data, at: new Date().toISOString() }))
  } catch {
    /* 写不了缓存不影响本次结果 */
  }
}

/**
 * 查最新版本。
 * @param {{force?: boolean, timeoutMs?: number}} [opts]
 */
export async function checkLatest(opts = {}) {
  const local = currentVersion()
  if (!opts.force) {
    const cached = readCache()
    if (cached) {
      return {
        ok: true,
        cached: true,
        current: local,
        latest: cached.latest,
        url: cached.url,
        updateAvailable: compareVersions(cached.latest, local) > 0,
        source: `缓存 ${cached.at}`,
      }
    }
  }
  try {
    const ac = new AbortController()
    const timer = setTimeout(() => ac.abort(), opts.timeoutMs ?? 12_000)
    const res = await fetch(`https://api.github.com/repos/${repo()}/releases/latest`, {
      signal: ac.signal,
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'dsh-go-native-check' },
    })
    clearTimeout(timer)
    if (!res.ok) return { ok: false, current: local, reason: `HTTP ${res.status}`, source: 'GitHub API' }
    const j = await res.json()
    const latest = String(j.tag_name || '').replace(/^v/i, '')
    if (!latest) return { ok: false, current: local, reason: '响应里没有 tag_name', source: 'GitHub API' }
    writeCache({ latest, url: j.html_url })
    return {
      ok: true,
      cached: false,
      current: local,
      latest,
      url: j.html_url,
      updateAvailable: compareVersions(latest, local) > 0,
      source: 'GitHub API',
    }
  } catch (error) {
    return { ok: false, current: local, reason: `不可达（${error.cause?.code || error.name}）`, source: 'GitHub API' }
  }
}

const COPY = ['lib', 'bin', 'skills', 'prompts', 'tools', 'docs', 'cordis.patch.yml', 'install.sh', 'README.md', 'LICENSE', 'CHANGELOG.md', 'SECURITY.md', 'CONTRIBUTING.md', 'package.json', 'integrity.json']

/**
 * 应用更新：下载 tarball → 备份 → 覆盖。
 *
 * 注意：这是在替换「正在运行的插件自己的文件」。替换完当前进程仍是旧模块，
 * 必须重启引擎才生效——返回值里会写明这一点。
 */
export async function applyUpdate({ timeoutMs = 120_000 } = {}) {
  const from = currentVersion()
  const info = await checkLatest({ force: true, timeoutMs: 12_000 })
  if (!info.ok) return { ok: false, reason: `查不到最新版本：${info.reason}` }
  if (!info.updateAvailable) return { ok: false, reason: `已是最新版本 v${from}`, upToDate: true }

  const tmp = path.join(CACHE_DIR, 'update')
  const tgz = path.join(tmp, 'pkg.tgz')
  try {
    fs.mkdirSync(tmp, { recursive: true })
    const ac = new AbortController()
    const timer = setTimeout(() => ac.abort(), timeoutMs)
    const res = await fetch(`https://codeload.github.com/${repo()}/tar.gz/refs/heads/main`, { signal: ac.signal })
    clearTimeout(timer)
    if (!res.ok) return { ok: false, reason: `下载失败 HTTP ${res.status}` }
    fs.writeFileSync(tgz, Buffer.from(await res.arrayBuffer()))
  } catch (error) {
    return { ok: false, reason: `下载失败：${error.cause?.code || error.name}` }
  }

  // 解包（用系统 tar，零依赖）
  const { execFileSync } = await import('node:child_process')
  const extract = path.join(tmp, 'x')
  try {
    fs.rmSync(extract, { recursive: true, force: true })
    fs.mkdirSync(extract, { recursive: true })
    execFileSync('tar', ['xzf', tgz, '-C', extract], { timeout: 60_000 })
  } catch (error) {
    return { ok: false, reason: `解包失败：${error?.message || error}` }
  }
  const inner = fs.readdirSync(extract).find((n) => fs.statSync(path.join(extract, n)).isDirectory())
  if (!inner) return { ok: false, reason: '解包后找不到包目录' }
  const src = path.join(extract, inner)

  // 备份
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  const backup = path.join(BACKUP_DIR, `${from}-${stamp}`)
  try {
    fs.mkdirSync(backup, { recursive: true })
    for (const item of COPY) {
      const p = path.join(ROOT, item)
      if (fs.existsSync(p)) fs.cpSync(p, path.join(backup, item), { recursive: true })
    }
  } catch (error) {
    return { ok: false, reason: `备份失败，已中止：${error?.message || error}` }
  }

  // 覆盖
  const written = []
  try {
    for (const item of COPY) {
      const s = path.join(src, item)
      if (!fs.existsSync(s)) continue
      const d = path.join(ROOT, item)
      fs.cpSync(s, d, { recursive: true, force: true })
      written.push(item)
    }
  } catch (error) {
    return { ok: false, reason: `写入失败（备份在 ${backup}）：${error?.message || error}`, backup }
  }

  const to = (() => {
    try {
      return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version
    } catch {
      return info.latest
    }
  })()
  return { ok: true, from, to, backup, files: written.length, restartRequired: true }
}

/** 回滚到指定备份。 */
export function rollback(backupPath) {
  try {
    for (const item of COPY) {
      const s = path.join(backupPath, item)
      if (!fs.existsSync(s)) continue
      fs.cpSync(s, path.join(ROOT, item), { recursive: true, force: true })
    }
    return { ok: true }
  } catch (error) {
    return { ok: false, reason: error?.message || String(error) }
  }
}

export function listBackups() {
  try {
    return fs
      .readdirSync(BACKUP_DIR)
      .filter((n) => fs.statSync(path.join(BACKUP_DIR, n)).isDirectory())
      .sort()
      .reverse()
  } catch {
    return []
  }
}

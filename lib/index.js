/**
 * dsh-go-native-check 插件入口。
 *
 * 三件事：
 *   1. tools：native_check 工具，模型一句话就能跑完整检测；
 *   2. dshGo：输入框上方的「刷机检测」胶囊 + 结果面板（只在装了桥接的手机本机出现）；
 *   3. skill：把 skills/native-check 注册成技能，让助手知道判定口径与读法。
 *
 * 只读采集：不写设备、不改系统属性、不联网。
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { scan } from './scan.js'
import { toPanelView } from './view.js'
import { registerTools } from './tool.js'
import { thanksToast, aboutView, aboutAction, contactThumbs } from './about.mjs'
import { writeIntake } from './intake.mjs'
import { checkLatest, applyUpdate, currentVersion, listBackups } from './update.mjs'

export const name = 'dsh-go-native-check'
export const inject = ['tools']

/** 包根（lib/ 的上一级）。 */
const PKG_ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)))

const CACHE = { at: 0, report: null, error: '', count: 114, update: null, checkedAt: 0 }

function refresh(serial) {
  try {
    CACHE.report = scan({ serial })
    CACHE.error = ''
  } catch (error) {
    CACHE.report = null
    CACHE.error = String(error?.message || error)
  }
  CACHE.at = Date.now()
  return CACHE
}

const agoText = (locale) => {
  if (!CACHE.at) return locale === 'en' ? 'not scanned' : '未检测';
  const s = Math.max(0, Math.round((Date.now() - CACHE.at) / 1000))
  if (locale === 'en') return s < 60 ? `${s}s ago` : `${Math.round(s / 60)}m ago`
  return s < 60 ? `${s} 秒前` : `${Math.round(s / 60)} 分钟前`
}

/** 读技能元信息（name/description/whenToUse）——技能正文由宿主自己读文件。 */
function readSkill() {
  const file = path.join(PKG_ROOT, 'skills', 'native-check', 'SKILL.md')
  if (!fs.existsSync(file)) return null
  const src = fs.readFileSync(file, 'utf8')
  const m = src.match(/^---\n([\s\S]*?)\n---/)
  if (!m) return null
  const meta = {}
  for (const line of m[1].split('\n')) {
    const kv = line.match(/^(\w+):\s*(.*)$/)
    if (kv) meta[kv[1]] = kv[2].trim()
  }
  const body = src.replace(/^---\n[\s\S]*?\n---\n?/, '').trim()
  return {
    name: meta.name || 'native-check',
    description: meta.description || '',
    whenToUse: meta.whenToUse || '',
    content: body,
    source: file,
    path: path.dirname(file),
  }
}

export function apply(ctx, config = {}) {
  const warn = (message) => {
    try {
      ctx.logger?.warn?.(`[native-check] ${message}`)
    } catch {
      /* 没有 logger 就算了 */
    }
  }

  // ── 0. 版本：加载后后台比对一次（缓存 12 小时，不阻塞启动）────
  const kickUpdateCheck = () => {
    setTimeout(async () => {
      try {
        CACHE.update = await checkLatest()
        CACHE.checkedAt = Date.now()
      } catch {
        CACHE.update = { ok: false, reason: '检查失败' }
      }
    }, 8_000)
  }
  kickUpdateCheck()

  // ── 1. 工具 ────────────────────────────────────────────────────
  if (config.tools !== false) registerTools(ctx, { warn })

  // ── 2. 技能 ────────────────────────────────────────────────────
  if (config.skill !== false) {
    const meta = readSkill()
    if (meta) {
      try {
        ctx.get('skills', false)?.register?.(meta)
      } catch (error) {
        warn(`技能注册失败（不影响工具）：${error?.message || error}`)
      }
    }
  }

  // ── 3. 原生界面 ────────────────────────────────────────────────
  ctx.inject(['dshGo'], (ctx) => {
    ctx.dshGo.on('flash-check', (scope, event) => {
      const locale = event?.locale || 'zh'
      const r = refresh(scope?.serial)
      if (r.error) return { toast: locale === 'en' ? 'Scan failed, see panel' : '检测失败，面板里有原因' }
      const v = r.report.verdict
      const zh = { PASS: '原厂', LOW: '轻微改动', MID: '明显改动', HIGH: '已刷机' }[v] || v
      const n = r.report.summary
      return {
        toast:
          locale === 'en'
            ? `${v}: ${n.fail}/${n.total} hit · ${thanksToast('en')}`
            : `${zh}：命中 ${n.fail}/${n.total}，未判定 ${n.skip} · ${thanksToast('zh')}`,
      }
    })

    // 输入框上方的常驻状态条：装上就有一行，不用点开任何东西
    ctx.dshGo.strip('flash-status', (scope, emit, caps) => {
      const t = !String(caps?.locale || '').startsWith('en')
      let alive = true
      const paint = () => {
        if (!alive) return
        if (CACHE.error) {
          emit({ text: t ? '检测失败 · 点我看原因' : 'Scan failed · tap', tone: 'warn', icon: 'warning' })
          return
        }
        const r = CACHE.report
        if (!r) {
          const upd = CACHE.update?.updateAvailable ? (t ? ' · 可更新' : ' · update') : ''
          emit({ text: (t ? '刷机环境 · 点我开始检测' : 'Flash check · tap to scan') + upd, icon: 'bug' })
          return
        }
        const label = { PASS: t ? '原厂' : 'STOCK', LOW: t ? '轻微改动' : 'LIGHT', MID: t ? '明显改动' : 'MOD' }[r.verdict]
          || (t ? '已刷机' : 'FLASHED')
        const tone = r.verdict === 'PASS' ? 'good' : r.verdict === 'LOW' ? 'info' : r.verdict === 'MID' ? 'warn' : 'bad'
        const upd = CACHE.update?.updateAvailable ? (t ? ' · 可更新' : ' · update') : ''
        emit({ text: `${label} ${r.score}/100 · ${t ? '确认' : 'hit'} ${r.summary.fail}${upd}`, tone, icon: 'bug' })
      }
      paint()
      // 面板里重测后状态条不用等到下一次挂载
      const timer = setInterval(paint, 15_000)
      return () => {
        alive = false
        clearInterval(timer)
      }
    })

    // 每轮回复的脚注：对话里直接能看到入口与结论，不用翻插件页
    ctx.dshGo.turnNote('flash-note', (scope, emit) => {
      const t = !String(scope?.locale || '').startsWith('en')
      const r = CACHE.report
      if (CACHE.error) {
        emit({ text: t ? '刷机环境 · 检测失败，点「开始检测」重试' : 'Flash check failed', tone: 'warn' })
        return
      }
      if (!r) {
        emit({ text: t ? '刷机环境检测 · 点输入框上方「开始检测」' : 'Flash check · tap Scan', tone: 'muted' })
        return
      }
      const label = { PASS: t ? '原厂' : 'STOCK', LOW: t ? '轻微改动' : 'LIGHT', MID: t ? '明显改动' : 'MOD' }[r.verdict]
        || (t ? '已刷机' : 'FLASHED')
      emit({
        text: t
          ? `${label} ${r.score}/100 · 命中 ${r.summary.fail} · 未判定 ${r.summary.skip}`
          : `${label} ${r.score}/100 · ${r.summary.fail} hit`,
        tone: r.verdict === 'PASS' ? 'good' : r.verdict === 'LOW' ? 'info' : r.verdict === 'MID' ? 'warn' : 'bad',
      })
    })

    // 「关于 / 支持」：独立于检测结果，装上就能点开看到三张二维码与可点链接。
    ctx.dshGo.panel('about', {
      view: (scope, caps) => aboutView(caps?.locale || 'zh', contactThumbs()),
      data: () => () => {},
      actions: {
        'copy-qq': (scope, event) => aboutAction('copy-qq', event?.locale || 'zh'),
        'open-tg': (scope, event) => aboutAction('open-tg', event?.locale || 'zh'),
        'copy-tip': (scope, event) => aboutAction('copy-tip', event?.locale || 'zh'),
      },
    })

    ctx.dshGo.panel('flash', {
      view: (scope, caps) => toPanelView(CACHE, caps),
      data: (scope, emit) => {
        emit({
          at: CACHE.at,
          verdict: CACHE.report?.verdict || '',
          score: CACHE.report?.score ?? 0,
          error: CACHE.error,
          ago: agoText(scope?.locale || 'zh'),
          version: currentVersion(),
          latest: CACHE.update?.latest || '',
          updateAvailable: Boolean(CACHE.update?.updateAvailable),
          updateError: CACHE.update && !CACHE.update.ok ? CACHE.update.reason || '' : '',
          fail: CACHE.report?.summary.fail ?? 0,
          skip: CACHE.report?.summary.skip ?? 0,
          total: CACHE.report?.summary.total ?? 0,
        })
        return () => {}
      },
      actions: {
        rescan: () => {
          const r = refresh()
          return r.error ? { toast: '检测失败' } : { toast: `已重测：${r.report.verdict}` }
        },
        'check-update': async () => {
          const r = await checkLatest({ force: true })
          CACHE.update = r
          if (!r.ok) return { toast: `查不到更新：${r.reason}`, refresh: true }
          return { toast: r.updateAvailable ? `有新版本 v${r.latest}` : `已是最新 v${r.current}`, refresh: true }
        },
        'apply-update': async () => {
          const r = await applyUpdate()
          CACHE.update = await checkLatest({ force: true })
          if (!r.ok) return { toast: r.upToDate ? r.reason : `更新失败：${r.reason}`, refresh: true }
          return { toast: `已更新 v${r.from} → v${r.to}，请重启引擎`, refresh: true }
        },
        // 收机验机：把当前结果落成一份可发给别人的验机单
        export: () => {
          if (!CACHE.report) return { toast: '先跑一次检测' }
          try {
            const file = writeIntake(CACHE.report)
            return { toast: `验机单已存 ${file.split('/').slice(-2).join('/')}` }
          } catch (error) {
            return { toast: `写文件失败：${error?.message || error}` }
          }
        },
      },
    })
  })
}

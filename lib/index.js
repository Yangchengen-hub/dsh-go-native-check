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

export const name = 'dsh-go-native-check'
export const inject = ['tools']

/** 包根（lib/ 的上一级）。 */
const PKG_ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)))

const CACHE = { at: 0, report: null, error: '', count: 80 }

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
      },
    })
  })
}

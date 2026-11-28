/**
 * 视图层：刷机环境检测的卡片。
 *
 * 两套：
 *   toToolCard(r)        工具卡（8 KiB / 40 组件 / 6 层，会被截断，所以要克制）
 *   toPanelView(cache)   面板（32 KiB / 120 组件 / 8 层，可以铺开）
 *
 * 设计稿（v2 样式）：
 *   · 字号四级：判定=display、层名=subtitle、证据=caption+mono、页脚=caption
 *   · 颜色只表达语义：绿=原厂、青=轻微、琥珀=明显、红=已刷机；未判定统一 muted
 *   · 用 card: surface / tinted 分出层次，padding 与 gap 控制留白
 *   · 命中项用 mono 显示 ID 与证据，扫一眼能对上手册里的条目
 */

import { brandFooterNodes } from './about.mjs'

const THEME = {
  PASS: { accent: 'green', tone: 'good', label: '原厂', en: 'STOCK', icon: 'check' },
  LOW: { accent: 'teal', tone: 'info', label: '轻微改动', en: 'LIGHT', icon: 'info' },
  MID: { accent: 'amber', tone: 'warn', label: '明显改动', en: 'MODIFIED', icon: 'warning' },
  HIGH: { accent: 'red', tone: 'bad', label: '已刷机', en: 'FLASHED', icon: 'warning' },
}

const isZh = (locale) => !String(locale || '').startsWith('en')
const themeOf = (v) => THEME[v] || THEME.MID

/** 一层的状态：用 tone + icon 表达，不在文案里塞符号（部分设备字体缺 ✖/✔，会画成方框）。 */
const layerTone = (l) => (l.fail > 0 ? 'bad' : l.skip >= l.total ? 'muted' : 'good')
const layerIcon = (l) => (l.fail > 0 ? 'warning' : l.skip >= l.total ? 'question' : 'check')

const clip = (s, n) => {
  const t = String(s || '').replace(/\s+/g, ' ').trim()
  return t.length > n ? `${t.slice(0, n - 1)}…` : t
}

/**
 * 顶部：判定 + 环形分数。
 *
 * 为什么不用 metric 堆字号：metric 的 style 由 App 保留（校验器会提示「此样式已忽略」），
 * 想做大字判定只能用 text + textStyle。所以左边是 text(display/bold) + caption，
 * 右边是 progress ring，两列按 3:2 分宽，窄屏也不会挤在一起。
 */
function headRow(r, t, compact) {
  const th = themeOf(r.verdict)
  return {
    type: 'row',
    style: { gap: 'M', align: 'end', columns: [3, 2] },
    children: [
      {
        type: 'stack',
        style: { gap: 'XS' },
        children: [
          { type: 'text', text: t ? '判定' : 'VERDICT', style: { size: 'caption', color: 'gray', weight: 'medium' } },
          { type: 'text', text: t ? th.label : th.en, style: { size: compact ? 'title' : 'display', weight: 'bold', color: th.accent } },
          { type: 'text', text: r.facts.device, style: { size: 'caption', color: 'gray', maxLines: 1 } },
        ],
      },
      {
        type: 'progress',
        value: r.score,
        max: 100,
        shape: 'ring',
        tone: th.tone,
        caption: `${t ? '风险分' : 'score'} ${r.score}/100`,
      },
    ],
  }
}

/** 四层一行一个：「✖ L1 引导链与系统镜像  1/24」。 */
function layerList(r, t) {
  return {
    type: 'list',
    items: r.layers.map((l) => ({
      title: `${l.id} ${l.name}`,
      // 一行说清：命中/总数 + 未判定数。故意不写 subtitle，工具卡要能在半屏内读完。
      trailing: l.skip ? `${l.fail}/${l.total} · ${t ? '未定' : 'skip'} ${l.skip}` : `${l.fail}/${l.total}`,
      tone: layerTone(l),
      icon: layerIcon(l),
    })),
  }
}

/** 命中项：mono 显示 ID，副标题放证据。 */
function hitList(items, t, limit) {
  return {
    type: 'list',
    items: items.slice(0, limit).map((i) => ({
      title: `${i.id} ${i.title}`,
      subtitle: clip(i.evidence, 90),
      tone: 'bad',
      icon: 'warning',
    })),
  }
}

/**
 * 工具卡：折叠时 root.title 是一句话结论；展开是「判定 + 四层 + 命中」。
 * 预算 8 KiB，所以证据激进截断、命中只放 3 条。
 */
export function toToolCard(r) {
  if (!r) return undefined
  const t = true
  const th = themeOf(r.verdict)
  const fails = r.items.filter((i) => i.state === 'fail')
  const children = [
    headRow(r, t, true),
    { type: 'divider' },
    { type: 'text', text: t ? '分层' : 'Layers', style: { size: 'caption', weight: 'semibold', color: 'gray' } },
    layerList(r, t),
  ]
  if (fails.length) {
    children.push({ type: 'divider' })
    children.push({ type: 'text', text: t ? `命中 ${fails.length} 项` : `${fails.length} hits`, style: { size: 'caption', weight: 'semibold', color: 'gray' } })
    children.push({
      type: 'list',
      items: fails.slice(0, 3).map((i) => ({
        title: `${i.id} ${i.title}`,
        subtitle: clip(i.evidence, 70),
        trailing: i.layer,
        tone: 'bad',
        icon: 'warning',
      })),
    })
    if (fails.length > 3) {
      children.push({ type: 'text', text: t ? `另有 ${fails.length - 3} 项，打开面板看全表` : `+${fails.length - 3} more in panel`, style: { size: 'caption', color: 'gray' } })
    }
  } else {
    children.push({
      type: 'callout',
      tone: 'good',
      text: t ? `四层全清：原厂状态（${r.summary.pass} 项通过${r.summary.skip ? `，${r.summary.skip} 项未判定` : ''}）` : `Clean: ${r.summary.pass} passed`,
    })
  }
  children.push({
    type: 'text',
    text: `${t ? '共' : ''} ${r.summary.total} 项 · ${t ? '命中' : 'fail'} ${r.summary.fail} · ${t ? '未判定' : 'skip'} ${r.summary.skip}${r.meta?.paranoid ? (t ? ' · 双采样' : ' · paranoid') : ''}`,
    style: { size: 'caption', color: 'gray' },
  })
  children.push(...brandFooterNodes('zh'))

  return {
    v: 2,
    type: 'stack',
    title: `${t ? th.label : th.en} · ${r.summary.fail}/${r.summary.total} · ${r.facts.device}`,
    accent: th.accent,
    style: { card: 'surface', padding: 'M', gap: 'S' },
    children,
  }
}

/** 面板：铺开的分层表 + 命中明细 + 未判定 + 引导链摘要。 */
export function toPanelView(cache, caps) {
  const t = isZh(caps?.locale)
  if (cache.error) {
    return {
      v: 2,
      type: 'stack',
      title: t ? '刷机环境' : 'Flash check',
      accent: 'amber',
      style: { card: 'surface', padding: 'M', gap: 'M' },
      children: [
        { type: 'callout', tone: 'warn', text: (t ? '没测成：' : 'Failed: ') + cache.error },
        { type: 'text', text: t ? '确认 ADB 通道连着手机，然后点下面重测。' : 'Check the ADB link, then rescan.', style: { size: 'caption', color: 'gray' } },
        { type: 'actions', items: [{ label: t ? '重测' : 'Rescan', action: 'rescan' }] },
      ],
    }
  }

  const r = cache.report
  if (!r) {
    const n = cache.count || 80
    return {
      v: 2,
      type: 'stack',
      title: t ? '刷机环境' : 'Flash check',
      accent: 'blue',
      style: { card: 'surface', padding: 'M', gap: 'M' },
      children: [
        { type: 'emptyState', title: t ? '还没跑过' : 'Not scanned yet', description: t ? `共 ${n} 项检查：引导链、提权与分区、刷机工具、环境一致性` : `${n} checks ready` },
        { type: 'actions', items: [{ label: t ? '开始检测' : 'Scan', action: 'rescan' }] },
      ],
    }
  }

  const th = themeOf(r.verdict)
  const fails = r.items.filter((i) => i.state === 'fail')
  const skips = r.items.filter((i) => i.state === 'skip')

  const children = [
    headRow(r, t, false),
    {
      type: 'keyValue',
      items: [
        { label: t ? '引导链' : 'Boot', value: `vbmeta ${r.facts.boot.vbmetaState} · locked ${r.facts.boot.flashLocked}` },
        { label: t ? '校验' : 'Verity', value: `${r.facts.boot.verityMode} · SELinux ${r.facts.boot.selinux}` },
        { label: t ? '系统' : 'Android', value: `${r.facts.android} · ${t ? '补丁' : 'patch'} ${r.facts.patch}` },
      ],
    },
    { type: 'divider' },
    { type: 'text', text: t ? '分层结论' : 'Layers', style: { size: 'subtitle', weight: 'semibold' } },
    {
      type: 'compare',
      items: r.layers.map((l) => ({
        title: `${l.id} ${l.short || l.name}`,
        badge: `${l.fail}/${l.total}`,
        rows: [
          [t ? '命中' : 'fail', String(l.fail)],
          [t ? '未判定' : 'skip', String(l.skip)],
          [t ? '权重' : 'weight', String(l.weight)],
        ],
      })),
    },
  ]

  if (fails.length) {
    children.push({ type: 'divider' })
    children.push({
      type: 'text',
      text: t ? `命中 ${fails.length} 项` : `${fails.length} hits`,
      style: { size: 'subtitle', weight: 'semibold' },
    })
    // 严重度摘要：三色数字，比四张分组卡更省地方
    const sev = { critical: 0, high: 0, medium: 0, low: 0 }
    for (const i of fails) sev[i.severity] = (sev[i.severity] || 0) + 1
    children.push({
      type: 'text',
      text: '',
      spans: [
        { text: `${t ? '致命' : 'crit'} ${sev.critical}`, color: 'red', weight: 'semibold' },
        { text: ` · ${t ? '高' : 'high'} ${sev.high}`, color: 'orange', weight: 'medium' },
        { text: ` · ${t ? '中' : 'mid'} ${sev.medium}`, color: 'amber', weight: 'medium' },
        { text: ` · ${t ? '低' : 'low'} ${sev.low}`, color: 'gray', weight: 'regular' },
      ],
      style: { size: 'caption' },
    })
    // 单列表按层顺序排，trailing 标层号——命中多时也能一屏滚完
    children.push({
      type: 'list',
      items: fails.slice(0, 30).map((i) => ({
        title: `${i.id} ${i.title}`,
        subtitle: clip(i.evidence, 80),
        trailing: i.layer,
        tone: 'bad',
        icon: 'warning',
      })),
    })
    if (fails.length > 30) {
      children.push({ type: 'text', text: t ? `另有 ${fails.length - 30} 项` : `+${fails.length - 30}`, style: { size: 'caption', color: 'gray' } })
    }
  } else {
    children.push({
      type: 'callout',
      tone: 'good',
      text: t ? `四层全清：这台设备处于原厂状态（${r.summary.pass} 项通过${r.summary.skip ? `，${r.summary.skip} 项未判定` : ''}）` : `All clean: ${r.summary.pass} passed`,
    })
  }

  if (skips.length) {
    children.push({ type: 'divider' })
    children.push({
      type: 'text',
      text: t ? `未判定 ${skips.length} 项（读不到，不计分）` : `${skips.length} skipped`,
      style: { size: 'subtitle', weight: 'semibold', color: 'gray' },
    })
    children.push({
      type: 'list',
      items: skips.slice(0, 12).map((i) => ({ title: `${i.id} ${i.title}`, subtitle: clip(i.evidence, 60), tone: 'muted' })),
    })
    if (skips.length > 12) {
      children.push({ type: 'text', text: t ? `另有 ${skips.length - 12} 项` : `+${skips.length - 12}`, style: { size: 'caption', color: 'gray' } })
    }
  }

  children.push({ type: 'divider' })
  children.push({
    type: 'text',
    text: `${cache.ago} · ${r.summary.total} 项 · ${r.meta?.ms ?? '?'}ms${r.meta?.paranoid ? (t ? ' · 双采样一致' : ' · paranoid') : ''}`,
    style: { size: 'caption', color: 'gray' },
  })
  children.push(...brandFooterNodes(t ? 'zh' : 'en'))
  children.push({ type: 'actions', items: [{ label: t ? '重测' : 'Rescan', action: 'rescan' }] })

  return {
    v: 2,
    type: 'stack',
    title: t ? '刷机环境检测' : 'Flash check',
    accent: th.accent,
    style: { card: 'surface', padding: 'M', gap: 'M' },
    children,
  }
}

export const ICON = { pass: '✔', fail: '✖', skip: '–' }
export { THEME }

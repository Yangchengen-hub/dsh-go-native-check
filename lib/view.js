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

import { brandFooterNodes, contactThumbs, CONTACTS, BRAND, PRODUCT } from './about.mjs'

const THEME = {
  PASS: { accent: 'green', tone: 'good', label: '原厂', en: 'STOCK', icon: 'check' },
  LOW: { accent: 'teal', tone: 'info', label: '轻微改动', en: 'LIGHT', icon: 'info' },
  MID: { accent: 'amber', tone: 'warn', label: '明显改动', en: 'MODIFIED', icon: 'warning' },
  HIGH: { accent: 'red', tone: 'bad', label: '已刷机', en: 'FLASHED', icon: 'warning' },
}

const isZh = (locale) => !String(locale || '').startsWith('en')

/** 版本与更新状态的一行文案。 */
function versionLine(cache, t) {
  const cur = cache.version || ''
  if (!cur) return null
  const u = cache.update
  if (u?.updateAvailable) {
    return { text: `v${cur} → 有新版本 v${u.latest}`, tone: 'warn', action: 'apply-update', actionLabel: t ? '更新' : 'Update' }
  }
  if (u && !u.ok) {
    return { text: `v${cur} · 查不到更新（${u.reason || '网络不可用'}）`, tone: 'muted', action: 'check-update', actionLabel: t ? '重试' : 'Retry' }
  }
  return { text: `v${cur} · 已是最新`, tone: 'muted', action: 'check-update', actionLabel: t ? '检查更新' : 'Check' }
}

/** root 形态的展示文案。 */
const ROOT_LABEL = {
  TEMP: { zh: '临时 root', en: 'TEMP root', tone: 'warn' },
  PERMANENT: { zh: '永久 root', en: 'PERM root', tone: 'bad' },
  BOTH: { zh: '临时 + 永久', en: 'TEMP + PERM', tone: 'bad' },
  NONE: { zh: '未发现 root', en: 'no root', tone: 'good' },
}
const rootOf = (r, t) => {
  const x = ROOT_LABEL[r?.root?.type]
  if (!x) return null
  // 形态 + 族名（只写确证/强的，辅助框架单独标）
  const fams = (r.root.families || []).filter((f) => f.kind !== 'auxiliary')
  const aux = (r.root.families || []).filter((f) => f.kind === 'auxiliary')
  // 卡片空间小：只写族短名，不标置信度（置信度在面板的表格里）
  const famText = fams.length ? fams.slice(0, 3).map((f) => f.short || f.name).join(' · ') : ''
  const auxText = aux.length ? ` + ${aux.length === 1 ? (aux[0].short || aux[0].name) : `${aux.length} 个隐藏框架`}` : ''
  return { text: `${t ? x.zh : x.en}${famText ? ` · ${famText}` : ''}${auxText}`, tone: x.tone }
}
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
  const rootInfo = rootOf(r, t)
  const children = [
    headRow(r, t, true),
    ...(rootInfo
      ? [{
          type: 'text',
          text: `${t ? 'root 形态' : 'Root'}: ${rootInfo.text}`,
          style: { size: 'caption', weight: 'semibold', color: rootInfo.tone === 'bad' ? 'red' : rootInfo.tone === 'warn' ? 'amber' : 'green' },
        }]
      : []),
    { type: 'divider' },
    { type: 'text', text: t ? '分层' : 'Layers', style: { size: 'caption', weight: 'semibold', color: 'gray' } },
    layerList(r, t),
  ]
  if (fails.length) {
    children.push({ type: 'divider' })
    children.push({ type: 'text', text: t ? `确认存在 ${fails.length} 项` : `${fails.length} confirmed`, style: { size: 'caption', weight: 'semibold', color: 'gray' } })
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
    // 欢迎卡：装好后点开就是这张，不用先跑检测。
    // 主按钮直接开扫；下面把联系方式也放上，第一次就能找到人。
    const thumbs = cache.thumbs || contactThumbs()
    const n = cache.count || 91
    const welcome = [
      { type: 'text', text: t ? `欢迎使用「${PRODUCT}」` : `Welcome to ${PRODUCT}`, style: { size: 'title', weight: 'bold' } },
      {
        type: 'text',
        text: t
          ? `点下面开始检测。${n} 项只读检查，约 15 秒；不改手机、不联网，读不到的项会如实标成「未判定」。`
          : `${n} read-only checks, about 15 seconds. Nothing is written to the device.`,
        style: { size: 'body', color: 'gray' },
      },
      { type: 'actions', items: [{ label: t ? '开始检测' : 'Start scan', action: 'rescan' }] },
      {
        type: 'text',
        text: t ? '检测完成后，输入框上方与每条回复的脚注都会显示结论。' : 'After the scan, the verdict also appears above the input box.',
        style: { size: 'caption', color: 'gray' },
      },
      { type: 'divider' },
      { type: 'text', text: t ? '找到我们' : 'Find us', style: { size: 'subtitle', weight: 'semibold' } },
      {
        type: 'row',
        style: { gap: 'M', align: 'end', columns: [1, 1] },
        children: [
          ...(thumbs['qq-group']
            ? [{ type: 'stack', style: { gap: 'XS' }, children: [
                { type: 'text', text: t ? `QQ 群 ${CONTACTS.qq.detail}` : `QQ ${CONTACTS.qq.detail}`, style: { size: 'caption', color: 'gray' } },
                { type: 'image', src: thumbs['qq-group'], alt: 'QQ 群二维码' },
              ] }]
            : []),
          ...(thumbs['telegram']
            ? [{ type: 'stack', style: { gap: 'XS' }, children: [
                { type: 'text', text: 'Telegram', style: { size: 'caption', color: 'gray' } },
                { type: 'image', src: thumbs['telegram'], alt: 'Telegram 二维码' },
              ] }]
            : []),
        ],
      },
      ...(versionLine(cache, t) ? [{ type: 'text', text: versionLine(cache, t).text, style: { size: 'caption', color: versionLine(cache, t).tone === 'warn' ? 'amber' : 'gray' } }] : []),
      ...brandFooterNodes(t ? 'zh' : 'en'),
    ]
    return {
      v: 2,
      type: 'stack',
      title: t ? '刷机环境检测' : 'Flash check',
      accent: 'indigo',
      style: { card: 'surface', padding: 'M', gap: 'M' },
      children: welcome,
    }
  }

  const th = themeOf(r.verdict)
  const fails = r.items.filter((i) => i.state === 'fail')
  const skips = r.items.filter((i) => i.state === 'skip')

  const rootInfo = rootOf(r, t)
  const children = [
    headRow(r, t, false),
    ...(rootInfo
      ? [{
          type: 'text',
          text: `${t ? 'root 形态' : 'Root'}: ${rootInfo.text}${r.root.type === 'BOTH' ? (t ? '（临时证据 + 永久证据都有）' : ' (both)') : ''}`,
          style: { size: 'caption', weight: 'semibold', color: rootInfo.tone === 'bad' ? 'red' : rootInfo.tone === 'warn' ? 'amber' : 'green' },
        }]
      : []),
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
  const ver = versionLine(cache, t)
  if (ver) {
    children.push({ type: 'text', text: ver.text, style: { size: 'caption', color: ver.tone === 'warn' ? 'amber' : 'gray' } })
  }
  children.push(...brandFooterNodes(t ? 'zh' : 'en'))
  children.push({
    type: 'actions',
    items: [
      { label: t ? '重测' : 'Rescan', action: 'rescan' },
      { label: t ? '导出验机单' : 'Export sheet', action: 'export' },
      ...(ver?.action ? [{ label: ver.actionLabel, action: ver.action }] : []),
    ],
  })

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

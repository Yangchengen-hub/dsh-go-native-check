/**
 * 品牌与联系方式：一处定义，报告、卡片、文档都从这里取。
 *
 * 为什么集中：致谢语和联系方式会同时出现在 Markdown 报告、面板卡、工具卡、
 * 技能书、README 五处。分散写一定会漂移（改了群号忘了改卡片）。
 */

export const BRAND = '极风工作室'
export const BRAND_EN = 'Jifeng Studio'
export const PRODUCT = '刷机环境检测'
export const PRODUCT_EN = 'Flash Environment Check'

/** 联系方式：真值只在这里写一次。 */
export const CONTACTS = {
  qq: { label: 'QQ 群', detail: '1083612300', name: '极风的聊天室' },
  telegram: { label: 'Telegram', detail: '@TELGRAMES' },
  wechat: { label: '微信赞赏码', detail: '自愿打赏，不影响任何功能' },
}

export const COPYRIGHT = `© 2026 ${BRAND}（${BRAND_EN}）· MIT License`

const isZh = (locale) => !String(locale || '').startsWith('en')

/** 报告结尾的致谢块（Markdown）。 */
export function thanksMarkdown(locale = 'zh') {
  if (!isZh(locale)) {
    return [
      '---',
      '',
      `**Thanks for using ${PRODUCT_EN}** by ${BRAND_EN}.`,
      '',
      `- QQ group: ${CONTACTS.qq.detail} (${CONTACTS.qq.name})`,
      `- Telegram: ${CONTACTS.telegram.detail}`,
      '- WeChat tip jar: `docs/contact/wechat-pay.jpg` (optional, never required)',
      '',
      `${COPYRIGHT}`,
    ].join('\n')
  }
  return [
    '---',
    '',
    `**感谢使用${BRAND}的「${PRODUCT}」** ｜ 开源公益 · 永久免费 · 不收集数据`,
    '',
    `- QQ 群：**${CONTACTS.qq.detail}**（${CONTACTS.qq.name}）· 在 App 里点「关于极风」可一键复制群号`,
    `- Telegram：[点我跳转 ${CONTACTS.telegram.detail}](${TG_URL})`,
    `- 微信赞赏码：${CONTACTS.wechat.detail} · 二维码见 [docs/contact/wechat-pay.jpg](docs/contact/wechat-pay.jpg)`,
    '',
    COPYRIGHT,
  ].join('\n')
}

/** 摘要（--brief）用的一行版。 */
export function thanksLine(locale = 'zh') {
  return isZh(locale)
    ? `— 感谢使用${BRAND}「${PRODUCT}」· QQ 群 ${CONTACTS.qq.detail} · TG ${CONTACTS.telegram.detail} · ${COPYRIGHT}`
    : `— ${BRAND_EN} · QQ ${CONTACTS.qq.detail} · TG ${CONTACTS.telegram.detail} · ${COPYRIGHT}`
}

/** 卡片的品牌页脚（v2 text，字小、灰、不抢注意力）。 */
export function brandFooterNodes(locale = 'zh') {
  const t = isZh(locale)
  return [
    { type: 'divider' },
    {
      type: 'text',
      text: t ? `感谢使用${BRAND}「${PRODUCT}」` : `Thanks for using ${PRODUCT_EN} by ${BRAND_EN}`,
      style: { size: 'caption', weight: 'medium', color: 'gray' },
    },
    {
      type: 'text',
      text: t
        ? `${CONTACTS.qq.label} ${CONTACTS.qq.detail} · ${CONTACTS.telegram.label} ${CONTACTS.telegram.detail}`
        : `QQ ${CONTACTS.qq.detail} · TG ${CONTACTS.telegram.detail}`,
      style: { size: 'caption', color: 'gray' },
    },
    { type: 'text', text: COPYRIGHT, style: { size: 'caption', color: 'gray' } },
  ]
}

/** 工具调用的 toast 文案（一句话，不啰嗦）。 */
export function thanksToast(locale = 'zh') {
  return isZh(locale) ? `感谢使用${BRAND}的产品 · QQ 群 ${CONTACTS.qq.detail}` : `${BRAND_EN} · QQ ${CONTACTS.qq.detail}`
}


/**
 * 联系方式的缩略图（data URL）。
 *
 * 为什么用缩略图而不是原图：视图面板总预算 32 KiB，三张 600px 原图 base64 合计 78 KiB，
 * 直接放会被 App 截断。docs/contact/thumbs/*.jpg 是 200px/q42 的版本，约 200×300，
 * 手机上扫二维码仍够用（对应物理约 400×600）。
 *
 * 读不到文件时返回空对象，卡片降级成纯文字 + 可点链接，不报错。
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
let THUMBS = null

export function contactThumbs() {
  if (THUMBS) return THUMBS
  THUMBS = {}
  for (const key of ['qq-group', 'telegram', 'wechat-pay']) {
    const file = path.join(ROOT, 'docs', 'contact', 'thumbs', `${key}.jpg`)
    try {
      THUMBS[key] = `data:image/jpeg;base64,${fs.readFileSync(file).toString('base64')}`
    } catch {
      THUMBS[key] = ''
    }
  }
  return THUMBS
}

/** QQ 群深链：手机 QQ 里可直接打开群资料页；不是 https，卡片里用复制群号兜底。 */
export const QQ_JOIN_URL = 'https://t.me/TELGRAMES'
export const TG_URL = 'https://t.me/TELGRAMES'

/**
 * 「关于 / 支持」面板：装上就能点开看到，不需要先跑检测。
 *
 * 版式：致谢信 → 三张二维码（可点）→ 版权。
 * 点击行为：Telegram 走 https 跳转；QQ 群复制群号（深链不是 https，App 的 link 效果只收 https）；
 * 微信赞赏码点按复制说明，图本身可以长按保存。
 */
export function aboutView(locale = 'zh', thumbs = {}) {
  const t = isZh(locale)
  const img = (key, alt, action) =>
    thumbs[key]
      ? { type: 'image', src: thumbs[key], alt, aspect: 'auto', action }
      : undefined

  const children = [
    {
      type: 'text',
      text: t ? `感谢使用「${PRODUCT}」` : `Thanks for using ${PRODUCT_EN}`,
      style: { size: 'title', weight: 'bold' },
    },
    {
      type: 'text',
      text: t
        ? `${BRAND}做的开源公益工具：91 项只读检查，帮你看清一台 Android 设备到底刷过没有。报告里的每一条都能指回原始证据，读不到的项目会如实标成「未判定」，不糊弄。永久免费、不收集数据、不需要关注任何账号。`
        : `A free, open-source 91-check read-only inspector by ${BRAND_EN}. Every hit points back to raw evidence; unreadable probes are reported as skipped, never as clean. No tracking, no account, no paywall.`,
      style: { size: 'body', color: 'gray' },
    },
    { type: 'divider' },
    {
      type: 'text',
      text: t ? '找到我们' : 'Find us',
      style: { size: 'subtitle', weight: 'semibold' },
    },
  ]

  // QQ 群
  children.push({
    type: 'text',
    text: t ? `QQ 群 ${CONTACTS.qq.detail}（${CONTACTS.qq.name}）` : `QQ group ${CONTACTS.qq.detail}`,
    style: { size: 'body', weight: 'medium' },
  })
  children.push({
    type: 'row',
    style: { gap: 'M', align: 'end', columns: [1, 1] },
    children: [
      ...(thumbs['qq-group']
        ? [{ type: 'stack', style: { gap: 'XS' }, children: [
            { type: 'text', text: t ? 'QQ 群' : 'QQ', style: { size: 'caption', color: 'gray' } },
            { type: 'image', src: thumbs['qq-group'], alt: 'QQ 群二维码' },
          ] }]
        : [{ type: 'text', text: t ? '（QQ 群二维码缺失）' : '(QR missing)', style: { size: 'caption', color: 'gray' } }]),
      ...(thumbs['telegram']
        ? [{ type: 'stack', style: { gap: 'XS' }, children: [
            { type: 'text', text: 'Telegram', style: { size: 'caption', color: 'gray' } },
            { type: 'image', src: thumbs['telegram'], alt: 'Telegram 二维码' },
          ] }]
        : [{ type: 'text', text: t ? '（Telegram 二维码缺失）' : '(QR missing)', style: { size: 'caption', color: 'gray' } }]),
    ],
  })
  children.push({
    type: 'actions',
    items: [
      { label: t ? '复制群号' : 'Copy group no.', action: 'copy-qq' },
      { label: t ? '打开 Telegram' : 'Open Telegram', action: 'open-tg' },
    ],
  })

  // 赞赏码
  children.push({ type: 'divider' })
  children.push({
    type: 'text',
    text: t ? '赞赏支持（自愿，不影响任何功能）' : 'Tip jar (optional, never required)',
    style: { size: 'subtitle', weight: 'semibold' },
  })
  if (thumbs['wechat-pay']) children.push({ type: 'image', src: thumbs['wechat-pay'], alt: '微信赞赏码' })
  children.push({
    type: 'actions',
    items: [{ label: t ? '复制赞赏说明' : 'Copy tip note', action: 'copy-tip' }],
  })

  children.push(...brandFooterNodes(locale))
  return {
    v: 2,
    type: 'stack',
    title: t ? '关于极风工作室' : `About ${BRAND_EN}`,
    accent: 'indigo',
    style: { card: 'surface', padding: 'M', gap: 'M' },
    children,
  }
}

/** 面板动作的处理结果。 */
export function aboutAction(action, locale = 'zh') {
  const t = isZh(locale)
  switch (action) {
    case 'copy-qq':
      return { copy: CONTACTS.qq.detail, toast: t ? '群号已复制' : 'Group number copied' }
    case 'open-tg':
      return { link: TG_URL, toast: t ? '正在打开 Telegram' : 'Opening Telegram' }
    case 'copy-tip':
      return {
        copy: t ? `微信赞赏码：docs/contact/wechat-pay.jpg（自愿打赏，不影响功能）` : 'WeChat tip jar: docs/contact/wechat-pay.jpg (optional)',
        toast: t ? '已复制说明' : 'Copied',
      }
    default:
      return { toast: t ? '没这个动作' : 'Unknown action' }
  }
}

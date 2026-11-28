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
    `**感谢使用${BRAND}的「${PRODUCT}」**`,
    '',
    `- ${CONTACTS.qq.label}：${CONTACTS.qq.detail}（${CONTACTS.qq.name}）`,
    `- ${CONTACTS.telegram.label}：${CONTACTS.telegram.detail}`,
    `- ${CONTACTS.wechat.label}：${CONTACTS.wechat.detail} → \`docs/contact/wechat-pay.jpg\``,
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

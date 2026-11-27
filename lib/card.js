/** 工具卡：把视图挂到 output.presentationMeta；任何异常都退化成「没有卡」。 */
export const VIEW_KEY = 'dsh-go/view'
export const CARD_MAX_BYTES = 8 * 1024

const bytes = (value) => {
  const text = JSON.stringify(value)
  return text === undefined ? 0 : Buffer.byteLength(text, 'utf8')
}

export function toolCard(build) {
  return (_args, value) => {
    try {
      const view = build(value)
      const text = JSON.stringify(view)
      if (text === undefined) return {}
      const cloned = JSON.parse(text)
      return bytes(cloned) > CARD_MAX_BYTES ? {} : { [VIEW_KEY]: cloned }
    } catch {
      return {}
    }
  }
}

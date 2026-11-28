/**
 * 工具：native_check —— 让模型一句话跑完 60 项检查。
 * 只读：scan() 只跑 adb 读命令，不写设备。
 */
import { scan, CHECKS } from './scan.js'
import { toolCard } from './card.js'
import { toToolCard } from './view.js'
import { BRAND, CONTACTS } from './about.mjs'

const RESULT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    verdict: { type: 'string' },
    score: { type: 'number' },
    device: { type: 'string' },
    summary: { type: 'string' },
    hits: { type: 'array', items: { type: 'string' } },
    skipped: { type: 'array', items: { type: 'string' } },
    brand: { type: 'string' },
    contact: { type: 'string' },
    report: { type: 'string' },
  },
}

export function registerTools(ctx, deps) {
  const tools = ctx.tools
  if (!tools || typeof tools.register !== 'function') return 0
  const warn = deps?.warn || (() => {})
  let last = null
  let count = 0

  const register = (definition) => {
    try {
      tools.register(definition)
      count += 1
    } catch (error) {
      warn(`工具 ${definition.name} 注册失败：${error?.message || error}`)
    }
  }

  register({
    name: 'flash_check',
    description:
      `刷机环境检测：判断本机是否已解锁 / 已刷机 / 已改机，共 ${CHECKS.length} 项分层检查——L1 引导链与系统镜像（40）、L2 提权与分区完整性（30）、L3 刷机工具与模块（20）、L4 环境一致性（10）。` +
      '只读采集 /proc/modules、ro.boot.* 引导链属性、各分区 fingerprint、/data/adb、su 通道、监听端口、进程、安装包、mount、recovery 与 OTA 痕迹，逐条返回 pass/fail/skip + 证据 + 处置。' +
      '读不到记 skip，不当成干净；paranoid 可双采样抓动态伪造。不改系统、不联网。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        serial: { type: 'string', description: 'adb 设备序列号；多台设备时必填，如 127.0.0.1:4786' },
        checks: { type: 'string', description: '只跑部分检查项，如 "L1"、"L1-02,L3-03"、"L2-*"；省略跑全部 60 项' },
        paranoid: { type: 'boolean', description: '双采样：连采两次比对属性与模块表，抓「动态伪造」（耗时翻倍，最严苛）' },
        brief: { type: 'boolean', description: '为 true 时只返回命中摘要，不返回逐条全表' },
      },
    },
    output: {
      schema: RESULT_SCHEMA,
      render: (_args, value) => [{ type: 'text', text: value.report }],
      presentationMeta: toolCard(() => (last ? toToolCard(last) : undefined)),
    },
    async execute(args) {
      const r = scan({ serial: args?.serial, checks: args?.checks, paranoid: args?.paranoid })
      last = r
      const hits = r.items.filter((i) => i.state === 'fail')
      return {
        verdict: r.verdict,
        score: r.score,
        device: r.facts.device,
        summary: `${r.summary.fail} 命中 / ${r.summary.pass} 通过 / ${r.summary.skip} 未判定（共 ${r.summary.total}）`,
        hits: hits.map((h) => `[${h.id}] ${h.title} — ${h.evidence}`),
        skipped: r.items.filter((i) => i.state === 'skip').map((i) => `[${i.id}] ${i.title} — ${i.evidence}`),
        brand: BRAND,
        contact: `${CONTACTS.qq.label} ${CONTACTS.qq.detail} · ${CONTACTS.telegram.label} ${CONTACTS.telegram.detail}`,
        report: args?.brief ? r.brief : r.markdown,
      }
    },
  })

  register({
    name: 'flash_check_list',
    description: `列出刷机环境检测的全部 ${CHECKS.length} 项清单（ID / 层 / 名称 / 性质 / 为什么能证明刷过 / 怎么查）。想知道「都查些什么」或要挑几条单独复跑时用。`,
    parameters: { type: 'object', additionalProperties: false, properties: {} },
    async execute() {
      return CHECKS.map((c) => `${c.id} [${c.layer}] ${c.title}（${c.severity}）— ${c.how}`).join('\n')
    },
  })

  return count
}

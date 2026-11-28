/**
 * 对外入口：采集 → 解析 → 逐条判定 → 出报告。
 *
 * paranoid（双采样）：同一台机器连采两次，比对属性与模块表。
 * 这是最严苛的一招——静态伪造改不掉「两次一致」这个约束。
 */
import { captureFacts, splitBlocks } from './parse.mjs'
import { evaluate, toMarkdown, toBrief } from './judge.mjs'
import { pickSerial, runCapture, TAG_NAMES } from './capture.mjs'
import { CHECKS, selectChecks } from './checks.mjs'
import { attachIntegrity } from './integrity.mjs'

export { splitBlocks, captureFacts } from './parse.mjs'
export { evaluate, toMarkdown, toBrief } from './judge.mjs'
export { CHECKS, LAYERS, selectChecks } from './checks.mjs'

/** 比对两次采样，返回差异列表（只比「不该变」的东西）。 */
function diffSamples(a, b) {
  const diffs = []
  const propsA = a.props || {}
  const propsB = b.props || {}
  for (const k of new Set([...Object.keys(propsA), ...Object.keys(propsB)])) {
    if (propsA[k] !== propsB[k]) diffs.push(`${k}: ${propsA[k] ?? '∅'} → ${propsB[k] ?? '∅'}`)
  }
  const fpA = JSON.stringify(a.partfp || {})
  const fpB = JSON.stringify(b.partfp || {})
  if (fpA !== fpB) diffs.push('分区 fingerprint 两次不同')
  const modA = [...(a.modules || [])].sort().join(',')
  const modB = [...(b.modules || [])].sort().join(',')
  if (modA !== modB) diffs.push('/proc/modules 两次不同')
  const pkgA = [...(a.packages || [])].sort().join(',')
  const pkgB = [...(b.packages || [])].sort().join(',')
  if (pkgA !== pkgB) diffs.push('第三方包列表两次不同')
  return diffs
}

/**
 * @param {{ serial?: string, timeoutMs?: number, adb?: string, checks?: string, paranoid?: boolean }} [opts]
 */
export function scan(opts = {}) {
  if (opts.adb) process.env.ADB = opts.adb
  const serial = pickSerial(opts.serial)
  const startedAt = Date.now()

  const raw = runCapture(serial, opts.timeoutMs)
  const facts = captureFacts(splitBlocks(raw, TAG_NAMES))

  if (opts.paranoid) {
    const raw2 = runCapture(serial, opts.timeoutMs)
    const facts2 = captureFacts(splitBlocks(raw2, TAG_NAMES))
    facts.paranoid = { diffs: diffSamples(facts, facts2), at: new Date().toISOString() }
  }

  const report = evaluate(facts, { checks: opts.checks })
  const ms = Date.now() - startedAt
  const meta = {
    serial,
    ms,
    at: new Date().toISOString(),
    paranoid: Boolean(opts.paranoid),
    adb: `${serial || 'default'} · ${ms}ms${opts.paranoid ? ' · 双采样' : ''}`,
  }
  const base = {
    ...report,
    meta,
    markdown: toMarkdown(report, meta),
    brief: toBrief(report),
  }
  // 防篡改：把结论摘要挂进 meta，并在 Markdown 末尾写校验注释
  const sealed = attachIntegrity(report, base.markdown)
  return { ...base, meta: { ...meta, digest: sealed.digest, schema: 1 }, markdown: sealed.markdown }
}

export const checksById = (spec) => selectChecks(spec)
export const checkCount = CHECKS.length

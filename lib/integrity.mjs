/**
 * 防篡改：报告摘要 + 代码自检。
 *
 * 两层：
 *   1. 每份报告带一个 sha256 摘要（Markdown 末尾的注释行 / JSON 的 meta.digest）。
 *      报告转手后可以用 `--verify` 校验「内容有没有被改过」。
 *   2. 代码清单 integrity.json：lib/ 与技能书的 sha256。`--selftest` 校验本机代码
 *      与发布时的清单是否一致——防止「工具被人改过，报告却是它出的」。
 *
 * 不承诺的东西：这不是数字签名（没有私钥），挡不住有意的重写再算一遍摘要。
 * 它挡的是「无痕改动」：改一个数字就留下摘要不一致的痕迹。
 */
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
export const SCHEMA = 1

const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex')

/** 规范化：只对「结论」算摘要，排除时间戳与渲染产物，否则每次跑都不一样。 */
export function canonical(report) {
  const pick = {
    verdict: report.verdict,
    score: report.score,
    layers: (report.layers || []).map((l) => ({ id: l.id, weight: l.weight, fail: l.fail, skip: l.skip, total: l.total })),
    items: (report.items || []).map((i) => ({ id: i.id, state: i.state, evidence: i.evidence })),
    cross: (report.cross?.results || []).map((r) => ({ id: r.id, state: r.state, evidence: r.evidence })),
    facts: report.facts,
  }
  return JSON.stringify(pick)
}

export function digestOf(report) {
  return sha(canonical(report))
}

/**
 * 在报告对象上挂摘要（meta 里），并在 Markdown 末尾写一行校验注释。
 *
 * 注释里放两个值：
 *   digest  结构化结论的摘要（判定/分数/每条状态与证据/交叉结论）
 *   body    这段 Markdown 正文本身的摘要
 * 只有 body 能在校验时重算比对——正文是渲染产物，反推不出 canonical JSON。
 * 两个都留着：digest 供程序比对，body 供「转手后有没有被改字」。
 */
export function attachIntegrity(report, markdown) {
  const digest = digestOf(report)
  const body = sha(markdown.trimEnd())
  report.meta = { ...(report.meta || {}), digest, body, schema: SCHEMA, tool: 'dsh-go-native-check' }
  const md = `${markdown.trimEnd()}\n\n<!-- dsh-go-native-check digest=sha256:${digest} body=sha256:${body} schema=${SCHEMA} -->\n`
  return { digest, body, markdown: md }
}

/** 校验一段 Markdown 报告：提取摘要 → 去掉摘要行 → 重算比对。 */
export function verifyMarkdown(text) {
  const src = String(text)
  // 兼容旧格式（只有 digest）：能读，但不判定正文
  const legacy = src.match(/<!-- dsh-go-native-check digest=sha256:([0-9a-f]{64}) schema=(\d+) -->/)
  const m = src.match(/<!-- dsh-go-native-check digest=sha256:([0-9a-f]{64}) body=sha256:([0-9a-f]{64}) schema=(\d+) -->/)
  if (!m) {
    if (legacy) {
      return { ok: true, legacy: true, digest: legacy[1], schema: Number(legacy[2]), note: '旧格式报告（无正文摘要），只能确认带摘要，无法确认正文未改。' }
    }
    return { ok: false, reason: '报告里没有摘要行（旧版，或被删掉了）' }
  }
  const [, digest, bodyHash, schema] = m
  const body = src.replace(m[0], '').trimEnd()
  const nowHash = sha(body)
  if (nowHash !== bodyHash) {
    return {
      ok: false,
      tampered: true,
      digest,
      expected: bodyHash,
      actual: nowHash,
      reason: '正文与摘要不符——报告在发出后被修改过',
    }
  }
  return { ok: true, digest, bodyHash, schema: Number(schema), note: '正文与摘要一致，未被修改。' }
}

/** 代码清单：lib/ 与技能书。 */
export function codeManifest() {
  const files = []
  const walk = (dir, rel = '') => {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name)
      const r = rel ? `${rel}/${name}` : name
      const st = fs.statSync(full)
      if (st.isDirectory()) walk(full, r)
      else if (/\.(m?js|md|json)$/.test(name) && !/^integrity\.json$/.test(name)) files.push(r)
    }
  }
  walk(path.join(ROOT, 'lib'), 'lib')
  const skill = path.join(ROOT, 'skills', 'native-check', 'SKILL.md')
  if (fs.existsSync(skill)) files.push('skills/native-check/SKILL.md')
  const manifest = {
    tool: 'dsh-go-native-check',
    schema: SCHEMA,
    generatedAt: new Date().toISOString(),
    files: {},
  }
  for (const f of files) manifest.files[f] = sha(fs.readFileSync(path.join(ROOT, f)))
  manifest.aggregate = sha(JSON.stringify(manifest.files))
  return manifest
}

/** 校验本机代码与清单是否一致。 */
export function verifyCode(manifestPath = path.join(ROOT, 'integrity.json')) {
  if (!fs.existsSync(manifestPath)) return { ok: false, reason: `没有清单：${manifestPath}（先跑 --manifest 生成）` }
  const saved = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
  const now = codeManifest()
  const changed = []
  const missing = []
  for (const [f, h] of Object.entries(saved.files || {})) {
    if (!(f in now.files)) {
      missing.push(f)
      continue
    }
    if (now.files[f] !== h) changed.push(f)
  }
  const added = Object.keys(now.files).filter((f) => !(f in (saved.files || {})))
  return {
    ok: changed.length === 0 && missing.length === 0,
    changed,
    missing,
    added,
    savedAggregate: saved.aggregate,
    nowAggregate: now.aggregate,
  }
}

export function writeManifest(target = path.join(ROOT, 'integrity.json')) {
  const m = codeManifest()
  fs.writeFileSync(target, `${JSON.stringify(m, null, 2)}\n`)
  return m
}

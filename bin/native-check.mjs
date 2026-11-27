#!/usr/bin/env node
/**
 * native-check：不装插件也能用的自检 CLI。
 *
 *   node bin/native-check.mjs                  # 逐条全表
 *   node bin/native-check.mjs --brief          # 只列命中
 *   node bin/native-check.mjs --checks L1      # 只跑一层
 *   node bin/native-check.mjs --checks L1-02,L3-03
 *   node bin/native-check.mjs --list           # 列出全部检查项
 *   node bin/native-check.mjs --json           # 机器可读
 *   node bin/native-check.mjs --serial 127.0.0.1:4786
 */
import { scan, CHECKS } from '../lib/scan.js'

const argv = process.argv.slice(2)
const flag = (name) => argv.includes(name)
const value = (name) => {
  const i = argv.indexOf(name)
  return i >= 0 ? argv[i + 1] : undefined
}

if (flag('--list')) {
  for (const c of CHECKS) {
    process.stdout.write(`${c.id.padEnd(6)} ${c.layer}  ${c.title}  （${c.severity}）\n`)
    process.stdout.write(`       怎么查：${c.how}\n`)
  }
  process.exit(0)
}

try {
  const r = scan({ serial: value('--serial'), checks: value('--checks') })
  if (flag('--json')) {
    const slim = {
      verdict: r.verdict,
      score: r.score,
      summary: r.summary,
      facts: r.facts,
      layers: r.layers.map((l) => ({ id: l.id, name: l.name, weight: l.weight, fail: l.fail, skip: l.skip, total: l.total })),
      items: r.items.map((i) => ({ id: i.id, layer: i.layer, state: i.state, title: i.title, evidence: i.evidence })),
    }
    process.stdout.write(`${JSON.stringify(slim, null, 2)}\n`)
  } else {
    process.stdout.write(`${flag('--brief') ? r.brief : r.markdown}\n`)
  }
  process.exit(r.verdict === 'PASS' || r.verdict === 'LOW' ? 0 : 2)
} catch (error) {
  process.stderr.write(`✖ ${error.message}\n`)
  process.exit(1)
}

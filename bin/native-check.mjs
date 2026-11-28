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
import fs from 'node:fs'
import { scan, CHECKS } from '../lib/scan.js'
import { verifyMarkdown, verifyCode, writeManifest } from '../lib/integrity.mjs'
import { fetchStatus, loadStatusFile, STATUS_URL } from '../lib/attest.mjs'
import { toIntake, writeIntake } from '../lib/intake.mjs'
import { checkLatest, applyUpdate, rollback, listBackups, currentVersion } from '../lib/update.mjs'

const argv = process.argv.slice(2)
const flag = (name) => argv.includes(name)
const value = (name) => {
  const i = argv.indexOf(name)
  return i >= 0 ? argv[i + 1] : undefined
}

if (flag('--check-update')) {
  const r = await checkLatest({ force: true })
  if (!r.ok) {
    process.stdout.write(`✖ 查不到更新：${r.reason}（当前 v${r.current}）\n`)
    process.exit(1)
  }
  process.stdout.write(`当前 v${r.current} · 最新 v${r.latest} · ${r.updateAvailable ? '有新版本' : '已是最新'}\n`)
  if (r.url) process.stdout.write(`  ${r.url}\n`)
  process.exit(0)
}

if (flag('--update')) {
  const r = await applyUpdate()
  if (!r.ok) {
    process.stdout.write(`✖ ${r.reason}\n`)
    process.exit(1)
  }
  process.stdout.write(`✔ 已更新 v${r.from} → v${r.to}（${r.files} 项文件）\n`)
  process.stdout.write(`  备份：${r.backup}\n`)
  process.stdout.write(`  下一步：重启 dsh-go 引擎，运行中的模块才会加载新代码\n`)
  process.exit(0)
}

if (flag('--rollback')) {
  const want = value('--rollback')
  const list = listBackups()
  if (!list.length) {
    process.stdout.write(`✖ 没有备份可回滚\n`)
    process.exit(1)
  }
  const target = want && want !== 'true' ? want : list[0]
  const r = rollback(target.includes('/') ? target : `backups/${target}`)
  if (!r.ok) {
    process.stdout.write(`✖ 回滚失败：${r.reason}\n`)
    process.exit(1)
  }
  process.stdout.write(`✔ 已回滚到 ${target}（重启引擎生效）\n`)
  process.exit(0)
}

if (flag('--attest') || value('--attest-file')) {
  const file = value('--attest-file')
  const r = file ? loadStatusFile(file) : await fetchStatus()
  if (!r.ok) {
    process.stdout.write(`✖ 吊销清单不可用：${r.source}\n`)
    process.stdout.write(`  离线用法：--attest-file <status.json>（自己下载后导入）\n`)
    process.stdout.write(`  默认地址：${STATUS_URL}（部分网络不可达，可用 DSH_ATTEST_URL 指定镜像）\n`)
    process.exit(1)
  }
  // 写进缓存，供检测项 L3-34 使用
  const fsx = await import('node:fs')
  const pathx = await import('node:path')
  const { fileURLToPath } = await import('node:url')
  const root = pathx.dirname(pathx.dirname(fileURLToPath(import.meta.url)))
  fsx.mkdirSync(pathx.join(root, 'cache'), { recursive: true })
  fsx.writeFileSync(
    pathx.join(root, 'cache', 'attest-status.json'),
    JSON.stringify({ fetchedAt: new Date().toISOString(), source: r.source, entries: Object.fromEntries(r.entries) }),
  )
  process.stdout.write(`✔ 吊销清单已缓存：${r.entries.size} 条（${r.source}）\n  重跑检测即可用 L3-34 比对 keybox 证书。\n`)
  process.exit(0)
}

if (flag('--manifest')) {
  const m = writeManifest()
  process.stdout.write(`✔ 已生成 integrity.json（${Object.keys(m.files).length} 个文件，聚合 ${m.aggregate.slice(0, 16)}…）\n`)
  process.exit(0)
}

if (flag('--selftest')) {
  const r = verifyCode()
  if (r.ok) {
    process.stdout.write(`✔ 代码自检通过（聚合 ${r.nowAggregate.slice(0, 16)}…）\n`)
    process.exit(0)
  }
  process.stdout.write('✖ 代码自检失败\n')
  if (r.changed?.length) process.stdout.write(`  被改动：${r.changed.join(', ')}\n`)
  if (r.missing?.length) process.stdout.write(`  已删除：${r.missing.join(', ')}\n`)
  if (r.added?.length) process.stdout.write(`  新增（清单外）：${r.added.join(', ')}\n`)
  if (r.reason) process.stdout.write(`  ${r.reason}\n`)
  process.exit(1)
}

if (flag('--verify')) {
  const file = value('--verify')
  if (!file) {
    process.stderr.write('✖ --verify 后面要跟报告文件路径\n')
    process.exit(1)
  }
  const r = verifyMarkdown(fs.readFileSync(file, 'utf8'))
  if (!r.ok) {
    process.stdout.write(`✖ ${r.reason}\n`)
    if (r.expected) {
      process.stdout.write(`  期望 sha256:${r.expected}\n  实际 sha256:${r.actual}\n`)
    }
    process.exit(1)
  }
  process.stdout.write(`✔ 未被修改（schema=${r.schema}）\n  digest sha256:${r.digest}\n  body   sha256:${r.bodyHash || '-'}\n  ${r.note}\n`)
  process.exit(0)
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
  } else if (flag('--intake')) {
    const dir = value('--intake')
    const written = writeIntake(r, dir)
    process.stdout.write(`✔ 验机单已生成：${written}\n`)
  } else {
    process.stdout.write(`${flag('--brief') ? r.brief : r.markdown}\n`)
  }
  process.exit(r.verdict === 'PASS' || r.verdict === 'LOW' ? 0 : 2)
} catch (error) {
  process.stderr.write(`✖ ${error.message}\n`)
  process.exit(1)
}

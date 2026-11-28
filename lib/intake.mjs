/**
 * 收机验机单：把一次检测固化成一份可以发给别人的文件。
 *
 * 用途：二手收机、送测、保修争议——需要一份「某年某月某日，这台机器是这个状态」的凭证。
 * 与普通报告的区别：
 *   · 只保留结论与证据，不铺 113 项明细（验机看结论，不看清单）
 *   · 带设备标识、时间戳、报告摘要（digest + body），可被 --verify 校验
 *   · 结尾留验机人签字与复核栏
 */
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { COPYRIGHT, BRAND } from './about.mjs'

const CHECK = '（未检出）'

/** 一行式设备标识：够识别，不写 IMEI/序列号。 */
function deviceLine(facts) {
  return [facts.device, `Android ${facts.android}`, `补丁 ${facts.patch}`].filter(Boolean).join(' · ')
}

/**
 * @param {any} report scan() 的返回值
 * @param {{at?: string, operator?: string}} [meta]
 */
export function toIntake(report, meta = {}) {
  const at = meta.at || new Date().toISOString()
  const fails = (report.items || []).filter((i) => i.state === 'fail')
  const skips = (report.items || []).filter((i) => i.state === 'skip')
  const root = report.root || {}
  const label = { PASS: '原厂', LOW: '轻微改动', MID: '明显改动', HIGH: '已刷机' }[report.verdict] || report.verdict
  const out = []

  out.push('# 刷机环境验机单')
  out.push('')
  out.push(`> ${BRAND} · 生成于 ${at}`)
  out.push('> 本单为**状态确认**，不是漏洞评估；「风险分」表示偏离原厂的程度。')
  out.push('')
  out.push('## 一、设备')
  out.push('')
  out.push(`- 机型：${deviceLine(report.facts)}`)
  out.push(`- 引导链：verifiedboot=${report.facts.boot.vbmetaState} · flash_locked=${report.facts.boot.flashLocked} · verity=${report.facts.boot.verityMode} · SELinux=${report.facts.boot.selinux}`)
  out.push(`- 采样：${report.summary.total} 项（确认存在 ${report.summary.fail} · 未见异常 ${report.summary.pass} · 未判定 ${report.summary.skip}）`)
  out.push('')
  out.push('## 二、结论')
  out.push('')
  out.push(`- 判定：**${label}**（风险分 ${report.score}/100）`)
  if (root.headline) out.push(`- root 判读：**${root.headline}**`)
  if (root.families?.length) {
    out.push('')
    out.push('| 方案 | 类型 | 置信度 |')
    out.push('|---|---|---|')
    for (const f of root.families) {
      const kind = { permanent: '永久', temporary: '临时', auxiliary: '辅助' }[f.kind] || f.kind
      const conf = { confirmed: '确证', strong: '强', weak: '弱' }[f.confidence] || f.confidence
      out.push(`| ${f.name} | ${kind} | ${conf} |`)
    }
  }
  out.push('')
  out.push('## 三、确认存在的项目')
  out.push('')
  if (fails.length) {
    out.push('| # | ID | 项目 | 证据 |')
    out.push('|---|---|---|---|')
    fails.forEach((f, i) => {
      out.push(`| ${i + 1} | ${f.id} | ${f.title} | ${String(f.evidence || '').replace(/\|/g, '\\|').slice(0, 90)} |`)
    })
  } else {
    out.push(CHECK)
  }
  out.push('')
  out.push('## 四、未能判定的项目')
  out.push('')
  if (skips.length) {
    out.push(`共 ${skips.length} 项因权限限制读不到（**不等于没有**，需要 root 侧复核）：`)
    out.push('')
    out.push(skips.map((s) => `- ${s.id} ${s.title}`).join('\n'))
  } else {
    out.push('（全部项均已判定）')
  }
  out.push('')
  if (report.cross) {
    const tag = { CONSISTENT: '一致', SUSPECT: '可疑', TAMPERED: '疑似篡改' }[report.cross.verdict] || report.cross.verdict
    out.push('## 五、交叉验证')
    out.push('')
    out.push(`结论：**${tag}**（${report.cross.conflicts} 条两源矛盾 / ${report.cross.results.length} 条规则）`)
    out.push('')
    out.push('| 规则 | 事实 | 结论 |')
    out.push('|---|---|---|')
    for (const r of report.cross.results) {
      const mark = { conflict: '矛盾', agree: '一致', skip: '未判定' }[r.state] || r.state
      out.push(`| ${r.id} | ${r.fact} | ${mark} |`)
    }
    out.push('')
  }
  out.push('## 六、复核与签字')
  out.push('')
  out.push('| 项 | 内容 |')
  out.push('|---|---|')
  out.push('| 检测时间 | ' + at + ' |')
  out.push('| 报告摘要 | ' + (report.meta?.digest ? `sha256:${String(report.meta.digest).slice(0, 32)}…` : '（无）') + ' |')
  out.push('| 检测人 | ' + (meta.operator || '（待填）') + ' |')
  out.push('| 复核人 | （待填） |')
  out.push('| 备注 | （待填） |')
  out.push('')
  out.push('> 复核方式：拿到本单的人可在同型设备上重跑 `node bin/native-check.mjs` 比对结论；')
  out.push('> 若本单数字被改过，`--verify` 会报「正文与摘要不符」。')
  out.push('')
  out.push('---')
  out.push('')
  out.push(COPYRIGHT)
  return out.join('\n')
}

/** 写文件：默认 ~/Download/DSH-Go/（手机上的下载目录），返回绝对路径。 */
export function writeIntake(report, dir) {
  // 手机上的产出统一放 /sdcard/Download/DSH-Go（AGENTS.md 约定）；没有就退回 home
  const sdcard = '/sdcard/Download/DSH-Go'
  const fallback = path.join(os.homedir(), 'Download', 'DSH-Go')
  const base = dir || (fs.existsSync('/sdcard/Download') ? sdcard : fallback)
  const target = base
  fs.mkdirSync(target, { recursive: true })
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  const file = path.join(target, `验机单-${stamp}.md`)
  fs.writeFileSync(file, toIntake(report))
  return file
}

/**
 * 判定层：跑刷机环境检查表，出逐条结果 + 分层结论 + 评分。
 *
 * 评分口径（刻意保持简单可解释）：
 *   每层有一个「层权重」，层内只要有 ≥1 条 fail，就计满该层权重；同层不叠加。
 *   理由：L1 任意一条（内核模块、ro.secure=0、verity 关掉）都足以单独定性，
 *   给「命中 3 条算 3 倍」会让报告看起来像积分游戏，而不是风险判断。
 *
 * skip（读不到）不计分，但必须在报告里出现——把「读不到」当「干净」是最常见的误判。
 */
import { CHECKS, LAYERS, selectChecks } from './checks.mjs'
import { crossValidate, crossSummary } from './crosscheck.mjs'
import { rootProfile } from './family.mjs'
import { thanksMarkdown, thanksLine } from './about.mjs'

const SEVERITY_ACTION = {
  critical: '足以单独判定「已刷机/已改机」：先停进程与端口，再卸模块或刷回官方镜像，重启后复测。',
  high: '属刷机环境痕迹：优先处理，处理后必须复测确认该 ID 转为 pass。',
  medium: '单独不致命，但会与其它项叠加；顺手清掉性价比最高。',
  low: '环境噪声：调试开关一类，自测前关掉即可。',
}

const SEVERITY_TONE = { critical: 'bad', high: 'bad', medium: 'warn', low: 'info' }

const LAYER_ACTION = {
  L1: '引导链/镜像层无法从用户态关掉：卸模块 → 重启 → 仍异常就刷回官方镜像并重新上锁。',
  L2: '提权与分区层：关授权/停守护进程 → 卸管理器 → 清 /data/adb 与 /data/local/tmp → 确认各分区回到 ro。',
  L3: '工具与模块层：卸掉刷机工具包与模块，退进程；只留自测必需的那一个。',
  L4: '一致性问题：改机类属性无法「修回去」，只能回官方镜像；调试类（USB 调试、代理、VPN）手动关掉。',
}

/**
 * root 形态判定：临时 / 永久 / 两者 / 未发现。
 *
 * 分两组 ID：
 *   永久方案（Magisk/KSU/APatch 常驻）：内核模块、框架目录、授权 db、守护进程、管理器包、模块目录
 *   临时方案（重启即消失）：隐蔽 su、tmp 工具链、tmp 内模块与模板、tmpfs 覆盖、root 非系统进程、ptrace、su socket、近期写入
 * 两组各按「是否命中」计，不按数量——命中一条就足以说明这类方案用过。
 */
const PERM_IDS = ['L1-02', 'L1-03', 'L2-01', 'L2-04', 'L2-05', 'L2-06', 'L3-05', 'L3-10', 'L3-11']
const TEMP_IDS = ['L1-29', 'L2-11', 'L2-17', 'L2-18', 'L2-19', 'L2-20', 'L2-21', 'L2-22', 'L3-29']

function rootShape(items) {
  const hit = (id) => items.some((i) => i.id === id && i.state === 'fail')
  const perm = PERM_IDS.filter(hit)
  const temp = TEMP_IDS.filter(hit)
  const type = perm.length && temp.length ? 'BOTH' : perm.length ? 'PERMANENT' : temp.length ? 'TEMP' : 'NONE'
  return { type, permanent: perm, temporary: temp }
}

export function evaluate(facts, opts = {}) {
  const checks = opts.checks ? selectChecks(opts.checks) : CHECKS
  // 先跑交叉验证：检查项里的交叉条目直接读 facts.cross 的结论，避免重复执行
  facts.cross = crossValidate(facts)
  const items = []
  const missing = new Set(facts.missing || [])
  for (const c of checks) {
    // 主探针没回来的项直接判 skip：读不到 ≠ 干净。
    // 探针名从 how 的第一个大写词取（约定写法 "TAG → ..."），这样加检查项不用额外声明字段。
    const probe = (c.how.match(/^[A-Z0-9_]+/) || [])[0]
    let r
    if (probe && missing.has(probe)) {
      r = { state: 'skip', evidence: `探针 ${probe} 未返回数据（命令失败或权限受限）` }
    } else {
      try {
        r = c.run(facts) || {}
      } catch (error) {
        r = { state: 'skip', evidence: `检查器异常：${error?.message || error}` }
      }
    }
    const state = r.state === 'fail' || r.state === 'pass' ? r.state : 'skip'
    items.push({
      id: c.id,
      layer: c.layer,
      title: c.title,
      severity: c.severity,
      state,
      evidence: r.evidence || '',
      why: c.why,
      how: c.how,
      // 有具体处置就用具体的（路径/包名/命令），没有才用层级模板
      fix: c.fix || '',
      action: state === 'fail' ? `${c.fix ? c.fix : LAYER_ACTION[c.layer] + ' ' + SEVERITY_ACTION[c.severity]}` : '',
    })
  }

  const layers = Object.keys(LAYERS).map((id) => {
    const own = items.filter((i) => i.layer === id)
    const fails = own.filter((i) => i.state === 'fail')
    return {
      id,
      name: LAYERS[id].name,
      short: LAYERS[id].short || LAYERS[id].name,
      weight: LAYERS[id].weight,
      total: own.length,
      fail: fails.length,
      skip: own.filter((i) => i.state === 'skip').length,
      hit: fails.length > 0,
      items: own,
    }
  })

  const shape = rootShape(items)
  // 族级识别：在「临时/永久」之上给出具体方案与置信度
  const profile = rootProfile(facts, shape)
  const root = { ...shape, ...profile, confirmedIds: profile.confirmed }
  const score = layers.reduce((acc, l) => (l.hit ? acc + l.weight : acc), 0)
  // 交叉验证有冲突时，判定不能被单项分数「洗白」：两源矛盾说明有人主动动过手
  let verdict = score === 0 ? 'PASS' : score < 20 ? 'LOW' : score < 50 ? 'MID' : 'HIGH'
  const cross = facts.cross
  if (cross && cross.conflicts >= 2) verdict = 'HIGH'
  else if (cross && cross.conflicts === 1 && (verdict === 'PASS' || verdict === 'LOW')) verdict = 'MID'
  const summary = {
    pass: items.filter((i) => i.state === 'pass').length,
    fail: items.filter((i) => i.state === 'fail').length,
    skip: items.filter((i) => i.state === 'skip').length,
    total: items.length,
  }

  const factsOut = {
    device: `${facts.props['ro.product.brand'] || '?'} ${facts.props['ro.product.model'] || '?'}`,
    android: `${facts.props['ro.build.version.release'] || '?'} (SDK ${facts.props['ro.build.version.sdk'] || '?'})`,
    patch: facts.props['ro.build.version.security_patch'] || '?',
    build: facts.props['ro.build.display.id'] || '?',
    boot: {
      vbmetaState: facts.props['ro.boot.verifiedbootstate'] || '?',
      flashLocked: facts.props['ro.boot.flash.locked'] || '?',
      verityMode: facts.props['ro.boot.veritymode'] || '?',
      selinux: facts.selinux || '?',
    },
    counts: {
      modules: facts.modules.length,
      packages: facts.packages.length,
      processes: facts.procs.length,
      ports: facts.ports.length,
    },
    listen: facts.ports,
    missingProbes: facts.missing || [],
  }

  return { verdict, score, layers, items, summary, facts: factsOut, cross, root }
}

/** 完整报告：逐条列，不省略——用户要的就是「一条一条」。 */
export function toMarkdown(report, meta = {}) {
  const tag = { PASS: '原厂', LOW: '轻微改动', MID: '明显改动', HIGH: '已刷机' }[report.verdict] || report.verdict
  const icon = { pass: '✔', fail: '✖', skip: '–' }
  const out = []
  out.push(`# 刷机环境检测 · ${tag}（风险分 ${report.score}/100）`)
  out.push('')
  out.push('> **这是状态确认，不是漏洞评估。** 报告只回答「这台设备上确实有什么」，不给漏洞定级——')
  out.push('> 「风险分」表示偏离原厂的程度，不是安全等级，也不代表存在可被利用的漏洞。')
  out.push('')
  out.push(`- 设备：${report.facts.device} · Android ${report.facts.android} · 补丁 ${report.facts.patch}`)
  out.push(`- 版本：${report.facts.build}`)
  out.push(`- 引导：verifiedboot=${report.facts.boot.vbmetaState} · flash_locked=${report.facts.boot.flashLocked} · verity=${report.facts.boot.verityMode} · SELinux=${report.facts.boot.selinux}`)
  if (meta.adb) out.push(`- 通道：${meta.adb}`)
  if (report.root) {
    out.push(`- root 判读：**${report.root.headline}**`)
    if (report.root.families?.length) {
      const conf = { confirmed: '确证', strong: '强证据' }
      out.push('')
      out.push('### root 方案识别')
      out.push('')
      out.push('| 方案 | 类型 | 置信度 | 证据（维度: 命中值） |')
      out.push('|---|---|---|---|')
      for (const fam of report.root.families) {
        const kind = { permanent: '永久', temporary: '临时', auxiliary: '辅助' }[fam.kind] || fam.kind
        out.push(`| ${fam.name} | ${kind} | ${conf[fam.confidence] || fam.confidence} | ${fam.marks.map((m) => `${m.dim}: \`${m.value}\``).join('；').replace(/\|/g, '\\|')} |`)
      }
      out.push('')
    }
    const bits = []
    if (report.root.temporary.length) bits.push(`临时检查项 ${report.root.temporary.join('/')}`)
    if (report.root.permanent.length) bits.push(`永久检查项 ${report.root.permanent.join('/')}`)
    if (bits.length) out.push(`> ${bits.join(' · ')}`)
  }
  out.push(`- 采样：${report.summary.total} 项检查（确认存在 ${report.summary.fail} · 未见异常 ${report.summary.pass} · 未判定 ${report.summary.skip}）`)
  out.push('')
  const fails = report.items.filter((i) => i.state === 'fail')
  if (fails.length) {
    out.push('## 确认清单：这台设备上确实有这些')
    out.push('')
    out.push('| # | 确认存在 | 在哪里（证据） | 它是什么 | 对症处置 |')
    out.push('|---|---|---|---|---|')
    fails.forEach((f, idx) => {
      const first = String(f.why || '').split('。')[0]
      const what = first.length > 58 ? `${first.slice(0, 57)}…` : first
      out.push(
        `| ${idx + 1} | **${f.id} ${f.title}** | ${String(f.evidence || '').replace(/\|/g, '\\|').slice(0, 80)} | ${what} | ${String(f.action || '').replace(/\|/g, '\\|').slice(0, 70)}${String(f.action || '').length > 70 ? '…' : ''} |`,
      )
    })
    out.push('')
    out.push(`> 以上 ${fails.length} 项都是「确认存在」，不是「疑似」。每一条都能按「在哪里」那一列自己复核。`)
    out.push('')
  }

  if (report.cross) {
    const tagCross = { CONSISTENT: '一致', SUSPECT: '可疑', TAMPERED: '疑似篡改' }[report.cross.verdict] || report.cross.verdict
    out.push(`## 交叉验证 · ${tagCross}`)
    out.push('')
    out.push(`> ${crossSummary('zh')}`)
    out.push('')
    out.push('| 规则 | 事实 | 结论 | 证据 |')
    out.push('|---|---|---|---|')
    for (const r of report.cross.results) {
      const mark = r.state === 'conflict' ? '✖ 矛盾' : r.state === 'agree' ? '✔ 一致' : '– 未判定'
      out.push(`| ${r.id} | ${r.fact} | ${mark} | ${r.evidence.replace(/\|/g, '\\|')} |`)
    }
    out.push('')
  }
  out.push('## 分层结论')
  for (const l of report.layers) {
    const head = l.hit ? `确认 ${l.fail}/${l.total}` : `${l.total} 项无异常`
    const skipNote = l.skip ? `，${l.skip} 项未判定` : ''
    out.push(`- **${l.id} ${l.name}**（权重 ${l.weight}）${head}${skipNote}`)
  }
  out.push('')
  for (const l of report.layers) {
    out.push(`## ${l.id} ${l.name} · ${l.fail}/${l.total}`)
    out.push('')
    for (const it of l.items) {
      out.push(`- ${icon[it.state]} **${it.id} ${it.title}**${it.state === 'fail' ? '（确认存在）' : it.state === 'skip' ? '（未判定）' : ''}`)
      if (it.evidence) out.push(`  - 证据：${it.evidence}`)
      if (it.state === 'fail') out.push(`  - 处置：${it.action}`)
      if (it.state === 'skip') out.push('  - 未判定：该项读不到，不计分；需要判定时按「怎么查」那段手动补一次')
    }
    out.push('')
  }
  if (report.summary.fail === 0) {
    out.push('> 四层全清：引导链、提权与分区、刷机工具、环境一致性都没有命中，这台设备处于原厂状态。')
    out.push(`> ${report.summary.skip ? `另有 ${report.summary.skip} 项因权限受限未判定，见上表「–」项。` : '全部检查项均已判定。'}`)
  } else {
    out.push('> 处置顺序：先停运行时（进程/端口）→ 再卸包/卸模块 → 清 /data/adb 与 tmp 残留 → 最后刷回官方镜像并上锁。')
    out.push('> 改完必须重跑：不重测等于没改。')
  }
  out.push('')
  out.push('> 只读采集：不写 /data、不改系统属性、不关 SELinux、不联网。')
  out.push('')
  out.push(thanksMarkdown(meta.locale || 'zh'))
  return out.join('\n')
}

/** 紧凑版：只列命中 + 分层，给聊天里贴。 */
export function toBrief(report, locale = 'zh') {
  const icon = { pass: '✔', fail: '✖', skip: '–' }
  const out = []
  const tag = { PASS: '原厂', LOW: '轻微改动', MID: '明显改动', HIGH: '已刷机' }[report.verdict] || report.verdict
  const rootLabel = report.root
    ? `${({ TEMP: '临时', PERMANENT: '永久', BOTH: '临时+永久', NONE: '无 root' })[report.root.type]}${report.root.families?.filter((x) => x.kind !== 'auxiliary').map((x) => `·${x.name}${x.confidence === 'confirmed' ? '✓' : ''}`).join('') || ''}`
    : ''
  out.push(`**${tag} · ${report.score}/100** — ${report.facts.device} · Android ${report.facts.android}${rootLabel ? ` · ${rootLabel}` : ''}`)
  for (const l of report.layers) {
    const fails = l.items.filter((i) => i.state === 'fail')
    out.push(`${l.hit ? '✖' : '✔'} ${l.id} ${l.name}：${l.hit ? `确认 ${fails.length} 条` : '无异常'}${l.skip ? `（${l.skip} 未判定）` : ''}`)
    for (const f of fails) out.push(`  ${icon.fail} ${f.id} ${f.title} — ${f.evidence}`)
  }
  out.push('')
  out.push(thanksLine(locale))
  return out.join('\n')
}

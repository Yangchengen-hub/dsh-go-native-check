/**
 * root 方案识别：从「临时/永久」二分类，升级到「具体是哪一族 + 置信度」。
 *
 * 为什么要做到族级：
 *   「已刷机」不足以支撑判断。Magisk、KernelSU、APatch、SukiSU、纯 exploit 临时提权，
 *   这五种的处置方式、残留位置、复测重点都不同。给出族名 + 证据，才谈得上专业。
 *
 * 置信度口径（三条线，刻意保守）：
 *   confirmed  同一族有 ≥2 条**不同维度**的证据（如内核模块 + 管理器包，或 /data/adb 目录 + 守护进程）
 *   strong     只有 1 条直接证据（族特征明确，但孤证）
 *   weak       只有间接线索（如 tmp 里的 .ko 但认不出是哪一族）
 *
 * 不猜：认不出就报 unknown，不硬塞给某个族。
 */

/** 每一族的指纹。marks 里每条命中都算一条证据，维度不同才算独立。 */
const FAMILIES = [
  {
    id: 'kernelsu',
    short: 'KernelSU',
    name: 'KernelSU',
    kind: 'permanent',
    tests: [
      { dim: '内核模块', re: /^(kernelsu|ksu)([_\-]|$)/i, on: 'modules' },
      { dim: '/data/adb', re: /\/data\/adb\/ksu/i, on: 'adbDirs' },
      { dim: '守护进程', re: /^ksud$/i, on: 'procs' },
      { dim: '管理器包', re: /(^|\.)kernelsu|weishu/i, on: 'packages' },
    ],
  },
  {
    id: 'sukisu',
    short: 'SukiSU',
    name: 'SukiSU / KSU 衍生',
    kind: 'permanent',
    tests: [
      { dim: '管理器包', re: /sukisu/i, on: 'packages' },
      { dim: '内核模块', re: /^(kernelsu|ksu|sukisu)/i, on: 'modules' },
      { dim: '/data/adb', re: /\/data\/adb\/(ksu|sukisu)/i, on: 'adbDirs' },
    ],
  },
  {
    id: 'apatch',
    short: 'APatch',
    name: 'APatch',
    kind: 'permanent',
    tests: [
      { dim: '内核模块', re: /(apatch|kpatch|\bkpm\b)/i, on: 'modules' },
      { dim: '/data/adb', re: /\/data\/adb\/ap/i, on: 'adbDirs' },
      { dim: '守护进程', re: /^kpatchd$/i, on: 'procs' },
      { dim: '管理器包', re: /apatch/i, on: 'packages' },
    ],
  },
  {
    id: 'magisk',
    short: 'Magisk',
    name: 'Magisk',
    kind: 'permanent',
    tests: [
      { dim: '/data/adb', re: /\/data\/adb\/magisk/i, on: 'adbDirs' },
      { dim: '守护进程', re: /^magiskd$/i, on: 'procs' },
      { dim: '授权库', re: /magisk\.db/i, on: 'files' },
      { dim: '管理器包', re: /magisk/i, on: 'packages' },
      { dim: '内核模块', re: /^magisk/i, on: 'modules' },
    ],
  },
  {
    id: 'exploit',
    short: '临时提权',
    name: '临时提权（exploit）',
    kind: 'temporary',
    tests: [
      { dim: '易失 su', re: /(^|\/)(pc\d+-su|su)$/i, on: 'suHideFiles' },
      { dim: '易失 su', re: /(^|\/)(pc\d+-su|su)$/i, on: 'suHide' },
      { dim: 'tmp 工具', re: /(cred|exploit|payload|ko_patch)/i, on: 'tmpJunk' },
      { dim: '模块模板', re: /(ksu-template|susfs_guard|ksm-)/i, on: 'tmpJunk' },
      { dim: 'tmp .ko', re: /\.ko$/i, on: 'tmpKo' },
      { dim: 'ptrace', re: /./, on: 'ptrace' },
    ],
  },
  {
    id: 'hidden',
    short: '隐藏框架',
    name: '隐藏框架（月虹类）',
    kind: 'auxiliary',
    tests: [
      { dim: '进程', re: /^(zn-|stellar)/i, on: 'znProcs' },
      { dim: '包名', re: /(yuehong|stellar|shamiko|hideapp)/i, on: 'packages' },
      { dim: '模块目录', re: /(yuehong|stellar|shamiko)/i, on: 'znModules' },
    ],
  },
]

/** 从 facts 里取某个维度的值列表。 */
function valuesOf(facts, on) {
  switch (on) {
    case 'modules':
      return facts.modules || []
    case 'adbDirs':
      return facts.adbDirs || []
    case 'procs':
      return (facts.procs || []).map((p) => p.name)
    case 'packages':
      return facts.packages || []
    case 'files':
      return facts.magiskdb ? [facts.magiskdb] : []
    case 'suHideFiles':
      return facts.suHideFiles || []
    case 'suHide':
      return facts.suHide || []
    case 'tmpJunk':
      return facts.tmpJunk || []
    case 'tmpKo':
      return (facts.tmpKo || []).map((p) => p.split('/').pop() || p)
    case 'ptrace':
      return facts.ptrace || []
    case 'znProcs':
      return (facts.zn?.procs || []).map((l) => {
        const m = String(l).match(/^\s*\d+\s+\d+\s+\S+\s+(.+)$/)
        return m ? m[1].trim() : String(l).trim()
      })
    case 'znModules':
      return facts.zn?.modules || []
    default:
      return []
  }
}

/** 识别所有命中的族。 */
export function identifyFamilies(facts) {
  const out = []
  for (const fam of FAMILIES) {
    const marks = []
    for (const t of fam.tests) {
      const vals = valuesOf(facts, t.on)
      const hit = vals.find((v) => t.re.test(String(v)))
      if (hit) marks.push({ dim: t.dim, value: String(hit).slice(0, 60) })
    }
    if (!marks.length) continue
    const dims = new Set(marks.map((m) => m.dim)).size
    const confidence = dims >= 2 ? 'confirmed' : marks.length >= 1 ? 'strong' : 'weak'
    out.push({ id: fam.id, name: fam.name, short: fam.short || fam.name, kind: fam.kind, confidence, marks })
  }
  // 排序：确证优先，永久优先
  const order = { confirmed: 0, strong: 1, weak: 2 }
  const kindOrder = { permanent: 0, temporary: 1, auxiliary: 2 }
  out.sort((a, b) => (kindOrder[a.kind] - kindOrder[b.kind]) || (order[a.confidence] - order[b.confidence]))
  return out
}

/**
 * 汇总判读：把族、形态、置信度合成一句话，给报告和卡片直接用。
 *
 * 关键规则：只有「族级证据」不足以说形态时，用形态兜底；
 * 反过来，族全是 auxiliary（隐藏框架）时，不能因此说「有 root」。
 */
export function rootProfile(facts, shape) {
  const families = identifyFamilies(facts)
  const real = families.filter((f) => f.kind !== 'auxiliary')
  const aux = families.filter((f) => f.kind === 'auxiliary')
  const permanent = real.filter((f) => f.kind === 'permanent')
  const temporary = real.filter((f) => f.kind === 'temporary')

  // 形态优先用检查项的判定（shape）：它覆盖 9 条永久 + 9 条临时检查项，
  // 族识别只是「名字与置信度」的补充。两套逻辑各算一次会打架（实测出现过
  // 检查项判 BOTH、族识别判 PERMANENT），所以这里只在 shape 为 NONE 时用族兜底。
  let type = shape?.type || 'NONE'
  if (type === 'NONE') {
    if (permanent.length && temporary.length) type = 'BOTH'
    else if (permanent.length) type = 'PERMANENT'
    else if (temporary.length) type = 'TEMP'
  }

  const confirmed = real.filter((f) => f.confidence === 'confirmed')
  return {
    type,
    families,
    auxiliary: aux,
    confirmed: confirmed.map((f) => f.name),
    /** 建议在报告里怎么写这一行 */
    headline: headline(type, real, aux),
  }
}

function headline(type, real, aux) {
  const conf = { confirmed: '确证', strong: '强', weak: '弱' }
  const typeText = { TEMP: '临时 root', PERMANENT: '永久 root', BOTH: '临时 + 永久 root', NONE: '未发现 root' }[type]
  const parts = real.map((f) => `${f.name}（${conf[f.confidence] || f.confidence}）`)
  if (aux.length) parts.push(`辅助：${aux.map((f) => f.name).join('、')}`)
  return parts.length ? `${typeText} → ${parts.join(' · ')}` : typeText
}

export const FAMILY_IDS = FAMILIES.map((f) => f.id)
export { FAMILIES }

/**
 * 解析层：把 adb 原始输出切成块，抽出结构化事实。
 *
 * 一条铁律：解析失败只记「未知」，不抛异常、不猜。
 * 反作弊视角里「读不到」和「读到干净」是两件事，报告里必须能分开。
 */
import { TAG_NAMES } from './capture.mjs'

const MARK = (tag) => `%%${tag}%%`

/**
 * 按「行首精确标记」切块。
 *
 * 不能写「找下一个 %」：真实输出里说明文字、包名、正则本身就带 %，
 * 一旦按第一个 % 切，后面的块全错位（实测把 PKGS 塞进了 INITRC）。
 */
export function splitBlocks(raw, tags = TAG_NAMES) {
  const out = new Map()
  if (!raw) return out
  const text = String(raw).replace(/\r/g, '')
  const marks = []
  for (const tag of tags) {
    const needle = `\n${MARK(tag)}\n`
    const idx = text.indexOf(needle)
    if (idx >= 0) marks.push({ tag, body: idx + needle.length })
  }
  marks.sort((a, b) => a.body - b.body)
  for (let i = 0; i < marks.length; i += 1) {
    const cur = marks[i]
    const end = i + 1 < marks.length ? marks[i + 1].body - MARK(marks[i + 1].tag).length - 2 : text.length
    out.set(cur.tag, text.slice(cur.body, Math.max(cur.body, end)).trim())
  }
  return out
}

export function parseProps(text) {
  const props = {}
  for (const line of String(text || '').split('\n')) {
    const m = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/)
    if (m) props[m[1]] = m[2]
  }
  return props
}

export function parsePs(text) {
  const rows = []
  for (const line of String(text || '').split('\n')) {
    const m = line.trim().match(/^(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)$/)
    if (!m) continue
    rows.push({ pid: Number(m[1]), ppid: Number(m[2]), user: m[3], state: m[4], name: m[5].trim() })
  }
  return rows
}

export function parseListenPorts(ssText, tcpText, tcp6Text) {
  const ports = new Set()
  for (const line of String(ssText || '').split('\n')) {
    const m = line.match(/LISTEN\s+\d+\s+\d+\s+(\S+):(\d+)/)
    if (m) ports.add(Number(m[2]))
  }
  const scan = (text) => {
    for (const line of String(text || '').split('\n').slice(1)) {
      const cols = line.trim().split(/\s+/)
      if (cols.length < 4 || cols[3] !== '0A') continue
      const idx = cols[1].lastIndexOf(':')
      if (idx < 0) continue
      const n = parseInt(cols[1].slice(idx + 1), 16)
      if (Number.isFinite(n)) ports.add(n)
    }
  }
  scan(tcpText)
  scan(tcp6Text)
  return [...ports].sort((a, b) => a - b)
}

export function parsePackages(text) {
  const out = []
  for (const line of String(text || '').split('\n')) {
    const m = line.match(/^package:(\S+)/)
    if (m) out.push(m[1])
  }
  return out
}

export function parsePackageDump(text) {
  const t = String(text || '')
  const g = (re) => {
    const m = t.match(re)
    return m ? m[1].trim() : ''
  }
  return {
    versionName: g(/versionName=(\S+)/),
    versionCode: g(/versionCode=(\d+)/),
    codePath: g(/codePath=(\S+)/),
    firstInstallTime: g(/firstInstallTime=(.+)/),
    lastUpdateTime: g(/lastUpdateTime=(.+)/),
    installer: g(/installerPackageName=(\S+)/),
  }
}

/** 拆出「设置项」三段：adb_enabled / development_settings_enabled / http_proxy / airplane。 */
function parseSettings(text) {
  const parts = String(text || '').split('---').map((s) => s.trim())
  return { adb: parts[0] || '', dev: parts[1] || '', proxy: parts[2] || '', airplane: parts[3] || '' }
}

/** 把 `---` 分隔的多段输出拆开。 */
const seg = (text, i, trim = true) => {
  const parts = String(text || '').split('---')
  const v = parts[i] ?? ''
  return trim ? v.trim() : v
}

/**
 * 抽出全部结构化事实。checks 直接读这里，不碰原始文本。
 */
export function captureFacts(blocks) {
  const b = (tag) => blocks.get(tag) || ''
  const props = parseProps(b('PROPS'))
  const modules = b('MODULES')
    .split('\n')
    .map((l) => l.trim().split(/\s+/)[0])
    .filter(Boolean)
  const suProbe = b('SUPROBE')
  const subin = b('SUBIN').trim()
  const dataAdbRaw = b('DATAADB').trim()
  const tmpJunk = b('TMPJUNK').split('\n').map((s) => s.trim()).filter(Boolean)
  const settings = parseSettings(b('SETTINGS'))
  const kallsyms = b('KALLSYMS').split('---')
  const mountinfo = b('MOUNTINFO').split('---')
  const initrc = b('INITRC').split('---')
  const sensors = b('SENSORS').split('---')
  const net = b('NET').split('---')

  const partfp = {}
  for (const line of (blocks.get('PARTFP') || '').split('\n')) {
    const m = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/)
    if (m) partfp[m[1]] = m[2]
  }
  const buildmeta = {}
  for (const line of (blocks.get('BUILDMETA') || '').split('\n')) {
    const m = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/)
    if (m) buildmeta[m[1]] = m[2]
  }
  const prodid = {}
  for (const line of (blocks.get('PRODID') || '').split('\n')) {
    const m = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/)
    if (m) prodid[m[1]] = m[2]
  }
  const slot = {}
  for (const line of (blocks.get('SLOT') || '').split('\n')) {
    const m = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/)
    if (m) slot[m[1]] = m[2]
  }
  const trebleRaw = b('TREBLE').split('---')
  const treble = {}
  for (const line of (trebleRaw[0] || '').split('\n')) {
    const m = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/)
    if (m) treble[m[1]] = m[2]
  }
  const syspartRaw = b('SYSPART').split('---')
  const ppropRaw = b('PPROP').split('---')
  const sysctlRaw = b('SYSCTL').split('\n').filter(Boolean)
  const kpartRaw = b('KPART').split('\n').filter(Boolean)
  const mapsxRaw = b('MAPSX').split('---')
  const halvRaw = b('HALV').split('---')
  const suhideRaw = b('SUHIDE').split('---')
  const tmptimeRaw = b('TMPTIME').split('---')
  const btimeRaw = b('BTIME').split('---')
  const privRaw = b('PRIVAPP').split('---')
  const modaliasRaw = b('MODALIAS').split('---')
  const parseKv = (text) => {
    const o = {}
    for (const line of String(text || '').split('\n')) {
      const i = line.indexOf('=')
      if (i > 0) o[line.slice(0, i).trim()] = line.slice(i + 1).trim()
    }
    return o
  }
  const binderRaw = b('BINDER').split('---')
  const cacertRaw = b('CACERT').split('---')
  const keyboxRaw = b('KEYBOX').split('---')
  const znRaw = b('ZNFRAME').split('---')
  const sysprocRaw = b('SYSPROC').trim()
  const syspkgRaw = b('SYSPKG').trim()

  return {
    blocks,
    props,
    partfp,
    buildmeta,
    prodid,
    slot,
    treble,
    trebleDirs: (trebleRaw[1] || '').split('\n').map((x) => x.trim()).filter(Boolean),
    syspart: { mounts: (syspartRaw[0] || '').split('\n').filter(Boolean), dirs: (syspartRaw[1] || '').split('\n').map((x) => x.trim()).filter(Boolean) },
    vbmeta: {
      props: (() => {
        const o = {}
        for (const line of (b('VBMETA').split('---')[0] || '').split('\n')) {
          const m = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/)
          if (m) o[m[1]] = m[2]
        }
        return o
      })(),
      partitions: (b('VBMETA').split('---')[1] || '').split('\n').map((x) => x.trim()).filter(Boolean),
    },
    // 「读不到」和「读到了」必须分开：Permission denied 是隔离正常，不是刷机痕迹。
    recovery: b('RECOVERY').split('\n').filter((l) => l.trim() && !/No such file|Permission denied|not accessible/i.test(l)),
    recoveryDenied: (b('RECOVERY').match(/Permission denied|not accessible/g) || []).length,
    recoveryMissing: (b('RECOVERY').match(/No such file/g) || []).length,
    otaTrace: b('OTATRACE').split('\n').filter((l) => l.trim() && !/No such file|Permission denied|not accessible/i.test(l)),
    otaDenied: (b('OTATRACE').match(/Permission denied|not accessible/g) || []).length,
    initSvc: b('INITSVC').split('\n').filter((l) => l.trim()).map((l) => l.replace(/^\[|\]:.*$/g, '')),
    selctx: { shell: b('SELCTX').split('---')[0].trim(), dirs: (b('SELCTX').split('---')[1] || '').split('\n').filter(Boolean) },
    // 进程劫持
    binder: {
      total: Number((binderRaw[0] || '0').trim() || 0),
      suspect: (binderRaw[1] || '').split('\n').map((l) => l.trim()).filter(Boolean),
    },
    sysproc: sysprocRaw
      .split('==')
      .map((seg) => seg.trim())
      .filter(Boolean)
      .map((seg) => {
        const lines = seg.split('\n').map((l) => l.trim()).filter(Boolean)
        const head = lines[0] || ''
        const [name, pid] = head.split(/\s+/)
        const exeLine = lines.find((l) => /->|exe/.test(l)) || ''
        const exe = (exeLine.match(/->\s*(\S+)/) || [])[1] || ''
        return { name, pid, exe, denied: /Permission denied/.test(seg), raw: seg }
      }),
    syspkg: syspkgRaw
      .split('==')
      .map((seg) => seg.trim())
      .filter(Boolean)
      .map((seg) => {
        const lines = seg.split('\n').map((l) => l.trim())
        const name = (lines[0] || '').trim()
        const codePath = (seg.match(/codePath=(\S+)/) || [])[1] || ''
        const sigs = (seg.match(/signatures:\[([0-9a-f]+)\]/) || [])[1] || ''
        return { name, codePath, sigs, denied: /Permission denied|Unknown package/.test(seg) }
      }),
    // 密钥证明 / 证书库
    cacert: {
      systemCount: Number((cacertRaw[0] || '0').trim() || 0),
      userAdded: (cacertRaw[1] || '').split('\n').map((l) => l.trim()).filter((l) => l && !/Permission denied|No such/.test(l)),
      userAddedDenied: /Permission denied/.test(cacertRaw[1] || ''),
      otacerts: (cacertRaw[2] || '').trim(),
    },
    // 内核参数 / 分区 / 映射 / HAL
    sysctl: (() => {
      const o = {}
      for (const line of sysctlRaw) {
        const i = line.indexOf('=')
        if (i > 0) o[line.slice(0, i).trim()] = line.slice(i + 1).trim()
      }
      return o
    })(),
    kpart: kpartRaw.map((l) => {
      const [name, dev, size] = l.trim().split(/\s+/)
      return { name, dev: dev || '', size: Number(size) || 0, raw: l.trim() }
    }),
    mapsX: {
      deleted: Number((mapsxRaw[0] || '0').trim() || 0),
      rwxAnon: Number((mapsxRaw[1] || '0').trim() || 0),
    },
    halv: {
      files: (halvRaw[0] || '').split('\n').map((x) => x.trim()).filter(Boolean),
      count: Number((halvRaw[1] || '0').trim() || 0),
    },
    partNames: b('PARTNAME').split('\n').map((x) => x.trim()).filter(Boolean),
    // 临时 root：易失位置的痕迹
    suHide: (suhideRaw[0] || '').split('\n').map((x) => x.trim()).filter(Boolean),
    suHideFiles: (suhideRaw[1] || '').split('\n').map((x) => x.trim()).filter(Boolean),
    tmpExec: b('TMPEXEC').split('\n').map((x) => x.trim()).filter(Boolean),
    tmpElf: b('TMPELF').split('\n').map((x) => x.trim()).filter(Boolean),
    tmpTime: {
      now: Number((tmptimeRaw[0] || '0').trim() || 0),
      lines: (tmptimeRaw[1] || '').split('\n').map((x) => x.trim()).filter(Boolean),
    },
    sockSu: b('SOCKSU').split('\n').map((x) => x.trim()).filter(Boolean),
    ptrace: b('PTRACE').split('\n').map((x) => x.trim()).filter(Boolean),
    tmpfsSys: b('TMPFSYS').split('\n').map((x) => x.trim()).filter(Boolean),
    logSu: b('LOGSU').split('\n').map((x) => x.trim()).filter(Boolean),
    overlayData: b('OVERLAY').split('\n').map((x) => x.trim()).filter(Boolean),
    bindSys: b('BINDMOUNT').split('\n').map((x) => x.trim()).filter(Boolean),
    // 交叉验证第二来源
    pprop: parseKv(ppropRaw[0]),
    ppropKeyCount: Number((ppropRaw[1] || '0').trim() || 0),
    clock: {
      btime: Number((btimeRaw[0] || '').replace(/[^0-9]/g, '') || 0),
      uptime: Number((btimeRaw[1] || '').trim().split(/\s+/)[0] || 0),
      now: Number((btimeRaw[2] || '').trim() || 0),
    },
    privapp: (privRaw[0] || '').split('\n').map((x) => x.trim()).filter(Boolean),
    sysPkgCount: Number((privRaw[1] || '0').trim() || 0),
    modalias: {
      dirs: (modaliasRaw[0] || '').split('\n').map((x) => x.trim()).filter(Boolean),
      moduleLines: Number((modaliasRaw[1] || '0').trim() || 0),
    },
    keybox: {
      files: (keyboxRaw[0] || '').split('\n').map((l) => l.trim()).filter(Boolean),
      modules: (keyboxRaw[1] || '').split('\n').map((l) => l.trim()).filter(Boolean),
      xml: (keyboxRaw[2] || '').trim(),
    },
    zn: {
      procs: (znRaw[0] || '').split('\n').map((l) => l.trim()).filter(Boolean),
      modules: (znRaw[1] || '').split('\n').map((l) => l.trim()).filter(Boolean),
    },
    modules,
    moddirs: b('MODDIRS').split('\n').map((s) => s.trim()).filter(Boolean),
    procs: parsePs(b('PS')),
    ports: parseListenPorts(b('SS'), b('TCP'), b('TCP6')),
    packages: parsePackages(b('PKGS')),
    sysPackages: parsePackages(b('SYSPKGS')),
    settings,
    su: {
      granted: /uid=0\(root\)/.test(suProbe),
      raw: suProbe.trim(),
      binary: subin.length > 0 && !/No such file|inaccessible/i.test(subin),
      binaries: subin.split('\n').map((s) => s.trim()).filter(Boolean),
      dataAdb: dataAdbRaw.length > 0 && dataAdbRaw !== 'DENIED' && !/Permission denied|No such file/i.test(dataAdbRaw),
      dataAdbDenied: dataAdbRaw === 'DENIED' || /Permission denied/i.test(dataAdbRaw),
      dataAdbList: dataAdbRaw.split('\n').map((s) => s.trim()).filter(Boolean),
    },
    selinux: b('SELINUX').split('\n')[0].trim(),
    selinuxEnforce: seg(b('SELPOL'), 1),
    avb: (() => {
      const out = {}
      for (const line of b('AVB').split('\n')) {
        const m = line.match(/^\[([^\]]+)\]:\s*\[(.*)\]$/)
        if (m) out[m[1]] = m[2]
      }
      return out
    })(),
    kallsyms: { head: kallsyms[0] || '', kernelSyms: Number((kallsyms[1] || '').trim() || 0) },
    mountinfo: { overlayCount: Number((mountinfo[0] || '').trim() || 0), lines: (mountinfo[1] || '').split('\n').filter(Boolean) },
    initrc: { list: (initrc[0] || '').split('\n').filter(Boolean), hits: (initrc[1] || '').split('\n').filter(Boolean) },
    tmpJunk,
    tmpKo: b('TMPKO').split('\n').map((s) => s.trim()).filter(Boolean),
    adbDirs: b('ADBDIRS').split('\n').map((s) => s.trim()).filter(Boolean),
    zygiskDirs: b('ZYGISK').split('\n').map((s) => s.trim()).filter(Boolean),
    suspectSo: b('MAPS_SO').split('\n').map((s) => s.trim()).filter(Boolean),
    adbConns: Number((b('ADBCONN') || '0').trim() || 0),
    procStat: (() => {
      const out = {}
      for (const line of b('PROCSTAT').split('\n')) {
        const m = line.match(/^(\w+):\s*(.*)$/)
        if (m) out[m[1]] = m[2].trim()
      }
      return out
    })(),
    net: { interfaces: (net[0] || '').split('\n').filter(Boolean), routes: (net[1] || '').split('\n').filter(Boolean) },
    sensors: { dirs: (sensors[0] || '').split('\n').filter(Boolean), hwCount: Number((sensors[1] || '0').trim() || 0) },
    display: { size: (b('DISPLAY').match(/Physical size: (\d+x\d+)/) || [])[1] || '', density: (b('DISPLAY').match(/Physical density: (\d+)/) || [])[1] || '' },
    battery: b('BATTERY'),
    cpuinfo: b('CPUINFO'),
    meminfo: b('MEMINFO'),
    kernel: b('VERSION').split('\n')[0].trim(),
    cmdline: b('CMDLINE').split('\n')[0].trim(),
    id: b('ID').split('\n')[0].trim(),
    uptime: b('UPTIME').split(' ')[0] || '',
    mounts: b('MOUNTS'),
    sysrw: b('SYSRW'),
    toolbox: b('TOOLBOX').trim(),
    magiskdb: b('MAGISKDB').trim(),
    sbin: b('SBIN').trim(),
    missing: TAG_NAMES.filter((t) => !blocks.has(t)),
  }
}

/**
 * 刷机环境检测表：80 项，逐条可执行。
 *
 * 定位：判断这台设备**是否处于刷机/改机环境**，而不是「能不能过某个游戏」。
 * 判据取自刷机链路的固有痕迹：引导链状态、分区指纹、模块装配、recovery、OTA、属性一致性。
 *
 * 每个检查项 = { id, layer, title, why, how, run, severity, pitfall? }
 *   why      为什么这条能说明「刷过/改过」（讲机制，不背结论）
 *   how      对应哪个 %%TAG%%（第一段必须是大写探针名，探针缺失会自动判 skip）
 *   run()    → { state: 'pass' | 'fail' | 'skip', evidence }
 *   severity 命中性质：critical / high / medium / low
 *
 * 铁律：
 *   1. 读不到 = skip，不等于干净。
 *   2. 只认能指回原始证据的现象；OEM 自有模块与属性在排除名单里。
 *   3. 不重复计数：同一处痕迹只归一条。
 */

import { verifyKeyboxSync } from './attest.mjs'

const L1 = 'L1'
const L2 = 'L2'
const L3 = 'L3'
const L4 = 'L4'

export const LAYERS = {
  L1: { name: '引导链与系统镜像', short: '引导链', weight: 40 },
  L2: { name: '提权与分区完整性', short: '提权分区', weight: 30 },
  L3: { name: '刷机工具与模块', short: '刷机工具', weight: 20 },
  L4: { name: '环境一致性', short: '环境一致', weight: 10 },
}

const pass = (evidence = '') => ({ state: 'pass', evidence })
const fail = (evidence) => ({ state: 'fail', evidence })
const skip = (evidence) => ({ state: 'skip', evidence })
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k)

const MOD_KSU = /^(kernelsu|ksu)([_\-]|$)/i
const MOD_APATCH = /(apatch|kpatch|\bkpm\b)/i
const MOD_HIDDEN =
  /(^|[_\-])(susfs|sucompat|zygisk|shamiko|riru|lsposed|magisk|hide(?:fs|id)?|spoof|cloak|stealth|root(?:hide|cloak)?)([_\-]|$)/i

const PKG_ROOT = /magisk|kernelsu|sukisu|apatch|(^|\.)ksu(\.|$)|supersu|superuser/i
const PKG_FRAME = /lsposed|xposed|edxposed|riru|zygisk|shamiko|hideapp|hiden|island|taichi|virtualxposed/i
const PKG_FLASH =
  /twrp|orangefox|fox\.?manager|lineage|pixelexperience|evolution|crDroid|arrow|aospa|paranoidandroid|resurrection|heavens|miui\.eu|dotos|customrom|flashfire|fastboot|adbkit|edl|odin|magisk|kernelsu|apatch/i
const PKG_SPOOF = /device.?id|deviceid.?changer|fake.?device|xposed.?imei|app.?variable|变机|改机|机型伪装|device.?emulator/i

const SUSPECT_PROC = [
  { re: /zygisk/i, title: 'Zygisk 伴随进程' },
  { re: /^(frida|frida-server|gum-js|gum|gadget)/i, title: 'Frida 服务端/gadget' },
  { re: /(xposed|lsposed|edxposed|riru)/i, title: 'Xposed 框架进程' },
  { re: /^(ksud|magiskd|apd|kpatchd)/i, title: 'root 守护进程' },
]

const INJECT_PORTS = [
  { port: 27042, title: 'Frida 默认端口' },
  { port: 27043, title: 'Frida 备份端口' },
  { port: 23946, title: 'IDA / gdbserver' },
]

/** fingerprint 形如 brand/product/device:ver/id/incremental:type/tags */
function parseFp(fp) {
  const m = String(fp || '').match(/^([^/]+)\/([^/]+)\/([^:]+):([^/]+)\/([^/]+)\/([^:]+):([^/]+)\/(.+)$/)
  if (!m) return null
  return { brand: m[1], product: m[2], device: m[3], version: m[4], id: m[5], incremental: m[6], type: m[7], tags: m[8] }
}


/** 交叉验证项的公共取用：judge 先跑一遍规则表，这里只读结论。 */
const crossOf = (f, xid) => {
  const hit = (f.cross?.results || []).find((r) => r.id === xid)
  if (!hit) return skip(`交叉规则 ${xid} 未执行`)
  if (hit.state === 'conflict') return fail(hit.evidence)
  if (hit.state === 'agree') return pass(hit.evidence)
  return skip(hit.evidence || `${xid} 缺少来源`)
}

export const CHECKS = [
  // ═══════════════════════════════════════════════════════════════
  // L1 引导链与系统镜像（31）
  // ═══════════════════════════════════════════════════════════════
  {
    id: 'L1-01',
    layer: L1,
    title: '隐藏系内核模块',
    severity: 'critical',
    why: '这一层模块专门用来藏东西（SUSFS 改路径、Shamiko 藏 root）。它们出现在 /proc/modules 就说明系统内核被替换过，而且是为了「看起来没改过」。',
    how: 'MODULES → /proc/modules 匹配隐藏系名单',
    pitfall: 'OEM 模块（mtk_/honor_/hw_/ccci_/mali_/gz_/rootscan/rscan）不在名单；kernelsu 归 L1-02，不在这里重复计。',
    run(f) {
      if (!f.modules.length) return skip('读不到 /proc/modules')
      const bad = f.modules.filter((m) => MOD_HIDDEN.test(m) && !MOD_KSU.test(m) && !MOD_APATCH.test(m))
      return bad.length ? fail(`命中：${bad.join(', ')}`) : pass(`已加载 ${f.modules.length} 个模块，无隐藏系`)
    },
  },
  {
    id: 'L1-02',
    layer: L1,
    title: 'KernelSU 内核模块',
    severity: 'critical',
    fix: '在管理器里卸载 KernelSU（会移除内核模块），重启后 /proc/modules 应不再含 kernelsu；刷过机则刷回官方完整包。',
    why: 'KernelSU 把提权做进内核，用户态没有 su 文件、没有守护进程也可能拿到 root。它是当前刷机圈最主流的方案。',
    how: 'MODULES → 匹配 kernelsu / ksu / ksu_*',
    run(f) {
      const hit = f.modules.filter((m) => MOD_KSU.test(m))
      return hit.length ? fail(`/proc/modules 含 ${hit.join(', ')}`) : pass()
    },
  },
  {
    id: 'L1-03',
    layer: L1,
    title: 'APatch / KPM 系模块',
    severity: 'critical',
    fix: 'APatch 管理器里卸载模块 → 重启；确认 /sys/module 与 /proc/modules 都不再有 apatch/kpm。',
    why: 'APatch 用 Kernel Patch Module 实现提权，痕迹比 KSU 更隐蔽（可能只有一个 kpm 模块）。',
    how: 'MODULES → 匹配 apatch / kpatch / kpm',
    run(f) {
      const hit = f.modules.filter((m) => MOD_APATCH.test(m))
      return hit.length ? fail(`含 ${hit.join(', ')}`) : pass()
    },
  },
  {
    id: 'L1-04',
    layer: L1,
    title: 'bootloader 解锁状态',
    severity: 'critical',
    why: '解锁是刷任何第三方镜像的前提。ro.boot.flash.locked 由 bootloader 直接写入，用户态改不了，是刷机环境最硬的一条。',
    how: 'PROPS → ro.boot.flash.locked',
    run(f) {
      if (!has(f.props, 'ro.boot.flash.locked')) return skip('属性缺失，机型不暴露')
      const v = f.props['ro.boot.flash.locked']
      return v === '1' ? pass(`flash.locked=${v}`) : fail(`flash.locked=${v}（已解锁）`)
    },
  },
  {
    id: 'L1-05',
    layer: L1,
    title: 'AVB 引导链状态',
    severity: 'critical',
    why: 'verifiedbootstate 是 AVB 的裁决：green=整链签名完整；orange=已解锁但仍可启动；yellow=自签证书（第三方 ROM）；red=验证失败。',
    how: 'PROPS → ro.boot.verifiedbootstate',
    pitfall: 'orange/yellow 不代表「刷坏了」，但都属于「引导链已脱离官方状态」，必须计入。',
    run(f) {
      const v = f.props['ro.boot.verifiedbootstate']
      if (!v) return skip('属性缺失')
      return v === 'green' ? pass(`verifiedbootstate=${v}`) : fail(`verifiedbootstate=${v}`)
    },
  },
  {
    id: 'L1-06',
    layer: L1,
    title: 'dm-verity 校验',
    severity: 'critical',
    why: 'verity 保证 /system、/vendor 只读且逐块校验。关掉它，系统分区就能被原地改而不报错——这是「无痕改机」的前提。',
    how: 'PROPS → ro.boot.veritymode',
    run(f) {
      const v = f.props['ro.boot.veritymode']
      if (!v) return skip('属性缺失')
      return /enforcing/i.test(v) ? pass(`veritymode=${v}`) : fail(`veritymode=${v}`)
    },
  },
  {
    id: 'L1-07',
    layer: L1,
    title: 'AVB 分区校验结果',
    severity: 'high',
    why: 'partition.<name>.verified 记录各分区是否通过校验（2=通过）。某个分区变 1/0，说明它被单独替换过。',
    how: 'AVB → partition.*.verified',
    pitfall: '不少机型根本不暴露这组属性（本机 13 个分区是 Honor 特有），读不到记 skip。',
    run(f) {
      const keys = Object.keys(f.avb).filter((k) => /^partition\..*\.verified$/.test(k))
      if (!keys.length) return skip('该机型未暴露分区校验属性')
      const bad = keys.filter((k) => !/^(2|1)$/.test(f.avb[k]))
      return bad.length ? fail(bad.map((k) => `${k}=${f.avb[k]}`).join(' · ')) : pass(`${keys.length} 个分区校验通过`)
    },
  },
  {
    id: 'L1-08',
    layer: L1,
    title: 'vbmeta 设备状态',
    severity: 'critical',
    why: 'ro.boot.vbmeta.device_state 是 vbmeta 分区的锁定标记。unlocked 意味着 AVB 校验被允许绕过。',
    how: 'VBMETA → ro.boot.vbmeta.*',
    run(f) {
      const v = f.vbmeta.props['ro.boot.vbmeta.device_state'] || ''
      if (!v) return skip('未暴露 vbmeta.device_state')
      return /^locked$/i.test(v) ? pass(`device_state=${v}`) : fail(`device_state=${v}`)
    },
  },
  {
    id: 'L1-09',
    layer: L1,
    title: 'vbmeta 校验摘要',
    severity: 'high',
    why: 'ro.boot.vbmeta.digest 是整链摘要。刷过 vbmeta（比如关掉 verity、换公钥）后这个值会变，且不同槽位值不同。',
    how: 'VBMETA → ro.boot.vbmeta.digest / hash_alg',
    run(f) {
      const d = f.vbmeta.props['ro.boot.vbmeta.digest'] || ''
      const alg = f.vbmeta.props['ro.boot.vbmeta.hash_alg'] || ''
      if (!d) return skip('未暴露 vbmeta.digest（部分机型只在 bootloader 侧可见）')
      return d.length >= 32 ? pass(`digest=${d.slice(0, 12)}… · ${alg || '?'}`) : fail(`digest 异常：${d}`)
    },
  },
  {
    id: 'L1-10',
    layer: L1,
    title: 'ro.secure / ro.debuggable',
    severity: 'critical',
    why: 'ro.secure=0 让 adbd 直接给 root；ro.debuggable=1 表示系统是 userdebug/eng 编译。这两项是「自编译系统」的标志。',
    how: 'PROPS → ro.secure / ro.debuggable',
    run(f) {
      const s = f.props['ro.secure']
      const d = f.props['ro.debuggable']
      if (!has(f.props, 'ro.secure') && !has(f.props, 'ro.debuggable')) return skip('属性缺失')
      const bad = []
      if (s === '0') bad.push('ro.secure=0')
      if (d === '1') bad.push('ro.debuggable=1')
      return bad.length ? fail(bad.join(' · ')) : pass(`secure=${s} debuggable=${d}`)
    },
  },
  {
    id: 'L1-11',
    layer: L1,
    title: '系统签名类型',
    severity: 'critical',
    why: 'release-keys 是量产签名；test-keys / dev-keys / 空值说明镜像来自非官方编译（自编译 ROM 必然如此）。',
    how: 'PROPS → ro.build.tags',
    run(f) {
      const v = f.props['ro.build.tags'] || ''
      if (!v) return skip('属性缺失')
      return v === 'release-keys' ? pass(v) : fail(`ro.build.tags=${v}`)
    },
  },
  {
    id: 'L1-12',
    layer: L1,
    title: 'build 类型（user / userdebug）',
    severity: 'critical',
    why: '量产机是 user；userdebug/eng 是开发版本，可以直接 adb root、改属性、加载调试模块。第三方 ROM 多为 userdebug。',
    how: 'BUILDMETA → ro.build.type',
    run(f) {
      const v = f.buildmeta['ro.build.type'] || ''
      if (!v) return skip('属性缺失')
      return v === 'user' ? pass(`type=${v}`) : fail(`ro.build.type=${v}`)
    },
  },
  {
    id: 'L1-13',
    layer: L1,
    title: '编译者与编译宿主',
    severity: 'high',
    why: '官方镜像的 build.user 与 build.host 是厂商构建机（含厂商域名/固定前缀）。出现个人机器名、CI 临时名、或与品牌无关的名字，说明是自己编的。',
    how: 'BUILDMETA → ro.build.user / ro.build.host',
    pitfall: '这条只能做「疑似」判断：不同厂商命名差异大。命中时给证据、标 medium 语气，别下死结论。',
    run(f) {
      const user = f.buildmeta['ro.build.user'] || ''
      const host = f.buildmeta['ro.build.host'] || ''
      if (!user && !host) return skip('属性缺失')
      const brand = (f.props['ro.product.brand'] || '').toLowerCase()
      // 厂商 OTA 流水线的构建机名形态很多：华为/荣耀用 hw-*、腾讯云 cn-bj-tx-*、阿里云 *-aliyun-*。
      // 只把「完全看不出厂商/CI 痕迹」的算命中，避免把官方镜像判成自编译（本机实测被误判过一次）。
      const vendorish =
        /huawei|honor|xiaomi|redmi|oppo|vivo|samsung|oneplus|realme|meizu|lenovo|motorola|nubia|zte|transsion|google|android|build|jenkins|gitlab|ci[-_]|builder|abuild|cn-bj|cn-sh|cn-gz|cn-hz|tx-|aliyun|aws|azure|gcp|cloud|odm|oem|release/i
      const suspicious = []
      if (host && !vendorish.test(host)) suspicious.push(`build.host=${host}`)
      if (user && !vendorish.test(user) && !/^(test|root|admin|user|android|unknown|dev)$/i.test(user)) suspicious.push(`build.user=${user}`)
      return suspicious.length ? fail(`${suspicious.join(' · ')}（品牌 ${brand || '?'}）`) : pass(`${user}@${host}`)
    },
  },
  {
    id: 'L1-14',
    layer: L1,
    title: '内核版本串',
    severity: 'high',
    why: '自编译内核会带 -dirty、-custom、-kernelsu、-susfs 或非厂商的编译机名；官方内核的版本串与机型资料库一一对应。',
    how: 'VERSION → /proc/version',
    run(f) {
      if (!f.kernel) return skip('读不到 /proc/version')
      const bad = /(kernelsu|apatch|susfs|-dirty|-custom|_custom|lineage|aosp_|gcc version [0-9])/i.exec(f.kernel)
      return bad ? fail(`命中 "${bad[0]}"：${f.kernel.slice(0, 100)}`) : pass(f.kernel.slice(0, 70))
    },
  },
  {
    id: 'L1-15',
    layer: L1,
    title: 'mount 表挂载异常',
    severity: 'critical',
    why: 'systemless 方案（Magisk overlay、SUSFS 路径伪装）不改分区内容，只改挂载视图。mount 表里多出来的 overlay/bind 就是它。',
    how: 'MOUNTS → mount；MOUNTINFO → 关键挂载',
    pitfall: 'overlay 数量本身不说明问题（/product、/apex 正常就是 overlay）。只认指向 /data/adb、含 magisk/susfs 字样的。',
    run(f) {
      const m = f.mounts || ''
      const hits = []
      if (/magisk/i.test(m)) hits.push('mount 含 magisk')
      if (/susfs/i.test(m)) hits.push('mount 含 susfs')
      if (/\/data\/adb/i.test(m)) hits.push('挂载指向 /data/adb')
      const extra = f.mountinfo.lines.filter((l) => /\/data\/adb|magisk|susfs/i.test(l))
      if (extra.length) hits.push(`${extra.length} 条 mountinfo 指向刷机目录`)
      return hits.length ? fail(hits.join(' · ')) : pass(`overlay ${f.mountinfo.overlayCount} 条，均为系统镜像层`)
    },
  },
  {
    id: 'L1-16',
    layer: L1,
    title: '内核符号表可见性',
    severity: 'medium',
    why: 'kallsyms 可读且出现 ksu_/kernelsu_ 符号，等于把内核 hook 点写在明面上。',
    how: 'KALLSYMS → /proc/kallsyms',
    pitfall: 'kallsyms 读不到是 kptr_restrict 的正常结果，属加固，不是异常。',
    run(f) {
      if (!f.kallsyms.head) return skip('kallsyms 读不到（kptr_restrict 生效，属正常加固）')
      if (f.kallsyms.kernelSyms > 0) return fail(`含 ${f.kallsyms.kernelSyms} 个 ksu 相关符号`)
      return pass('可读但无 ksu 符号')
    },
  },
  {
    id: 'L1-17',
    layer: L1,
    title: 'init 脚本引用刷机框架',
    severity: 'critical',
    why: '改 init.rc 起服务是老式 root/自定义 ROM 的常见手法；KSU 系也可能在 /system/etc/init 落 rc。',
    how: 'INITRC → grep -l magisk|kernelsu|ksu',
    run(f) {
      if (!f.initrc.list.length) return skip('读不到 init rc 目录')
      return f.initrc.hits.length ? fail(`引用：${f.initrc.hits.join(', ')}`) : pass(`扫描 ${f.initrc.list.length} 个 rc，无引用`)
    },
  },
  {
    id: 'L1-18',
    layer: L1,
    title: '/sys/module 可疑条目',
    severity: 'high',
    why: '模块加载会在 /sys/module 留目录。有些方案把 /proc/modules 里的名字藏了，却忘了清这里——两者交叉验证能抓漏。',
    how: 'MODDIRS → /sys/module',
    run(f) {
      if (!f.moddirs.length) return skip('读不到 /sys/module')
      const bad = f.moddirs.filter((m) => MOD_HIDDEN.test(m) || MOD_KSU.test(m) || MOD_APATCH.test(m))
      return bad.length ? fail(`含 ${bad.join(', ')}`) : pass(`${f.moddirs.length} 个条目，无可疑项`)
    },
  },
  {
    id: 'L1-19',
    layer: L1,
    title: 'kernel cmdline 注入参数',
    severity: 'critical',
    why: 'cmdline 由 bootloader 传入。出现 selinux=0、androidboot.selinux=permissive、kernelsu.* 说明 boot 分区被改过。',
    how: 'CMDLINE → /proc/cmdline',
    pitfall: 'Android 10+ 默认不给 shell 读 cmdline，读不到记 skip。',
    run(f) {
      if (!f.cmdline) return skip('/proc/cmdline 不可读（高版本默认限制）')
      const bad = /(selinux=0|androidboot\.selinux=permissive|kernelsu|apatch|susfs|verifiedbootstate=orange)/i.exec(f.cmdline)
      return bad ? fail(`命中 "${bad[0]}"`) : pass('cmdline 无异常参数')
    },
  },
  {
    id: 'L1-20',
    layer: L1,
    title: 'OEM 解锁开关',
    severity: 'medium',
    why: 'sys.oem_unlock_allowed=1 表示系统允许解锁 bootloader。它是刷机的前置开关，位置在开发者选项里。',
    how: 'PROPS → sys.oem_unlock_allowed',
    run(f) {
      if (!has(f.props, 'sys.oem_unlock_allowed')) return skip('属性缺失')
      return f.props['sys.oem_unlock_allowed'] === '1' ? fail('sys.oem_unlock_allowed=1') : pass('已关闭')
    },
  },
  {
    id: 'L1-21',
    layer: L1,
    title: '各分区 fingerprint 一致性',
    severity: 'critical',
    why: '这是刷机检测里最狠的一招：整机 fingerprint 与 /system、/vendor、/product 各自的 fingerprint 必须同版本。只刷了某一个分区（比如 vendor 单独换），版本号就会对不上。',
    how: 'PARTFP → ro.build.fingerprint / ro.system.* / ro.vendor.* / ro.product.* / ro.odm.*',
    pitfall: 'OEM 定制 ROM 偶有 vendor 独立版本号（增量号不同但 build.id 相同），此时按「build.id 是否一致」判，别只看 incremental。',
    run(f) {
      // 按「同批构建组」比，而不是把所有分区拉平比：
      //   A 组 system/system_ext/product 来自同一个 super 镜像，必须同号；
      //   B 组 vendor/vendor_dlkm 一组，必须同号。
      // odm、bootimage、*_dlkm 由厂商单独出，版本号天然不同（本机 odm 用 HONORNLA 号），
      // 把它们混进来比会 100% 误报——这条判据的价值在抓「只换了 system 或只换了 vendor」。
      const GROUPS = {
        'system 镜像组': [/^ro\.system\.build\.fingerprint$/, /^ro\.system_ext\.build\.fingerprint$/, /^ro\.product\.build\.fingerprint$/],
        'vendor 镜像组': [/^ro\.vendor\.build\.fingerprint$/, /^ro\.vendor_dlkm\.build\.fingerprint$/],
      }
      const picked = []
      for (const [label, res] of Object.entries(GROUPS)) {
        for (const [k, v] of Object.entries(f.partfp)) {
          if (res.some((r) => r.test(k))) picked.push({ label, k, fp: parseFp(v) })
        }
      }
      const entries = picked.filter((e) => e.fp)
      if (entries.length < 2) return skip('只读到整机 fingerprint，无分区级指纹可对比')
      if (entries.length < 2) return skip('分区 fingerprint 格式无法解析')
      const bad = []
      for (const label of new Set(entries.map((e) => e.label))) {
        const own = entries.filter((e) => e.label === label)
        if (own.length < 2) continue
        const ids = new Set(own.map((e) => e.fp.id))
        if (ids.size > 1) {
          bad.push(`${label}：${own.map((e) => `${e.k.replace(/^ro\.|\.build\.fingerprint$/g, '')}=${e.fp.id}`).join(' / ')}`)
        }
      }
      if (bad.length) return fail(bad.join(' · '))
      const shown = entries.slice(0, 6).map((e) => `${e.k.replace(/^ro\.|\.build\.fingerprint$/g, '')}=${e.fp.id}`)
      return pass(`${entries.length} 个分区指纹分组一致：${shown.join(' · ')}`)
    },
  },
  {
    id: 'L1-22',
    layer: L1,
    title: 'system-as-root / system_other',
    severity: 'medium',
    why: 'ro.build.system_root_image 与 system_other 的取值反映分区布局。改过分区表或刷了 GSI，这两项常与机型资料不符。',
    how: 'TREBLE → ro.build.system_root_image / ro.build.system_other',
    run(f) {
      const sar = f.treble['ro.build.system_root_image']
      const other = f.treble['ro.build.system_other']
      if (sar === undefined && other === undefined) return skip('属性缺失')
      const hits = []
      if (sar === 'true' && !f.syspart.dirs.includes('/system/system')) hits.push('system_root_image=true 但无 /system/system')
      if (other === 'true' && !f.trebleDirs.includes('/system_ext')) hits.push('system_other=true 但无 /system_ext')
      return hits.length ? fail(hits.join(' · ')) : pass(`system_root_image=${sar || '?'} system_other=${other || '?'}`)
    },
  },
  {
    id: 'L1-23',
    layer: L1,
    title: 'recovery 二进制与服务',
    severity: 'high',
    why: '官方 user 版一般不暴露 /sbin/recovery 或 recovery 服务；自定义 recovery（TWRP/Fox）会留下这些。',
    how: 'RECOVERY → /sbin/recovery、/system/bin/recovery；INITSVC → init.svc.recovery',
    run(f) {
      // recovery 里的可读行才是证据；Permission denied 与 No such file 在 parse 层已剔除。
      const bin = f.recovery.filter((l) => /recovery/i.test(l))
      if (bin.length) return fail(bin.slice(0, 3).map((l) => l.replace(/\s+/g, ' ').slice(0, 60)).join(' · '))
      if (f.recoveryDenied > 0) return skip(`recovery 路径不可读（${f.recoveryDenied} 处 Permission denied），无法判定`)
      return pass('无 recovery 二进制')
    },
  },
  {
    id: 'L1-24',
    layer: L1,
    title: 'build 增量号异常',
    severity: 'medium',
    why: 'incremental 是 OTA 的版本号。为空、含 dev/test/unknown、或与 build.id 结构不符，说明版本信息被改过或来自非官方构建。',
    how: 'BUILDMETA → ro.build.version.incremental / ro.build.id',
    run(f) {
      const inc = f.buildmeta['ro.build.version.incremental'] || ''
      const id = f.buildmeta['ro.build.id'] || ''
      if (!inc) return skip('属性缺失')
      const bad = /(dev|test|unknown|local|eng|debug|0000)/i.test(inc)
      return bad ? fail(`incremental=${inc} · id=${id}`) : pass(`${id} / ${inc}`)
    },
  },


  {
    id: 'L1-25',
    layer: L1,
    title: '构建时间与 UTC 换算一致',
    severity: 'high',
    why: 'ro.build.date 是本地时间字符串，ro.build.date.utc 是同一时刻的 epoch。两者换算不一致，说明某一项被人手改过——改机工具常只改其中一个。',
    how: 'BUILDMETA → ro.build.date / ro.build.date.utc',
    pitfall: '时区差异要按属性里的时区缩写（CST/UTC/GMT+8）换算，不能直接按 UTC 比。换算误差允许 ±2 小时（历史时区数据差异）。',
    run(f) {
      const txt = f.buildmeta['ro.build.date'] || ''
      const utc = Number(f.buildmeta['ro.build.date.utc'] || 0)
      if (!txt || !utc) return skip('构建时间字段缺失')
      // 不用 Date.parse 直接吃原串：`CST` 在 Node 里会被当成美中部（GMT-6），
      // 而且年份在末尾，正则替换时区也不会命中——第一版就栽在这，误报 22 小时、6 小时。
      // 这里显式拆字段，再按属性里的时区缩写换算，时区不认识就只按 UTC 比。
      const m = txt.match(/([A-Z][a-z]{2})\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(\d{4})/)
      if (!m) return skip(`无法解析构建时间：${txt}`)
      const [, , mon, day, hh, mi, ss, tz, year] = m
      const base = Date.parse(`${mon} ${day}, ${year} ${hh}:${mi}:${ss} UTC`) / 1000
      if (!Number.isFinite(base)) return skip(`无法解析构建时间：${txt}`)
      // CST 既可能是中国(+8)也可能是美中部(-6)，两个候选都试，命中任一即算一致。
      const tzMap = { CST: [8, -6], CDT: [-5], 'GMT+8': [8], 'UTC+8': [8], HKT: [8], SGT: [8], JST: [9], UTC: [0], GMT: [0] }
      const cands = tzMap[tz] || [0]
      const best = Math.min(...cands.map((h) => Math.round(Math.abs(utc - (base - h * 3600)) / 60)))
      return best <= 120
        ? pass(`${txt} ≈ ${new Date(utc * 1000).toISOString()}（差 ${best} 分钟）`)
        : fail(`${txt} 与 utc=${utc} 相差约 ${Math.round(best / 60)} 小时`)
    },
  },
  {
    id: 'L1-26',
    layer: L1,
    title: '内核编译时间与系统构建时间',
    severity: 'medium',
    why: '内核串末尾带编译时间（SMP PREEMPT Tue Sep 29 …）。内核比系统镜像新很多，或者晚于系统构建时间，说明内核被单独重编/替换过。',
    how: 'VERSION → /proc/version；BUILDMETA → ro.build.date.utc',
    run(f) {
      const k = f.kernel || ''
      const sys = Number(f.buildmeta['ro.build.date.utc'] || 0)
      const m = k.match(/([A-Z][a-z]{2}) ([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) UTC (\d{4})/)
      if (!m || !sys) return skip('内核或系统构建时间缺失')
      const kt = Date.parse(`${m[2]} ${m[3]}, ${m[5]} ${m[4]} UTC`)
      if (!Number.isFinite(kt)) return skip('内核时间无法解析')
      const days = Math.round((kt - sys * 1000) / 86_400_000)
      if (days > 30) return fail(`内核比系统镜像新 ${days} 天（内核被重编或替换）`)
      if (days < -400) return fail(`内核比系统镜像旧 ${-days} 天（系统被换过）`)
      return pass(`内核与系统相差 ${days} 天`)
    },
  },

  {
    id: 'L1-27',
    layer: L1,
    title: '交叉验证：模块表 ↔ sysfs',
    severity: 'critical',
    why: '正常 insmod 会同时在 /proc/modules 列表和 /sys/module 建节点。只有一边有，说明有人专门清了另一边——这是隐藏模块的标准手法，比「模块存在」更硬。',
    how: 'CROSS X1 → /proc/modules 与 /sys/module',
    pitfall: '部分内核模块可以在加载后移除 sysfs 节点（设计如此），但 KSU 系不会；冲突时优先怀疑刻意隐藏。',
    run(f) {
      return crossOf(f, 'X1')
    },
  },
  {
    id: 'L1-28',
    layer: L1,
    title: '交叉验证：运行时属性 ↔ 磁盘属性文件',
    severity: 'critical',
    why: 'getprop 读的是属性服务，改机工具改的也是属性服务；/product/etc/build.prop 是磁盘上的真值。只改运行时，两者立刻不一致。',
    how: 'CROSS X2 → getprop 与 /product/etc/build.prop',
    pitfall: '/system/build.prop 在多数机型对 shell 不可读（-rw------- root），能读的是 /product/etc/build.prop；读不到记 skip。',
    run(f) {
      return crossOf(f, 'X2')
    },
  },

  {
    id: 'L1-29',
    layer: L1,
    title: '内核模块模板文件',
    severity: 'critical',
    fix: '删除 /data/local/tmp 下的模板与补丁工具：`rm -rf /data/local/tmp/magic`（需 root）。这些是免解锁 root 的落地物，留着等于留着工具链。',
    why: '免解锁 root 的流程是「按内核版本挑一个预制 .ko 模板，patch 后 insmod」。模板文件（susfs_guard_lkm、ksu-template、kpm）留在 tmp 里，说明这套流程在这台机器上跑过。',
    how: 'TMPJUNK → 文件名含 ksu-template / susfs / kpm / ko-kernelsu / ko_patch；TMPKO → *.ko',
    pitfall: '普通 kernelsu.ko 归 L2-11；这条专抓「模板/补丁工具」，它是免解锁方案独有的。',
    run(f) {
      const names = (f.tmpJunk || []).filter((n) => /template|susfs|kpm|ko_patch|ko-kernelsu|ksu-|ksm-/i.test(n))
      const kos = (f.tmpKo || []).filter((p) => /template|susfs|kpm|ko_patch|ksm-/i.test(p))
      const hits = [...new Set([...names, ...kos.map((p) => p.split('/').pop())])]
      if (!hits.length) return pass('tmp 里无模块模板文件')
      return fail(`${hits.length} 个：${hits.slice(0, 5).join(', ')}`)
    },
  },

  // ═══════════════════════════════════════════════════════════════
  {
    id: 'L1-30',
    layer: L1,
    title: '安全内核参数被放宽',
    severity: 'critical',
    fix: 'perf_event_paranoid 被改成 -1：需要 root 执行 `echo 3 > /proc/sys/kernel/perf_event_paranoid` 临时恢复；彻底恢复要刷回官方 boot（该值来自内核配置）。ASLR 同理改回 2。',
    why: 'perf_event_paranoid、randomize_va_space、kptr_restrict 是内核的安全开关。Android 默认 perf_event_paranoid=3（禁止非特权 perf 采样）、randomize_va_space=2（ASLR 全开）。被改成 -1 或 0，等于给注入与侧信道开了门——这一步跟 root 无关，是独立的一层。',
    how: 'SYSCTL → /proc/sys/kernel/{randomize_va_space,kptr_restrict,perf_event_paranoid,dmesg_restrict}',
    pitfall: '多数机型对这组文件是 Permission denied（记 skip）；能读到才是意外。个别厂商固件默认 perf_event_paranoid=2，不算异常。',
    run(f) {
      const s = f.sysctl || {}
      const hits = []
      const perf = s['perf_event_paranoid']
      if (perf !== undefined && perf !== 'NA') {
        const n = Number(perf)
        if (Number.isFinite(n) && n < 0) hits.push(`perf_event_paranoid=${perf}（允许任何进程采样内核事件）`)
      }
      const rvs = s['randomize_va_space']
      if (rvs !== undefined && rvs !== 'NA' && rvs !== '2') hits.push(`randomize_va_space=${rvs}（ASLR 未全开）`)
      const kptr = s['kptr_restrict']
      if (kptr !== undefined && kptr !== 'NA' && Number(kptr) === 0) hits.push('kptr_restrict=0（内核符号可读）')
      const dmesg = s['dmesg_restrict']
      if (dmesg !== undefined && dmesg !== 'NA' && Number(dmesg) === 0) hits.push('dmesg_restrict=0（内核日志开放）')
      if (hits.length) return fail(hits.join(' · '))
      const readable = Object.entries(s).filter(([, v]) => v && v !== 'NA')
      return readable.length ? pass(readable.map(([k, v]) => `${k}=${v}`).join(' · ')) : skip('这组内核参数都读不到（权限限制）')
    },
  },
  {
    id: 'L1-31',
    layer: L1,
    title: 'kpatch / kernel 分区有内容',
    severity: 'critical',
    why: 'MTK/高通设备有 kpatch（内核补丁）分区，出厂通常为空。里面出现数据，说明有人往里写过内核补丁——这是 APatch 一类方案或改 boot 的落点，且重启不会消失。',
    how: 'KPART → /dev/block/by-name/{kpatch,kernel}* 的扇区数（/sys/class/block/*/size）',
    pitfall: '部分厂商出厂就会写 kpatch（A/B 修补），所以先看 size 是否为 0；非 0 时报告只写「有内容」，不下「一定是 APatch」的结论。',
    run(f) {
      const listed = (f.kpart || []).filter((k) => k.size > 0)
      if (!listed.length) {
        const seen = (f.kpart || []).length
        return seen ? pass(`${seen} 个 kpatch/kernel 分区均为空`) : skip('没有 kpatch/kernel 分区或读不到大小')
      }
      return fail(listed.map((k) => `${k.name}=${k.size} 扇区（${Math.round((k.size * 512) / 1024)} KiB）`).join(' · '))
    },
  },

  // L2 提权与分区完整性（23）
  // ═══════════════════════════════════════════════════════════════
  {
    id: 'L2-01',
    layer: L2,
    title: 'su 通道可用',
    severity: 'critical',
    fix: '取消该 App 的 su 授权，或卸载管理器；`su -c id` 恢复为不可用即通过。',
    why: '最直接的一条：能 `su -c id` 拿到 uid=0，说明提权链路通着，不是「装过但没启用」。',
    how: 'SUPROBE → su -c id',
    run(f) {
      if (f.su.granted) return fail(`su -c id → ${f.su.raw.split('\n')[0]}`)
      if (!f.su.raw) return skip('探针无输出')
      return pass(f.su.raw.split('\n')[0].slice(0, 60))
    },
  },
  {
    id: 'L2-02',
    layer: L2,
    title: 'su 二进制落点',
    severity: 'high',
    why: '传统 root 会把 su 放进 /system/bin、/system/xbin、/sbin、/debug_ramdisk。KSU 系不落盘，所以「没找到」不能证明没 root——但找到就一定刷过。',
    how: 'SUBIN → 8 个常见路径逐个判存在',
    run(f) {
      return f.su.binaries.length ? fail(`存在：${f.su.binaries.join(', ')}`) : pass('8 个路径均无 su')
    },
  },
  {
    id: 'L2-03',
    layer: L2,
    title: '/data/adb 可读性',
    severity: 'critical',
    why: '/data/adb 是 Magisk/KSU 的配置中心（modules、magisk.db、ksud 都在这）。shell 能读说明目录权限被放开过。',
    how: 'DATAADB → ls -1 /data/adb',
    pitfall: 'Permission denied 是**好信号**（隔离还在）。别写成「未发现 root 目录」。',
    run(f) {
      if (f.su.dataAdb) return fail(`可读，含：${f.su.dataAdbList.slice(0, 6).join(', ')}`)
      return pass('Permission denied（隔离正常）')
    },
  },
  {
    id: 'L2-04',
    layer: L2,
    title: '刷机框架目录',
    severity: 'critical',
    fix: '卸载对应框架后清目录：`rm -rf /data/adb/magisk /data/adb/ksu`（需 root），再重启。',
    why: '/data/adb/magisk、/data/adb/ksu、/data/adb/ap 是各方案的装配点。目录在，方案就在，哪怕当前没启用。',
    how: 'ADBDIRS → /data/adb/* 与 modules/*',
    run(f) {
      if (!f.adbDirs.length) return skip('/data/adb 不可读，无法枚举')
      const bad = f.adbDirs.filter((d) => /magisk|ksu|apatch|kpatch|\/modules\//i.test(d))
      return bad.length ? fail(bad.slice(0, 8).join(', ')) : pass('无框架目录')
    },
  },
  {
    id: 'L2-05',
    layer: L2,
    title: 'root 授权数据库',
    severity: 'high',
    why: 'magisk.db 记录着哪些 App 拿过 root。文件存在本身就是证据，读不到内容也算。',
    how: 'MAGISKDB → ls -l /data/adb/magisk.db',
    run(f) {
      if (!f.magiskdb) return skip('不存在或不可读')
      return /\.db/.test(f.magiskdb) ? fail(f.magiskdb.split('\n')[0]) : pass()
    },
  },
  {
    id: 'L2-06',
    layer: L2,
    title: 'root 守护进程',
    severity: 'critical',
    why: 'ksud / magiskd / apd 常驻内存处理提权请求。进程在跑 = 通道活着，不只是「刷过」。',
    how: 'PS → 守护进程名',
    run(f) {
      const hit = f.procs.filter((p) => /^(ksud|magiskd|apd|kpatchd)/i.test(p.name))
      return hit.length ? fail(hit.map((p) => `${p.name}(pid ${p.pid})`).join(', ')) : pass('无守护进程')
    },
  },
  {
    id: 'L2-07',
    layer: L2,
    title: 'SELinux 模式',
    severity: 'critical',
    why: 'Enforcing 是 Android 的强制访问控制底座。刷机教程第一步常是 setenforce 0，改成 Permissive 就是「系统已被改造」的强信号。',
    how: 'SELINUX → getenforce',
    run(f) {
      if (!f.selinux) return skip('getenforce 无输出')
      return /enforcing/i.test(f.selinux) ? pass(f.selinux) : fail(`getenforce=${f.selinux}`)
    },
  },
  {
    id: 'L2-08',
    layer: L2,
    title: '系统分区可写',
    severity: 'critical',
    why: '官方镜像的所有系统分区都是 ro。任一分区 rw，说明能原地改系统文件——这是「真改机」而非 systemless。',
    how: 'SYSPART → mount | grep 系统分区',
    run(f) {
      if (!f.syspart.mounts.length) return skip('读不到系统分区挂载参数')
      const rw = f.syspart.mounts.filter((l) => /\brw[,\s]/.test(l))
      return rw.length ? fail(rw.slice(0, 3).map((l) => l.replace(/\s+/g, ' ').slice(0, 70)).join(' · ')) : pass(`${f.syspart.mounts.length} 个系统分区均为 ro`)
    },
  },
  {
    id: 'L2-09',
    layer: L2,
    title: '老式 root 目录',
    severity: 'medium',
    why: '/system/xbin、/sbin 在 Android 10+ 已废弃。它们存在通常说明刷过老式 root 包或残留 busybox。',
    how: 'SBIN → /sbin、/system/xbin、/debug_ramdisk',
    run(f) {
      if (!f.sbin) return skip('无输出')
      // /debug_ramdisk 是 Android 10+ 第一阶段的正常 tmpfs 挂载点，不属于 root 残留。
      const bad = f.sbin.split('\n').filter((l) => /^\/sbin$|^\/system\/xbin$/.test(l.trim()))
      return bad.length ? fail(bad.join(', ')) : pass('无 /sbin、/system/xbin（/debug_ramdisk 属正常）')
    },
  },
  {
    id: 'L2-10',
    layer: L2,
    title: '/data/local/tmp 落地物',
    severity: 'high',
    why: '这是 shell 可写目录，刷机脚本、ksu 安装器、exploit、payload 都爱往这放。文件名本身就是证据。',
    how: 'TMPJUNK → ls /data/local/tmp',
    pitfall: '普通 .sh 不算（本机 dsh-sh.sh 就被误判过）；只认文件名指向 root/注入/刷机件的。',
    run(f) {
      if (!f.tmpJunk.length) return skip('空目录或不可读')
      const bad = f.tmpJunk.filter((n) =>
        /(^su$|^ksu|magisk|frida|kernelsu|apatch|susfs|\.ko$|exploit|payload|inject|boot\.img|vbmeta|(^|[_\-])(su|root|ksu|ksud)([_\-.]|$))/i.test(n),
      )
      return bad.length ? fail(`可疑：${bad.slice(0, 8).join(', ')}`) : pass(`${f.tmpJunk.length} 个文件，无匹配`)
    },
  },
  {
    id: 'L2-11',
    layer: L2,
    title: '/data/local/tmp 的内核模块',
    severity: 'critical',
    fix: '删除 tmp 里的 .ko：`rm -f /data/local/tmp/**/*.ko`（需 root）。注意这是「曾经 insmod 过」的证据，删文件不会卸载已加载的模块。',
    why: '有人把 .ko 放 tmp 里 insmod。文件在 = 这台机器上跑过内核级方案，而且多半是手动加载的。',
    how: 'TMPKO → find /data/local/tmp -name "*.ko"',
    run(f) {
      return f.tmpKo.length ? fail(`${f.tmpKo.length} 个：${f.tmpKo.slice(0, 5).join(', ')}`) : pass('无 .ko 残留')
    },
  },
  {
    id: 'L2-12',
    layer: L2,
    title: 'busybox / 自制工具箱',
    severity: 'low',
    why: 'busybox 是刷机包的常客（提供 rm/mount/insmod 等）。它本身不是错，但配合其它痕迹说明系统被改造过。',
    how: 'TOOLBOX → which busybox toybox',
    run(f) {
      if (!f.toolbox) return skip('无输出')
      return /busybox/i.test(f.toolbox) ? fail(f.toolbox.split('\n').slice(0, 2).join(' · ')) : pass('仅 toybox')
    },
  },
  {
    id: 'L2-13',
    layer: L2,
    title: 'adbd 以 root 运行',
    severity: 'critical',
    why: 'adbd 给 root（id 显示 uid=0）说明系统是 userdebug/eng，或 adbd 被替换。刷机机几乎必现。',
    how: 'ID → 当前 shell 身份',
    pitfall: 'adb shell 默认是 uid=2000(shell)，这是正常的；只有 uid=0 才是命中。',
    run(f) {
      if (!f.id) return skip('id 无输出')
      return /uid=0/.test(f.id) ? fail(f.id) : pass(f.id)
    },
  },
  {
    id: 'L2-14',
    layer: L2,
    title: '属性里的 root 标记',
    severity: 'medium',
    why: '部分方案/模块会写 persist.sys.root、ro.debug.magiskd 之类的状态位，属于「自己承认」。',
    how: 'PROPS → 匹配 root/magisk 关键字',
    pitfall: '厂商也写 persist.sys.root.status，值为 0/false/disabled 表示**没有** root，不算命中。',
    run(f) {
      const bad = Object.keys(f.props).filter((k) => {
        if (!/^(persist\.sys\.(root|magisk)|ro\.(root|debug\.magisk)|init\.svc\.magiskd)/i.test(k)) return false
        const v = String(f.props[k] || '').toLowerCase()
        return !/^(0|false|off|disabled|no|none|\s*)$/.test(v)
      })
      return bad.length ? fail(bad.map((k) => `${k}=${f.props[k]}`).join(' · ')) : pass('无 root 标记属性')
    },
  },
  {
    id: 'L2-15',
    layer: L2,
    title: '刷机残留（recovery / TWRP）',
    severity: 'high',
    why: 'TWRP、OrangeFox 会在 /cache/recovery、/data/misc/recovery、/sdcard/TWRP 留日志与配置。刷过自定义 recovery 必有。',
    how: 'RECOVERY → /cache/recovery/last_log、/sdcard/TWRP、/sdcard/OrangeFox',
    run(f) {
      const hits = f.recovery.filter((l) => /cache\/recovery|TWRP|OrangeFox|\/Fox|data\/misc\/recovery/i.test(l))
      if (hits.length) return fail(hits.slice(0, 4).map((l) => l.replace(/\s+/g, ' ').slice(0, 60)).join(' · '))
      if (f.recoveryDenied > 0) return skip(`刷机目录不可读（${f.recoveryDenied} 处 Permission denied），无法判定`)
      return pass('无 recovery 日志与刷机目录')
    },
  },
  {
    id: 'L2-16',
    layer: L2,
    title: 'OTA / 更新引擎痕迹',
    severity: 'medium',
    why: '刷过机常伴随 OTA 失败记录（update_engine_log）、手动投递的 update.zip、recovery command 文件。',
    how: 'OTATRACE → /data/misc/update_engine_log、/cache/recovery/command、/data/ota',
    run(f) {
      if (f.otaTrace.length) return fail(f.otaTrace.slice(0, 4).map((l) => l.replace(/\s+/g, ' ').slice(0, 60)).join(' · '))
      if (f.otaDenied > 0) return skip(`OTA 目录不可读（${f.otaDenied} 处 Permission denied），无法判定`)
      return pass('无 OTA 痕迹')
    },
  },

  // ═══════════════════════════════════════════════════════════════
  {
    id: 'L2-17',
    layer: L2,
    title: '隐蔽位置的 su',
    severity: 'critical',
    fix: '删除易失位置的 su：`rm -f /dev/su /data/local/tmp/su /data/local/tmp/*-su`（需 root），重启后确认不再出现。',
    why: '临时 root 不把 su 放进 /system，而是塞在易失位置：/dev/su、/dev/socket/su、/data/local/tmp/su，甚至按 pid 命名成 pc12345-su。这类文件重启即消失，是「临时 root」最直接的物证。',
    how: 'SUHIDE → 10 个易失路径 + /data/local/tmp 下的 *-su',
    pitfall: 'KSU 系本身不落 su；找到 su 文件说明是传统/临时方案，找不到不等于没 root（见 L1-02）。',
    run(f) {
      const hits = [...(f.suHide || []), ...(f.suHideFiles || [])]
      if (hits.length) return fail(hits.slice(0, 4).map((l) => l.replace(/\s+/g, ' ').slice(0, 70)).join(' · '))
      return pass('10 个易失路径都没有 su')
    },
  },
  {
    id: 'L2-18',
    layer: L2,
    title: 'tmp 下的提权工具',
    severity: 'critical',
    fix: '清空 tmp 下的提权工具链：`rm -rf /data/local/tmp/magic`；如果还要用，至少每次用完就删。',
    why: '临时 root 的工具链（su 二进制、cred 提权、exploit、payload、ko_patch）通常放在 /data/local/tmp。可执行 + 文件名特征 + ELF 魔数三者一致，就是物证。',
    how: 'TMPEXEC → +x 文件；TMPELF → ELF 魔数校验；TMPJUNK → 文件名特征',
    run(f) {
      const byName = (f.tmpJunk || []).filter((n) =>
        // 不用宽泛的 root：dshroot-rc1.tgz 这类环境文件名会误报（本机实测踩过）
        /(^-?\d*-?su$|su[-_]|cred|exploit|payload|inject|ko_patch|susfs|kernelsu|kpm|^ksu|magisk|rootkit|rootmgr)/i.test(n),
      )
      const elf = (f.tmpElf || []).filter((p) => /(su|cred|exploit|payload|inject|patch|ksu|magisk|susfs)/i.test(p.split('/').pop() || ''))
      const exec = (f.tmpExec || []).filter((p) => /(su|cred|exploit|payload|inject|patch|ksu|magisk|susfs|\.ko$)/i.test(p))
      const hits = [...new Set([...byName.map((n) => `/data/local/tmp/${n}`), ...elf, ...exec])]
      if (!hits.length) return pass('tmp 下无非预期可执行工具')
      return fail(`${hits.length} 个：${hits.slice(0, 5).join(', ')}`)
    },
  },
  {
    id: 'L2-19',
    layer: L2,
    title: 'tmp 目录近期写入',
    severity: 'high',
    fix: '24 小时内写过东西说明刚用过；配合 L2-17/L2-18 一起判断，处理完再复测时间戳。',
    why: '临时 root 每次使用都会往 /data/local/tmp 写文件。目录里出现 24 小时内的新文件，说明这台机器刚刚被提权工具动过。',
    how: 'TMPTIME → date +%s 与 ls -lt',
    pitfall: '正常工具（下载器、调试脚本）也往这写；只有「新文件 + 名字命中」才判命中，其余只作旁证。',
    run(f) {
      const { now, lines } = f.tmpTime || {}
      if (!now || !lines?.length) return skip('读不到 tmp 时间')
      const suspicious = []
      for (const line of lines) {
        const m = line.match(/\s(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})\s+(.+)$/)
        if (!m) continue
        const ts = Date.parse(`${m[1]}T${m[2]}:00+08:00`)
        if (!Number.isFinite(ts)) continue
        const hours = (now * 1000 - ts) / 3_600_000
        if (hours >= 0 && hours <= 24 && /su|cred|exploit|payload|inject|patch|ksu|magisk|susfs|\.ko/i.test(m[3])) {
          suspicious.push(`${m[3]}（${Math.round(hours)} 小时前）`)
        }
      }
      return suspicious.length ? fail(`24 小时内：${suspicious.slice(0, 3).join(', ')}`) : pass('24 小时内无提权相关新文件')
    },
  },
  {
    id: 'L2-20',
    layer: L2,
    title: 'tmpfs 覆盖系统路径',
    severity: 'critical',
    fix: '找出那条 tmpfs 挂载并卸载：`umount /system`（需 root），然后确认 `mount | grep tmpfs` 里没有系统分区。',
    why: '临时改系统最省事的办法是往 /system、/vendor 上叠一层 tmpfs：文件改了、重启就恢复、分区指纹也不变。这是「临时改机」的典型手法。',
    how: 'TMPFSYS → mount 里 tmpfs on /system|/vendor|/product|/odm',
    pitfall: '/apex、/dev、/mnt 用 tmpfs 是正常设计；只有覆盖系统分区才算。',
    run(f) {
      const hits = f.tmpfsSys || []
      return hits.length ? fail(hits.slice(0, 3).map((l) => l.replace(/\s+/g, ' ').slice(0, 70)).join(' · ')) : pass('系统分区无 tmpfs 覆盖')
    },
  },
  {
    id: 'L2-21',
    layer: L2,
    title: 'root 身份的非系统进程',
    severity: 'critical',
    why: '临时 root 跑完后常留一个 root 身份的常驻进程（su --daemon、sh、注入器）。它 PPID 不是 init，名字也不在系统白名单里。',
    how: 'PS → uid=root 且 PPID ∉ {1,2}，排除系统服务名',
    pitfall: 'iptables-restore、vold、installd、zygote 这些也是 root，在排除名单里。',
    run(f) {
      const SYS = /^(init|kthreadd|\[.*\]|iptables-restore|ip6tables-restore|vold|installd|zygote|zygote64|surfaceflinger|servicemanager|logd|tombstoned|netd|lmkd|audioserver|cameraserver|media|storaged|keystore|gatekeeper|wpa_supplicant|hostapd|prng_seeder|usb_port|artd|magiskd|ksud|sh|ash)$/i
      const hit = (f.procs || []).filter((p) => p.user === 'root' && p.ppid !== 0 && p.ppid !== 1 && p.ppid !== 2 && !SYS.test(p.name))
      if (!hit.length) return pass('无 root 身份的非系统进程')
      return fail(hit.slice(0, 5).map((p) => `${p.name}(pid ${p.pid}, ppid ${p.ppid})`).join(', '))
    },
  },
  {
    id: 'L2-22',
    layer: L2,
    title: '进程被 ptrace 附加',
    severity: 'high',
    fix: '看被附加的是哪个进程：若是自家 App 的「等待调试器」，关掉开发者选项里的等待调试即可；否则查 ptrace 的源头。',
    why: '临时 root 和注入工具常用 ptrace 挂进程改内存。TracerPid 非 0 说明有进程正被跟踪——正常系统里只有调试器会这么干。',
    how: 'PTRACE → /proc/<pid>/status 的 TracerPid',
    pitfall: '开发者选项里的「等待调试器」会让自家 App 被跟踪；命中时看是不是应用自己的 pid。',
    run(f) {
      const hits = f.ptrace || []
      return hits.length ? fail(hits.slice(0, 4).join(' · ')) : pass('无被 ptrace 附加的进程')
    },
  },

  {
    id: 'L2-23',
    layer: L2,
    title: 'overlay / bind 改写系统视图',
    severity: 'critical',
    why: 'systemless 方案不改分区内容，只改挂载视图：overlay 的 upperdir 指向 /data，或者把 /data 里的文件 bind 到 /system。分区指纹照样通过，只有挂载表能看出来。',
    how: 'OVERLAY → mountinfo 的 upperdir=/data；BINDMOUNT → mount 里非块设备源挂到系统路径',
    pitfall: 'Android 10+ 的 /product、/apex 本身就是 overlay，但 upperdir 在 /system 或只读分区；指向 /data 才是改机。',
    run(f) {
      const ov = (f.overlayData || []).filter((l) => /upperdir=\/data|upperdir=\/data\/adb/i.test(l))
      const bind = (f.bindSys || []).filter((l) => !/\/dev\/block|\/dev\/root|overlay|rootfs/i.test(l))
      const hits = [...ov, ...bind]
      if (!hits.length) return pass('系统路径无 /data 侧 overlay 或异常 bind')
      return fail(hits.slice(0, 3).map((l) => l.replace(/\s+/g, ' ').slice(0, 80)).join(' · '))
    },
  },

  // L3 刷机工具与模块（34）
  // ═══════════════════════════════════════════════════════════════
  {
    id: 'L3-01',
    layer: L3,
    title: 'Zygisk 伴随进程',
    severity: 'critical',
    why: 'Zygisk 是 Magisk 的注入框架，会在每个 App 进程里注入。它的伴随进程名固定，是刷机环境最明显的运行时痕迹。',
    how: 'PS → 匹配 zygisk',
    run(f) {
      const hit = f.procs.filter((p) => SUSPECT_PROC[0].re.test(p.name))
      return hit.length ? fail(hit.map((p) => `${p.name}(pid ${p.pid}, ppid ${p.ppid})`).join(', ')) : pass('无 zygisk 进程')
    },
  },
  {
    id: 'L3-02',
    layer: L3,
    title: 'Frida 服务端进程',
    severity: 'high',
    why: 'Frida 是动态插桩工具，刷机调试/脱壳常用。它在跑说明这台机器正被当作调试环境。',
    how: 'PS → 匹配 frida/gum/gadget',
    run(f) {
      const hit = f.procs.filter((p) => SUSPECT_PROC[1].re.test(p.name))
      return hit.length ? fail(hit.map((p) => p.name).join(', ')) : pass('无 frida 进程')
    },
  },
  {
    id: 'L3-03',
    layer: L3,
    title: '注入框架端口',
    severity: 'high',
    why: '27042/27043（Frida）、23946（IDA/gdbserver）在监听，说明调试通道开着。端口比进程名更难藏。',
    how: 'SS / TCP / TCP6 → 监听端口',
    run(f) {
      const hits = INJECT_PORTS.filter((p) => f.ports.includes(p.port))
      return hits.length ? fail(hits.map((p) => `${p.port} ${p.title}`).join(' · ')) : pass('无注入类端口')
    },
  },
  {
    id: 'L3-04',
    layer: L3,
    title: 'Xposed / LSPosed 进程',
    severity: 'high',
    why: 'Xposed 系改 Java 层行为，是刷机后最常见的「改造系统行为」手段（改机型、去校验、改权限）。',
    how: 'PS → 匹配 xposed/lsposed/riru',
    run(f) {
      const hit = f.procs.filter((p) => SUSPECT_PROC[2].re.test(p.name))
      return hit.length ? fail(hit.map((p) => p.name).join(', ')) : pass('无 xposed 进程')
    },
  },
  {
    id: 'L3-05',
    layer: L3,
    title: 'root 管理器已安装',
    severity: 'critical',
    fix: '卸载管理器包（如 `pm uninstall com.sukisu.nova`）并重启；注意这只去掉 UI 证据，内核模块另算。',
    why: '管理器是刷机方案的用户态入口。装着就说明这套流程在这台机器上跑过。',
    how: 'PKGS → pm list packages -3 匹配管理器包名',
    run(f) {
      const hit = f.packages.filter((p) => PKG_ROOT.test(p))
      return hit.length ? fail(hit.join(', ')) : pass(`扫描 ${f.packages.length} 个第三方包，无管理器`)
    },
  },
  {
    id: 'L3-06',
    layer: L3,
    title: '框架 / 隐藏模块已安装',
    severity: 'high',
    why: 'Shamiko、HideMyApplist 这类工具专门用来「不被发现」——装了它们说明这台机器上有需要隐藏的东西。',
    how: 'PKGS → 匹配 lsposed/xposed/shamiko/hide',
    run(f) {
      const hit = f.packages.filter((p) => PKG_FRAME.test(p))
      return hit.length ? fail(hit.join(', ')) : pass()
    },
  },
  {
    id: 'L3-07',
    layer: L3,
    title: '刷机工具包',
    severity: 'high',
    why: 'TWRP App、OrangeFox、fastboot/EDL 工具、自定义 ROM 安装器——这些是刷机动作的直接证据，比「root 痕迹」更早出现。',
    how: 'PKGS → 匹配 twrp/orangefox/fastboot/edl/rom 安装器',
    run(f) {
      const hit = f.packages.filter((p) => PKG_FLASH.test(p) && !PKG_ROOT.test(p))
      return hit.length ? fail(hit.join(', ')) : pass()
    },
  },
  {
    id: 'L3-08',
    layer: L3,
    title: '改机 / 伪装工具',
    severity: 'high',
    why: '改机型、改 IMEI、改设备 ID 的工具属于「改机」，是刷机环境的延伸。它们直接改系统属性或 hook 框架。',
    how: 'PKGS → 匹配 device id changer / fake device / 机型伪装',
    run(f) {
      const hit = f.packages.filter((p) => PKG_SPOOF.test(p))
      return hit.length ? fail(hit.join(', ')) : pass()
    },
  },
  {
    id: 'L3-09',
    layer: L3,
    title: '注入类 so 映射',
    severity: 'high',
    why: 'hook 框架靠加载 so 工作（libsubstrate、libriru、libdobby）。maps 里出现这些名字说明注入已生效。',
    how: 'MAPS_SO → /proc/self/maps 的 .so',
    run(f) {
      return f.suspectSo.length ? fail(f.suspectSo.slice(0, 6).join(', ')) : pass('无注入框架 so')
    },
  },
  {
    id: 'L3-10',
    layer: L3,
    title: 'Zygisk / Riru 模块目录',
    severity: 'critical',
    why: '/data/adb/modules 下的 zygisksu、riru、lsposed 目录，是「模块已装配」的静态证据，不依赖进程是否在跑。',
    how: 'ZYGISK → /data/adb/modules/zygisksu 等',
    run(f) {
      if (!f.zygiskDirs.length) return skip('/data/adb 不可读，无法枚举')
      return fail(f.zygiskDirs.slice(0, 6).join(', '))
    },
  },
  {
    id: 'L3-11',
    layer: L3,
    title: 'Magisk / KSU 模块清单',
    severity: 'high',
    why: '每个模块目录都是一段能改系统的代码。模块越多，系统偏离官方越远；数量本身就是风险。',
    how: 'ADBDIRS → modules/*',
    run(f) {
      if (!f.adbDirs.length) return skip('/data/adb 不可读')
      const mods = f.adbDirs.filter((d) => /\/modules\//.test(d))
      return mods.length ? fail(`${mods.length} 个模块：${mods.slice(0, 6).join(', ')}`) : pass('无模块目录')
    },
  },
  {
    id: 'L3-12',
    layer: L3,
    title: '系统区的框架包',
    severity: 'high',
    why: '把框架装进 /system/priv-app 是老式做法（获得系统权限）。`pm list packages -s` 能查出来。',
    how: 'SYSPKGS → pm list packages -s | grep 框架关键字',
    run(f) {
      return f.sysPackages.length ? fail(f.sysPackages.join(', ')) : pass('系统区无框架包')
    },
  },
  {
    id: 'L3-13',
    layer: L3,
    title: 'init 服务残留',
    severity: 'high',
    why: '刷机包常注册 init 服务（重启后自动拉起守护）。init.svc.* 里出现非系统服务名，说明有东西随开机启动。',
    how: 'INITSVC → getprop init.svc.*',
    run(f) {
      if (!f.initSvc.length) return skip('未读到 init 服务列表')
      const bad = f.initSvc.filter((n) => /magisk|ksu|susfs|zygisk|riru|xposed|daemon.?su|root/i.test(n))
      return bad.length ? fail(bad.join(', ')) : pass(`${f.initSvc.length} 个服务，无可疑项`)
    },
  },
  {
    id: 'L3-14',
    layer: L3,
    title: 'SELinux 上下文异常',
    severity: 'high',
    why: '正常 adb shell 的上下文是 u:r:shell:s0。刷过机后常出现 permissive 域、su 域，或 /system 的标签被改成可写域。',
    how: 'SELCTX → id -Z 与 ls -Zd /system',
    run(f) {
      const shell = f.selctx.shell || ''
      if (!shell) return skip('读不到 SELinux 上下文')
      const bad = /unconfined|su:s0|permissive|magisk/i.test(shell)
      return bad ? fail(shell) : pass(shell.slice(0, 60))
    },
  },
  {
    id: 'L3-15',
    layer: L3,
    title: 'recovery 启动标志',
    severity: 'high',
    why: 'ro.boot.mode / force_normal_boot 记录本次是从哪个模式起来的。带 recovery/fastboot 字样说明设备正在刷机流程里。',
    how: 'PROPS → ro.boot.mode / ro.boot.force_normal_boot',
    run(f) {
      const mode = f.props['ro.boot.mode'] || f.props['ro.boot.force_normal_boot'] || ''
      if (!mode) return skip('未暴露启动模式属性')
      return /normal|^0$|^1$/.test(mode) && !/recovery|fastboot/i.test(mode) ? pass(`mode=${mode}`) : fail(`mode=${mode}`)
    },
  },
  {
    id: 'L3-16',
    layer: L3,
    title: '代理类端口',
    severity: 'low',
    why: '8080/8888 有监听说明流量可能被本地代理接管；刷机调试常配合抓包看明文。',
    how: 'SS / TCP → 端口集合',
    run(f) {
      const hits = [8080, 8888].filter((p) => f.ports.includes(p))
      return hits.length ? fail(`监听：${hits.join(', ')}`) : pass()
    },
  },
  {
    id: 'L3-17',
    layer: L3,
    title: 'Treble / GSI 痕迹',
    severity: 'high',
    why: '刷 GSI（通用系统镜像）是低成本改造手段：/system_ext、/product、/odm 布局与 ro.treble.enabled 会与机型资料不符。',
    how: 'TREBLE → ro.treble.enabled 与系统分区目录',
    run(f) {
      const tr = f.treble['ro.treble.enabled'] || ''
      if (!tr) return skip('属性缺失')
      const dirs = new Set(f.trebleDirs)
      if (tr === 'true' && !dirs.has('/system_ext') && !dirs.has('/product')) {
        return fail('treble 已启用但缺 /system_ext 与 /product（分区布局异常，疑似改过分区或刷了 GSI）')
      }
      return pass(`treble=${tr} · ${f.trebleDirs.join(' ') || '无分区目录'}`)
    },
  },
  {
    id: 'L3-18',
    layer: L3,
    title: 'A/B 槽位与动态分区',
    severity: 'medium',
    why: '槽位（_a/_b）与 dynamic_partitions 决定刷机方式。属性与分区清单对不上（有槽位却无 boot_a/boot_b）说明分区表被整过。',
    how: 'SLOT → ro.boot.slot_suffix 等；VBMETA → by-name 分区清单',
    run(f) {
      const slot = f.slot['ro.boot.slot_suffix'] || ''
      const dyn = f.slot['ro.boot.dynamic_partitions'] || f.slot['ro.virtual_ab.enabled'] || ''
      if (!slot && !dyn) return skip('未暴露槽位属性')
      const parts = f.vbmeta.partitions
      if (slot && parts.length) {
        const hasSlotted = parts.some((p) => /_(a|b)$/.test(p))
        if (!hasSlotted) return fail(`slot_suffix=${slot} 但分区清单无 _a/_b 分区`)
        return pass(`slot=${slot} · dynamic=${dyn || '?'} · ${parts.length} 个分区`)
      }
      return pass(`slot=${slot || '-'} · dynamic=${dyn || '-'}`)
    },
  },
  {
    id: 'L3-19',
    layer: L3,
    title: '内核模块参数目录',
    severity: 'high',
    why: '加载的模块会在 /sys/module/<name>/parameters 暴露参数（如 ksu 的 version）。这是「模块真的在跑」的第二处证据。',
    how: 'MODDIRS → /sys/module 条目',
    run(f) {
      if (!f.moddirs.length) return skip('读不到 /sys/module')
      const bad = f.moddirs.filter((m) => /ksu|kernelsu|apatch|susfs|shamiko/i.test(m))
      return bad.length ? fail(`/sys/module 含 ${bad.join(', ')}`) : pass('无 root 框架模块目录')
    },
  },
  {
    id: 'L3-20',
    layer: L3,
    title: 'adb 调试连接',
    severity: 'low',
    why: 'adb 连着说明外部主机能在运行时读日志、跑 shell、推文件——刷机调试的常态通道。',
    how: 'ADBCONN → ss -tn 统计',
    run(f) {
      return f.adbConns > 0 ? fail(`${f.adbConns} 条 adb 相关连接`) : pass('无 adb 连接')
    },
  },

  {
    id: 'L3-21',
    layer: L3,
    title: '月虹 / zn- 系隐藏框架',
    severity: 'critical',
    fix: '卸载隐藏框架包并停掉守护进程：`pm uninstall roro.stellar.yuehong`，重启后确认 zn-* / stellar_* 进程消失。',
    why: '这类「一键隐藏」框架的工作方式是在 root 之上再加一层伪装：把模块目录、进程、mount 视图对检测方隐藏。它的守护进程固定以 zn- 前缀命名、由 init 直接拉起（PPID=1），并且常带一个伪装成系统组件的伴生包。',
    how: 'ZNFRAME → ps 的 zn-* 进程；PKGS → 隐藏框架包名 / 伪装成系统组件的包；KEYBOX → 模块目录',
    pitfall: '社区里同名模块很多（月虹、白狐、HideMyApplist），进程前缀不统一；命中的是「进程/包/模块三者之一」，要写清是哪一种证据。',
    run(f) {
      const hits = []
      const procs = f.zn.procs || []
      // ps 行格式：PID PPID USER NAME [NAME 后面的额外字段]。
      // 之前取「最后一个空格段」，把 `zn-zygisk-companion64 YHGames` 取成了 YHGames，证据读起来是错的。
      const nameOf = (l) => {
        const m = String(l).match(/^\s*\d+\s+\d+\s+\S+\s+(.+)$/)
        return m ? m[1].trim() : String(l).trim()
      }
      if (procs.length) hits.push(`进程：${procs.slice(0, 4).map(nameOf).join(', ')}`)
      const pkgs = f.packages.filter((p) => /yuehong|stellar|zn-|\.hide$/i.test(p))
      if (pkgs.length) hits.push(`包：${pkgs.join(', ')}`)
      if ((f.zn.modules || []).length) hits.push(`模块：${f.zn.modules.slice(0, 3).join(', ')}`)
      return hits.length ? fail(hits.join(' · ')) : pass('无 zn- 系进程与月虹包')
    },
  },
  {
    id: 'L3-22',
    layer: L3,
    title: 'binder 服务被劫持',
    severity: 'critical',
    why: '隐藏框架常往 servicemanager 注册自己的 binder 服务（供注入端调用）。service list 里出现非系统命名的服务，或服务总数明显偏离该机型基线，就是劫持证据。',
    how: 'BINDER → service list 总数与可疑服务名',
    pitfall: '服务总数因机型/版本差异很大（本机 483）；只看「异常命名」这一条，不要用总数阈值定罪。',
    run(f) {
      if (!f.binder.total) return skip('service list 读不到（可能被隐藏）')
      if (f.binder.suspect.length) return fail(`${f.binder.suspect.length} 个可疑服务：${f.binder.suspect.slice(0, 5).join(' | ')}`)
      return pass(`${f.binder.total} 个服务，无异常命名`)
    },
  },
  {
    id: 'L3-23',
    layer: L3,
    title: '系统进程可执行文件异常',
    severity: 'critical',
    why: 'zygote / system_server / surfaceflinger 的 exe 必须来自 /system 或 /apex。指向 /data、/data/adb、/data/local/tmp 说明系统进程被替换或重定向过。',
    how: 'SYSPROC → /proc/<pid>/exe',
    pitfall: 'shell 读不到 root 进程的 exe（Permission denied）是常态，记 skip 而不是命中。',
    run(f) {
      const known = (f.sysproc || []).filter((x) => x.exe)
      if (!known.length) return skip('系统进程 exe 读不到（shell 权限限制）')
      const bad = known.filter((x) => !/^\/(system|apex|vendor|system_ext)\//.test(x.exe))
      return bad.length ? fail(bad.map((x) => `${x.name} → ${x.exe}`).join(' · ')) : pass(`${known.length} 个系统进程路径正常`)
    },
  },
  {
    id: 'L3-24',
    layer: L3,
    title: '系统应用被替换',
    severity: 'critical',
    why: 'SystemUI、Settings、framework 都在 /system/priv-app 或 /system/framework，签名是厂商平台签名。codePath 跑到 /data，或签名对不上，说明系统应用被换成了改过的版本。',
    how: 'SYSPKG → dumpsys package 的 codePath 与 signatures',
    pitfall: '签名只取前 8 位做比对，不同厂商平台签名天生不同，不能跨机型比对；只判「同一台机器上三个系统应用签名是否一致」。',
    run(f) {
      const pkgs = (f.syspkg || []).filter((x) => x.codePath)
      if (!pkgs.length) return skip('系统应用信息读不到')
      const bad = pkgs.filter((x) => !/^\/(system|apex|product|system_ext)\//.test(x.codePath))
      if (bad.length) return fail(bad.map((x) => `${x.name} → ${x.codePath}`).join(' · '))
      const sigs = new Set(pkgs.map((x) => x.sigs).filter(Boolean))
      if (sigs.size > 1) return fail(`系统应用签名不一致：${[...sigs].join(' / ')}`)
      return pass(`${pkgs.length} 个系统应用路径与签名一致`)
    },
  },
  {
    id: 'L3-25',
    layer: L3,
    title: 'keybox / attestation 伪造组件',
    severity: 'critical',
    fix: '删除 keybox：`rm -f /data/adb/keybox.xml` + 卸载 PIF/TrickyStore 模块，然后重启；attestation 会回到「无法通过」的真实状态。',
    why: 'Google 的硬件密钥证明（Key Attestation）用设备内置密钥签名证书链。刷机圈的做法是塞一份泄漏的 keybox.xml 让 attestation 继续「通过」——文件出现即证据，不需要解析内容。',
    how: 'KEYBOX → /data/adb/keybox.xml、模块内 keybox.xml；PKGS → PIF / TrickyStore / KeyAttestation',
    pitfall: '没有 keybox.xml 不代表 attestation 一定通过：有的方案把证书编译进模块 so 里，只能靠 L3-13/14 的模块目录间接判断。',
    run(f) {
      const files = f.keybox.files || []
      const mods = f.keybox.modules || []
      const apps = f.packages.filter((p) => /keyattest|integrityfix|tricky|\bpif\b|vbmeta|spoof/i.test(p))
      const hits = []
      if (files.length) hits.push(`keybox：${files.slice(0, 3).join(', ')}`)
      if (mods.length) hits.push(`模块：${mods.slice(0, 3).join(', ')}`)
      if (apps.length) hits.push(`应用：${apps.join(', ')}`)
      return hits.length ? fail(hits.join(' · ')) : pass('无 keybox 文件与伪造组件')
    },
  },
  {
    id: 'L3-26',
    layer: L3,
    title: '系统 CA 库与 otacerts 异常',
    severity: 'high',
    why: '改机常伴随往系统 CA 库塞自签证书（做 MITM 或让某个「验证」通过）。系统 CA 数量明显偏离基线、出现用户级 CA、otacerts.zip 被替换，都是证据。',
    how: 'CACERT → /system/etc/security/cacerts 数量、/data/misc/user/0/cacerts-added、otacerts.zip',
    pitfall: 'CA 数量随 Android 版本变化（本机 145 属正常区间）；用户 CA 目录读不到是权限问题，记 skip。',
    run(f) {
      const n = f.cacert.systemCount
      if (!n) return skip('读不到系统 CA 库')
      const hits = []
      if (n < 100 || n > 220) hits.push(`系统 CA 数量异常：${n}`)
      if ((f.cacert.userAdded || []).length) hits.push(`用户 CA ${f.cacert.userAdded.length} 个：${f.cacert.userAdded.slice(0, 2).join(', ')}`)
      if (/Permission denied/.test(f.cacert.otacerts || '')) hits.push('otacerts.zip 读不到')
      return hits.length ? fail(hits.join(' · ')) : pass(`系统 CA ${n} 个，无用户 CA${f.cacert.userAddedDenied ? '（用户目录不可读）' : ''}`)
    },
  },

  {
    id: 'L3-27',
    layer: L3,
    title: '交叉验证：系统应用数量',
    severity: 'high',
    why: 'pm 列表走 package manager，/system/priv-app 是磁盘目录。有包被隐藏或替换时，两个数字会差很多。',
    how: 'CROSS X3 → pm list packages -s 与 /system/priv-app 目录数',
    pitfall: '一个目录可能对应多个包（拆包），差 35% 以内属正常；只看大偏差。',
    run(f) {
      return crossOf(f, 'X3')
    },
  },
  {
    id: 'L3-28',
    layer: L3,
    title: '交叉验证：注入框架三源',
    severity: 'critical',
    why: '进程、模块目录、注入端口是三个独立来源。只有一处可见时，另两处很可能是被隐藏而不是真没有——单源结论不能当「没装」。',
    how: 'CROSS X6 → ps / /data/adb/modules / ss',
    run(f) {
      return crossOf(f, 'X6')
    },
  },

  // ═══════════════════════════════════════════════════════════════
  {
    id: 'L3-29',
    layer: L3,
    title: 'su 通信 socket',
    severity: 'critical',
    fix: '停掉提供该 socket 的服务（通常随 root 守护进程一起），重启后确认 /dev/socket 下不再有。',
    why: '部分临时 root 方案通过本地 socket 收命令（/dev/socket/su、*.sock 在 tmp）。socket 在 = 服务活着，即使 su 二进制已被清掉。',
    how: 'SOCKSU → /dev/socket 下名称含 su/root/magisk/ksu/inject 的 socket',
    run(f) {
      const hits = f.sockSu || []
      return hits.length ? fail(hits.slice(0, 4).map((l) => l.replace(/\s+/g, ' ').slice(0, 60)).join(' · ')) : pass('无 su 相关 socket')
    },
  },

  {
    id: 'L3-30',
    layer: L3,
    title: '日志里的提权记录',
    severity: 'high',
    fix: '日志是历史记录，删不掉也不影响；它只用于确认「曾经提权过」，处置看具体的 root 条目。',
    why: 'su 授权、uid=0 root、magisk/ksud 服务启动都会在 logcat 留记录。文件被清掉之后，日志往往还在——这是「反查历史」的一条独立线索。',
    how: 'LOGSU → logcat -d 里匹配 su:/granted root/magisk/ksud',
    pitfall: 'logcat 缓冲会被冲掉（重启后可能为空）；读不到记 pass 而不是 skip，因为空日志本身不构成证据。',
    run(f) {
      const hits = (f.logSu || []).filter((l) => /su:|su_access|granted root|uid=0 root|magisk|kernelsu|ksud/i.test(l))
      return hits.length ? fail(`${hits.length} 条：${hits.slice(0, 3).map((l) => l.slice(0, 70)).join(' · ')}`) : pass('日志无提权记录')
    },
  },
  {
    id: 'L3-31',
    layer: L3,
    title: 'native bridge 注入',
    severity: 'high',
    fix: '把 native bridge 改回默认：`resetprop ro.dalvik.vm.native.bridge ""`（需 root）或刷回官方 boot；否则每个 App 进程都会被挂钩。',
    why: '改 dalvik 的 native bridge（ro.dalvik.vm.native.bridge / libnb）是注入 zygote 的另一条路：不改 zygisk、不装 lsposed，照样能 hook 每个 App。',
    how: 'PROPS → ro.dalvik.vm.native.bridge / ro.enable.native.bridge.exec',
    run(f) {
      const nb = f.props['ro.dalvik.vm.native.bridge'] || ''
      const ex = f.props['ro.enable.native.bridge.exec'] || ''
      if (!nb && !ex) return pass('未设置 native bridge')
      // Android 的默认值是 "0"（不启用），部分机型是 libnb.so。只有其它值才是注入。
      if (/^(0|libnb\.so)?$/i.test(nb) && /^(0)?$/.test(ex)) {
        return pass(`native bridge=${nb || '默认'} · exec=${ex || '默认'}`)
      }
      return fail(`native bridge=${nb} · exec=${ex}`)
    },
  },

  {
    id: 'L3-32',
    layer: L3,
    title: '内存映射异常',
    severity: 'critical',
    why: '内存马的两个特征：so 已被删除但映射还在（/proc/self/maps 里的 (deleted)），或者出现 rwx 匿名段（可写可执行的裸代码）。这两样在干净进程里都不该有。',
    how: 'MAPSX → /proc/self/maps 的 (deleted) 计数与 rwx 匿名段',
    run(f) {
      const m = f.mapsX || {}
      if (m.deleted === undefined) return skip('读不到 maps')
      const hits = []
      if (m.deleted > 0) hits.push(`${m.deleted} 个 (deleted) 映射（so 已删但仍在内存）`)
      if (m.rwxAnon > 0) hits.push(`${m.rwxAnon} 个 rwx 匿名段（可写可执行代码）`)
      return hits.length ? fail(hits.join(' · ')) : pass('无 (deleted) 映射与 rwx 匿名段')
    },
  },
  {
    id: 'L3-33',
    layer: L3,
    title: 'vendor HAL 注入',
    severity: 'high',
    why: '把自造 .so 塞进 /vendor/lib64/hw 冒充 HAL，是绕过 zygisk 注入系统服务的另一条路：Android 会主动加载 hw/ 下的实现。',
    how: 'HALV → /vendor/lib64/hw 的文件名',
    pitfall: '厂商 HAL 命名各式各样（mediatek/mtk/qcom/exynos 前缀），白名单只能粗筛；命中时只报文件名，不下死结论。',
    run(f) {
      const files = f.halv?.files || []
      if (!files.length) return skip('读不到 /vendor/lib64/hw')
      // HAL 命名规范是 <module>.<variant>.so：audio.primary.mt6768、gralloc.default、sensors.default
      // 全都合法。所以不能用「白名单以外就报」——那会把 24 个标准 HAL 全算命中（实测踩过）。
      // 只抓「名字本身就在说注入」的：hook/inject/frida/xposed/magisk/su/hide/spoof/fake。
      const BAD = /(hook|inject|frida|xposed|magisk|ksu|apatch|\bsu\b|hide|spoof|fake|cheat|mod_|patch)/i
      const odd = files.filter((n) => BAD.test(n))
      if (!odd.length) return pass(`${files.length} 个 HAL，命名均合规`)
      return fail(`${odd.length} 个可疑命名：${odd.slice(0, 4).join(', ')}`)
    },
  },

  {
    id: 'L3-34',
    layer: L3,
    title: 'keybox 证书吊销状态',
    severity: 'critical',
    why: '被塞进去的 keybox 多来自泄漏库，里面的证书基本已被 Google 吊销。比对吊销清单，能直接判「这份 attestation 是伪造的」而不是「碰巧能过」。',
    how: 'KEYBOX → keybox.xml 里的证书；比对本地缓存的 Google 吊销清单（entries: 序列号 → REVOKED/SUSPENDED）',
    pitfall: '清单默认离线：没有缓存时判 skip，绝不判通过。联网用 `--attest`，手动导入用 `--attest-file`。',
    fix: '删除被吊销的 keybox：`rm -f /data/adb/keybox.xml`，并卸掉 PIF/TrickyStore 模块；此后 attestation 会回到真实的「无法通过」。',
    run(f) {
      const v = verifyKeyboxSync(f.keybox?.xml || '')
      if (v.state === 'fail') return fail(v.reason)
      if (v.state === 'pass') return pass(v.reason)
      return skip(v.reason)
    },
  },

  // L4 环境一致性（26）
  // ═══════════════════════════════════════════════════════════════
  {
    id: 'L4-01',
    layer: L4,
    title: 'USB 调试开关',
    severity: 'low',
    why: '刷机必然开 USB 调试。它本身无害，但在「环境是否原厂」的判断里是一条旁证。',
    how: 'SETTINGS → adb_enabled',
    run(f) {
      const v = f.settings.adb
      if (!v || v === 'null') return skip('读不到该设置项')
      return v === '1' ? fail('adb_enabled=1') : pass('adb_enabled=0')
    },
  },
  {
    id: 'L4-02',
    layer: L4,
    title: '开发者选项',
    severity: 'low',
    fix: '设置里关掉开发者选项（连带 USB 调试、OEM 解锁）；这是唯一不刷机就能清掉的一项。',
    why: 'OEM 解锁、USB 调试、root 权限都藏在开发者选项里。开着说明这台机器被当成开发/测试机用。',
    how: 'SETTINGS → development_settings_enabled',
    run(f) {
      const v = f.settings.dev
      if (!v || v === 'null') return skip('读不到该设置项')
      return v === '1' ? fail('development_settings_enabled=1') : pass('已关闭')
    },
  },
  {
    id: 'L4-03',
    layer: L4,
    title: '模拟器 / 云机指纹',
    severity: 'critical',
    why: 'goldfish/ranchu/genymotion 等硬件名是模拟器的铁证。刷机环境判断也要排除「根本不是手机」这一前提。',
    how: 'PROPS → ro.hardware / ro.product.model / build.fingerprint',
    run(f) {
      const p = f.props
      const hits = []
      if (/^(goldfish|ranchu|vbox|qemu)/i.test(p['ro.hardware'] || '')) hits.push(`ro.hardware=${p['ro.hardware']}`)
      if (/^(sdk|google_sdk|emulator|android sdk built)/i.test(p['ro.product.model'] || '')) hits.push(`model=${p['ro.product.model']}`)
      if (/generic.*(x86|goldfish)|sdk_gphone|emulator/i.test(p['ro.build.fingerprint'] || '')) hits.push('fingerprint 为模拟器模板')
      return hits.length ? fail(hits.join(' · ')) : pass(`${p['ro.product.brand'] || '?'} ${p['ro.product.model'] || '?'}`)
    },
  },
  {
    id: 'L4-04',
    layer: L4,
    title: 'QEMU 属性',
    severity: 'critical',
    why: 'ro.kernel.qemu=1 是虚拟机最直接的标记，真机上不该出现。',
    how: 'PROPS → ro.kernel.qemu / ro.boot.qemu',
    run(f) {
      const q = f.props['ro.kernel.qemu'] ?? f.props['ro.boot.qemu']
      if (q === undefined) return pass('未设置 qemu 属性')
      return q === '1' ? fail(`qemu=${q}`) : pass(`qemu=${q}`)
    },
  },
  {
    id: 'L4-05',
    layer: L4,
    title: '传感器硬件特征',
    severity: 'medium',
    why: '真机有加速度计、陀螺仪、光线传感器。云手机/模拟器常缺；刷机不改硬件，所以这项异常通常指向「不是真机」。',
    how: 'SENSORS → /sys/class/sensors 与 vendor sensor hal',
    pitfall: '多数真机 /sys/class/sensors 对 shell 不可读，读到 0 个不等于没有传感器。',
    run(f) {
      const n = f.sensors.dirs.length
      if (n === 0) {
        return f.sensors.hwCount > 0
          ? pass(`sysfs 不可读，vendor 侧有 ${f.sensors.hwCount} 个 sensor hal（按真机处理）`)
          : skip('传感器节点与 hal 都读不到')
      }
      return n >= 3 ? pass(`${n} 个传感器节点`) : fail(`仅 ${n} 个传感器节点`)
    },
  },
  {
    id: 'L4-06',
    layer: L4,
    title: '系统代理设置',
    severity: 'medium',
    why: 'global http_proxy 非空说明流量被指定走代理——刷机调试常配合抓包。',
    how: 'SETTINGS → http_proxy',
    run(f) {
      const v = f.settings.proxy
      if (!v || v === 'null' || v === ':0') return pass('未设置代理')
      return fail(`http_proxy=${v}`)
    },
  },
  {
    id: 'L4-07',
    layer: L4,
    title: 'VPN / tun 接口',
    severity: 'low',
    why: '用户态 tun/wg 接口说明流量被 VPN 接管。刷机测试常用来做中间人。',
    how: 'NET → ip addr',
    pitfall: 'tunl0、gretap0、erspan0 是内核自带隧道占位接口（DOWN），不是 VPN。',
    run(f) {
      const tun = f.net.interfaces.filter((l) => {
        const name = (l.match(/^\d+:\s+([^:@]+)/) || [])[1] || ''
        if (!/^(tun|tap|wg|ppp)\d+$/.test(name)) return false
        return /state (UNKNOWN|UP)/.test(l)
      })
      return tun.length ? fail(tun.slice(0, 3).map((l) => l.slice(0, 60)).join(' · ')) : pass('无 VPN 接口')
    },
  },
  {
    id: 'L4-08',
    layer: L4,
    title: 'CPU 与机型一致性',
    severity: 'medium',
    why: '改机工具改 ro.product 却常忘了 /proc/cpuinfo。Hardware 字段与机型资料对不上，就是改机痕迹。',
    how: 'CPUINFO → /proc/cpuinfo Hardware',
    run(f) {
      if (!f.cpuinfo) return skip('读不到 /proc/cpuinfo')
      const hw = (f.cpuinfo.match(/Hardware\s*:\s*(.+)/) || [])[1] || ''
      if (!hw) return pass('cpuinfo 未暴露 Hardware（正常）')
      return /qualcomm|mt[0-9]|exynos|kirin|tensor|unisoc|snapdragon/i.test(hw) ? pass(hw.trim()) : fail(`Hardware=${hw.trim()}`)
    },
  },
  {
    id: 'L4-09',
    layer: L4,
    title: '电池硬件状态',
    severity: 'low',
    why: '真机有真实电池（温度、电压、序列号）。模拟器/云机常报 0 或恒定值。',
    how: 'BATTERY → dumpsys battery',
    run(f) {
      if (!f.battery) return skip('读不到电池信息')
      const temp = Number((f.battery.match(/temperature:\s*(\d+)/) || [])[1] || NaN)
      const present = /present:\s*true/i.test(f.battery)
      if (!present) return fail('present=false（无电池硬件）')
      if (Number.isFinite(temp) && (temp === 0 || temp > 600)) return fail(`temperature=${temp / 10}℃ 异常`)
      return pass(`present=true · ${Number.isFinite(temp) ? temp / 10 + '℃' : '温度未报'}`)
    },
  },
  {
    id: 'L4-10',
    layer: L4,
    title: '显示参数模板值',
    severity: 'low',
    why: '1080x1920@240、720x1280@160 这类组合在模拟器里高度重复，真机组合更分散。',
    how: 'DISPLAY → wm size / wm density',
    run(f) {
      const { size, density } = f.display
      if (!size) return skip('读不到显示参数')
      const tpl = ['1080x1920', '720x1280', '1440x2560', '480x800'].includes(size)
      return tpl && ['160', '240'].includes(density) ? fail(`${size} @ ${density}dpi（模拟器常见组合）`) : pass(`${size} @ ${density || '?'}dpi`)
    },
  },
  {
    id: 'L4-11',
    layer: L4,
    title: '基带 / 通信能力',
    severity: 'medium',
    why: '真机有基带版本；云手机与模拟器常为空或全 0。刷机若刷错 modem 分区，也会异常。',
    how: 'PROPS → gsm.version.baseband / ro.ril.*',
    run(f) {
      const band = f.props['gsm.version.baseband'] || ''
      const ril = Object.keys(f.props).filter((k) => /^ro\.ril\./.test(k)).length
      if (!has(f.props, 'gsm.version.baseband') && ril === 0) return skip('该机型不暴露基带属性')
      if (!band || /^0+$/.test(band.replace(/\W/g, ''))) return fail(`baseband 为空/全 0（ro.ril.* ${ril} 项）`)
      return pass(`baseband ${band}`)
    },
  },
  {
    id: 'L4-12',
    layer: L4,
    title: '云手机 / 容器线索',
    severity: 'high',
    why: '云手机跑在容器里，能看到宿主痕迹：fingerprint 带 cloud、开机时间极短、proc 结构异常。',
    how: 'PROPS + UPTIME',
    run(f) {
      const p = f.props
      const hits = []
      if (/cloud|vm|container|redroid/i.test(p['ro.product.manufacturer'] || '') && /cloud/i.test(p['ro.build.fingerprint'] || '')) hits.push('fingerprint 含云机标记')
      if (Number(f.uptime) > 0 && Number(f.uptime) < 60) hits.push(`开机仅 ${Math.round(Number(f.uptime))}s`)
      if (!hits.length && !f.meminfo && !f.uptime) return skip('内存与开机信息都读不到')
      return hits.length ? fail(hits.join(' · ')) : pass('无云机线索')
    },
  },
  {
    id: 'L4-13',
    layer: L4,
    title: '型号 / 设备名 / 产品名一致',
    severity: 'high',
    why: '改机工具最常改 ro.product.model，却忘了 ro.product.device、ro.build.product、ro.product.name。三处不一致就是改机。',
    how: 'PRODID → ro.product.* / ro.build.product',
    run(f) {
      const g = (k) => (f.prodid[k] || '').toLowerCase()
      const device = g('ro.product.device')
      const vdevice = g('ro.vendor.product.device')
      const name = g('ro.product.name')
      const buildProduct = g('ro.build.product')
      if (!device && !name) return skip('读不到设备名或产品名')
      const norm = (x) => x.replace(/[^a-z0-9]/g, '')
      const hits = []
      // ① 主设备名与 vendor 侧设备名必须一致——改机工具最常漏掉 vendor 那一份。
      if (device && vdevice && device !== vdevice) hits.push(`device=${device} ≠ vendor.device=${vdevice}`)
      // ② 产品名与 build.product 是同一概念的两种写法（A1B-200 ↔ NLAL）。
      //    不是严格前缀（A1B-200 → nlaal00，NLAL → nlal），所以用「短名是否为长名的子序列」判断。
      //    不能拿 device（硬件代号 HW-A1B）去比 build.product，两者本来就不同。
      const isSubseq = (short, long) => {
        if (!short || !long) return true
        let i = 0
        for (const ch of long) if (ch === short[i]) i += 1
        return i === short.length
      }
      const nm = norm(name)
      const bp = norm(buildProduct)
      if (nm && bp) {
        const ok = (bp.length <= nm.length ? isSubseq(bp, nm) : isSubseq(nm, bp)) || nm.includes(bp) || bp.includes(nm)
        if (!ok) hits.push(`name=${name} ↔ build.product=${buildProduct}`)
      }
      return hits.length ? fail(hits.join(' · ')) : pass(`name=${name || '-'} · device=${device || '-'}${buildProduct ? ` · product=${buildProduct}` : ''}`)
    },
  },
  {
    id: 'L4-14',
    layer: L4,
    title: '品牌与制造商一致',
    severity: 'medium',
    why: 'ro.product.brand、manufacturer、以及 fingerprint 里的品牌段应当同源。只改一处会露馅。',
    how: 'PRODID → brand / manufacturer；PARTFP → fingerprint 品牌段',
    run(f) {
      const brand = (f.prodid['ro.product.brand'] || '').toLowerCase()
      const manu = (f.prodid['ro.product.manufacturer'] || '').toLowerCase()
      const fp = parseFp(f.partfp['ro.build.fingerprint'] || '')
      if (!brand || !manu) return skip('读不到品牌或制造商')
      const hits = []
      if (brand !== manu && !manu.includes(brand) && !brand.includes(manu)) hits.push(`brand=${brand} ≠ manufacturer=${manu}`)
      if (fp && fp.brand.toLowerCase() !== brand) hits.push(`fingerprint 品牌 ${fp.brand} ≠ ${brand}`)
      return hits.length ? fail(hits.join(' · ')) : pass(`${brand} / ${manu}`)
    },
  },
  {
    id: 'L4-15',
    layer: L4,
    title: '指纹与机型对应',
    severity: 'high',
    why: 'fingerprint 里的 product/device 段必须与 ro.product.device 一致。改机型工具常只改属性不改 fingerprint。',
    how: 'PARTFP → ro.build.fingerprint；PRODID → ro.product.device',
    run(f) {
      const fp = parseFp(f.partfp['ro.build.fingerprint'] || '')
      const device = (f.prodid['ro.product.device'] || '').toLowerCase()
      if (!fp || !device) return skip('fingerprint 或设备名读不到')
      const fpDev = fp.device.toLowerCase()
      const fpProd = fp.product.toLowerCase()
      if (fpDev !== device) return fail(`fingerprint device=${fpDev} ≠ ro.product.device=${device}`)
      return pass(`${fpProd}/${fpDev}`)
    },
  },
  {
    id: 'L4-16',
    layer: L4,
    title: '安全补丁与构建时间',
    severity: 'medium',
    why: '补丁日期晚于构建日期是物理上不可能的；补丁日期被改过，说明 ro.build.version.security_patch 被动过手脚。',
    how: 'BUILDMETA → security_patch 与 build.date.utc',
    run(f) {
      const patch = f.props['ro.build.version.security_patch'] || f.buildmeta['ro.build.version.security_patch'] || ''
      const utc = Number(f.buildmeta['ro.build.date.utc'] || 0)
      if (!patch || !utc) return skip('补丁日期或构建时间缺失')
      const patchTs = Date.parse(`${patch}T00:00:00Z`)
      if (!Number.isFinite(patchTs)) return skip(`补丁日期格式异常：${patch}`)
      const buildTs = utc * 1000
      const driftDays = Math.round((patchTs - buildTs) / 86_400_000)
      if (driftDays > 1) return fail(`补丁 ${patch} 晚于构建 ${new Date(buildTs).toISOString().slice(0, 10)}（${driftDays} 天）`)
      return pass(`补丁 ${patch} · 构建 ${new Date(buildTs).toISOString().slice(0, 10)}`)
    },
  },
  {
    id: 'L4-17',
    layer: L4,
    title: '系统构建年龄',
    severity: 'low',
    why: '长期不更新的原厂机很常见，但「构建时间与补丁日期差好几年」且同时有其它刷机痕迹时，通常指向手工拼的镜像。',
    how: 'BUILDMETA → build.date.utc',
    run(f) {
      const utc = Number(f.buildmeta['ro.build.date.utc'] || 0)
      if (!utc) return skip('构建时间缺失')
      const days = Math.round((Date.now() - utc * 1000) / 86_400_000)
      if (days < 0) return fail(`构建时间在未来（${new Date(utc * 1000).toISOString().slice(0, 10)}），时钟或属性被改过`)
      return days > 720 ? fail(`构建于 ${days} 天前（${new Date(utc * 1000).toISOString().slice(0, 10)}）`) : pass(`构建于 ${days} 天前`)
    },
  },
  {
    id: 'L4-18',
    layer: L4,
    title: '分区版本号对齐',
    severity: 'high',
    why: '整机与各分区的 build.id / incremental 应同批。只刷 vendor 或只刷 system，版本号会对不上——这比「有没有 root 痕迹」更能说明「正在刷机中」。',
    how: 'PARTFP → 分区 fingerprint 的 id/incremental；BUILDMETA → build.id',
    run(f) {
      const fp = parseFp(f.partfp['ro.build.fingerprint'] || '')
      const id = f.buildmeta['ro.build.id'] || ''
      if (!fp || !id) return skip('缺少整机 fingerprint 或 build.id')
      return fp.id === id ? pass(`id=${id}`) : fail(`fingerprint id=${fp.id} ≠ ro.build.id=${id}`)
    },
  },
  {
    id: 'L4-19',
    layer: L4,
    title: 'CPU 架构与 ABI 一致',
    severity: 'medium',
    why: '刷错架构的 GSI、或只换 64 位 system 却留 32 位 vendor，会造成 abilist 与内核架构不匹配。',
    how: 'PROPS → ro.product.cpu.abilist；VERSION → 内核架构',
    run(f) {
      // 不能拿 /proc/version 猜架构：Android 内核串里通常没有 aarch64 字样（本机实测误判）。
      // 用「主 ABI 是否在 abilist 里 + abilist64 与主 ABI 是否一致」判断。
      const abi = f.props['ro.product.cpu.abilist'] || ''
      const main = f.props['ro.product.cpu.abi'] || ''
      const abi64 = f.props['ro.product.cpu.abilist64'] || ''
      if (!abi) return skip('读不到 ABI 列表')
      const list = abi.split(',').map((x) => x.trim())
      if (main && !list.includes(main)) return fail(`主 ABI ${main} 不在 ${abi}`)
      if (abi64 && main && /64/.test(main) && !abi64.split(',').map((x) => x.trim()).includes(main)) {
        return fail(`主 ABI ${main} 不在 abilist64=${abi64}`)
      }
      return pass(`${main || list[0]} · ${abi}`)
    },
  },
  {
    id: 'L4-24',
    layer: L4,
    title: '交叉验证：系统时钟',
    severity: 'high',
    fix: '时钟被改过就说明系统时间不可信；`date` 与网络时间对时后再复测。',
    why: '内核启动时刻 btime 加运行秒数 uptime，应等于当前时间。改时钟的工具不会同时改 btime，这个恒等式一破就露。',
    how: 'CROSS X4 → /proc/stat btime + /proc/uptime 与 date +%s',
    pitfall: '设备刚启动或休眠唤醒时会有几秒误差，容差 300 秒。',
    run(f) {
      return crossOf(f, 'X4')
    },
  },
  {
    id: 'L4-25',
    layer: L4,
    title: '交叉验证：root 通道可用性',
    severity: 'critical',
    fix: '「su 不可用但管理器在」说明通道被隐藏：先确认模块是否加载，再决定是卸管理器还是卸载模块。',
    why: '模块在 ≠ su 可用。两源一起看才能分清「没装 root」和「装了但被隐藏/未授权」——后者恰恰说明有东西在藏。',
    how: 'CROSS X5 → su -c id 与 /proc/modules、su 落点、管理器包',
    run(f) {
      return crossOf(f, 'X5')
    },
  },
  {
    id: 'L4-20',
    layer: L4,
    title: '双采样一致性',
    severity: 'high',
    why: '最严苛的一条：同一台机器连采两次，属性应当完全一致。短时间内的变化只可能来自「动态伪造」（hook 改属性、容器重建）。',
    how: 'PARANOID → 需要 --paranoid 双采样；未开启时 skip',
    run(f) {
      if (!f.paranoid) return skip('未开启双采样（加 --paranoid 再跑一次可判定）')
      const diffs = f.paranoid.diffs || []
      return diffs.length ? fail(`两次采样不一致：${diffs.slice(0, 5).join(' · ')}`) : pass('两次采样完全一致')
    },
  },
  {
    id: 'L4-21',
    layer: L4,
    title: '机型识别四向交叉',
    severity: 'high',
    why: '「这台是什么机型」不能只看 ro.product.model：改机工具改它最容易。把 model / name / device / fingerprint 的 product 与 device 段四个来源交叉，任意两处矛盾就能定位到被改的那一处。',
    how: 'PRODID → model/name/device/board；PARTFP → fingerprint 的 brand/product/device',
    pitfall: 'OEM 的 product 常是「系列名」（A1B-200），device 是「硬件代号」（HW-A1B），两者本来就不同——只比同名维度，不要拿 product 比 device。',
    run(f) {
      const g = (k) => (f.prodid[k] || '').toLowerCase()
      const fp = parseFp(f.partfp['ro.build.fingerprint'] || '')
      if (!fp) return skip('fingerprint 读不到，无法交叉')
      const model = g('ro.product.model')
      const name = g('ro.product.name')
      const fpProd = fp.product.toLowerCase()
      const fpDev = fp.device.toLowerCase()
      const hits = []
      if (model && name && model !== name && !name.includes(model.split('-')[0]) && !model.includes(name.split('-')[0])) {
        hits.push(`model=${model} ↔ name=${name}`)
      }
      if (name && fpProd && name !== fpProd) hits.push(`name=${name} ↔ fingerprint.product=${fpProd}`)
      if (hits.length) return fail(hits.join(' · '))
      return pass(`${fpProd}/${fpDev} · model=${model || '-'}`)
    },
  },
  {
    id: 'L4-22',
    layer: L4,
    title: '增量号内嵌日期与构建时间',
    severity: 'medium',
    why: 'incremental 里常内嵌日期（如 AP3A.240905.015 表示 2024-09-05 构建，9ABCD1234C00D11 则是厂商流水号）。内嵌日期与 ro.build.date 差太远，说明版本号是拼的。',
    how: 'BUILDMETA → ro.build.version.incremental 与 ro.build.date.utc',
    pitfall: '厂商流水号里没有日期（如 Honor 的 9ABCD1234C00D11）；解析不出日期时记 pass，不要硬套。',
    run(f) {
      const inc = f.buildmeta['ro.build.version.incremental'] || ''
      const utc = Number(f.buildmeta['ro.build.date.utc'] || 0)
      if (!inc || !utc) return skip('版本号或构建时间缺失')
      const m = inc.match(/(20\d{2})(\d{2})(\d{2})/) || inc.match(/\.(\d{2})(\d{2})(\d{2})\./)
      if (!m) return pass(`incremental=${inc}（无内嵌日期）`)
      const [y, mo, d] = m.length === 4 ? [m[1], m[2], m[3]] : [`20${m[1]}`, m[2], m[3]]
      const ts = Date.parse(`${y}-${mo}-${d}T00:00:00Z`)
      if (!Number.isFinite(ts)) return pass(`incremental=${inc}（日期无法解析）`)
      const days = Math.round(Math.abs(ts - utc * 1000) / 86_400_000)
      return days <= 120 ? pass(`${inc} 内嵌 ${y}-${mo}-${d}，与构建时间差 ${days} 天`) : fail(`${inc} 内嵌 ${y}-${mo}-${d}，与构建时间差 ${days} 天`)
    },
  },
  {
    id: 'L4-23',
    layer: L4,
    title: '分区补丁级别一致',
    severity: 'high',
    why: '每个分区都有自己的 ro.<part>.build.version.security_patch。整机补丁级别与分区补丁级别不一致，说明某个分区来自另一次 OTA——混刷的铁证，比 fingerprint 更难被改。',
    how: 'PARTFP → ro.*.build.version.security_patch；BUILDMETA → ro.build.version.security_patch',
    pitfall: '部分分区（odm/vendor）允许比 system 旧一档；只判「差超过一个季度」。',
    run(f) {
      const entries = Object.entries(f.props).filter(([k]) => /^ro\.\w+\.build\.version\.security_patch$/.test(k))
      const main = f.props['ro.build.version.security_patch'] || f.buildmeta['ro.build.version.security_patch'] || ''
      if (entries.length < 2) return skip('只有整机补丁级别，无分区级字段')
      if (!main) return skip('整机补丁级别缺失')
      const mainTs = Date.parse(`${main}T00:00:00Z`)
      const drift = []
      for (const [k, v] of entries) {
        const ts = Date.parse(`${v}T00:00:00Z`)
        if (!Number.isFinite(ts) || !Number.isFinite(mainTs)) continue
        const days = Math.round(Math.abs(ts - mainTs) / 86_400_000)
        if (days > 90) drift.push(`${k.replace(/^ro\.|\.build\.version\.security_patch$/g, '')}=${v}（差 ${days} 天）`)
      }
      return drift.length ? fail(drift.join(' · ')) : pass(`${entries.length} 个分区补丁级别一致（${main}）`)
    },
  },
  {
    id: 'L4-26',
    layer: L4,
    title: '异常分区名',
    severity: 'critical',
    fix: '分区表里的自建分区无法从系统内删除，只能刷回官方分区表（fastboot flash 或整包线刷）。',
    why: '刷机工具可能自建分区（su/root/magisk/ksu/hide）存放镜像或载荷，重启也在。分区表里出现这类名字，说明有人改过分区表——比文件痕迹更底层。',
    how: 'PARTNAME → /dev/block/by-name 里匹配 ^(su|root|magisk|ksu|apatch|hide|mod|inject)',
    run(f) {
      // 精确匹配：su 不能命中 super，mod 不能命中 modem（实测这两条都误报过）
      const BAD = /^(su|su_[a-z0-9]+|root|roots?_[a-z0-9]+|magisk[a-z0-9_]*|ksu[a-z0-9_]*|apatch[a-z0-9_]*|hide_[a-z0-9]+|inject[a-z0-9_]*|mods|mod_[a-z0-9]+)$/i
      const hits = (f.partNames || []).filter((n) => BAD.test(n))
      return hits.length ? fail(hits.join(', ')) : pass('分区名无自建痕迹')
    },
  },

]

export const CHECK_IDS = CHECKS.map((c) => c.id)

export function selectChecks(spec) {
  if (!spec) return CHECKS
  const parts = String(spec).split(',').map((s) => s.trim()).filter(Boolean)
  if (!parts.length) return CHECKS
  return CHECKS.filter((c) =>
    parts.some((p) => {
      if (p === c.id) return true
      if (p === c.layer) return true
      if (p.endsWith('*')) return c.id.startsWith(p.slice(0, -1))
      return false
    }),
  )
}

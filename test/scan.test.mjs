import { test } from 'node:test'
import assert from 'node:assert/strict'
import { splitBlocks, captureFacts } from '../lib/parse.mjs'
import { CHECKS, LAYERS, selectChecks } from '../lib/checks.mjs'
import { evaluate } from '../lib/judge.mjs'

/** 把 fixture 片段拼成 adb 输出（行首标记 + 内容）。 */
const blocksOf = (map) =>
  Object.entries(map)
    .map(([tag, body]) => `\n%%${tag}%%\n${body}`)
    .join('')

const DIRTY = blocksOf({
  ID: 'uid=2000(shell) gid=2000(shell)',
  PROPS: [
    '[ro.product.brand]: [HONOR]',
    '[ro.product.model]: [A1B-200]',
    '[ro.boot.verifiedbootstate]: [orange]',
    '[ro.boot.flash.locked]: [0]',
    '[ro.boot.veritymode]: [disabled]',
    '[ro.build.tags]: [test-keys]',
    '[ro.secure]: [0]',
    '[ro.debuggable]: [1]',
    '[persist.sys.root.status]: [1]',
  ].join('\n'),
  MODULES: 'kernelsu 487424 2 - Live 0x0 (O)\nsusfs 1234 1 - Live 0x0 (O)\nmtk_fpsgo 99 1 - Live 0x0 (O)',
  MODDIRS: 'kernelsu\nsusfs\nmtk_fpsgo',
  SELINUX: 'Permissive',
  SUPROBE: 'uid=0(root) gid=0(root)',
  SUBIN: '/system/bin/su',
  DATAADB: 'magisk\nmodules\nksu',
  ADBDIRS: '/data/adb/magisk\n/data/adb/modules/zygisksu\n/data/adb/ksu',
  MAGISKDB: '-rw-r--r-- 1 root root 4096 /data/adb/magisk.db',
  TMPJUNK: 'ksud\nkernelsu-honor.ko\nsu_entry.sh',
  TMPKO: '/data/local/tmp/magisk/kernelsu.ko',
  MAPS_SO: '/data/adb/modules/zygisk/libzygisk.so',
  PS: [
    '  100   1 root  S  frida-server',
    '  101   1 root  S  ksud',
    '  102   1 root  S  zygisk-companion64',
    '  9   1 u0_a1 S  com.tencent.mm',
  ].join('\n'),
  PKGS: ['package:com.sukisu.nova', 'package:com.gameguardian', 'package:com.lbe.parallel', 'package:roro.stellar.yuehong', 'package:roro.stellar.manager', 'package:com.tencent.mm'].join('\n'),
  SS: 'LISTEN 0 0 127.0.0.1:27042 0.0.0.0:*',
  SETTINGS: '1\n---\n1\n---\n10.0.0.1:8888\n---\n0',
  PARTFP: [
    '[ro.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/HONORA1B-200/9ABCD1234C00D11:user/release-keys]',
    '[ro.system.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/AP3A.240905.015.A2/eng.root.00000000.000000:user/test-keys]',
    '[ro.vendor.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/TQ3A.230901.001/12345:user/test-keys]',
    '[ro.product.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/AP3A.240905.015.A2/eng.root.00000000.000000:user/test-keys]',
  ].join('\n'),
  BUILDMETA: [
    '[ro.build.type]: [userdebug]',
    '[ro.build.user]: [zhangsan]',
    '[ro.build.host]: [zhangsan-pc]',
    '[ro.build.id]: [HONORA1B-200]',
    '[ro.build.version.incremental]: [eng.root.20260101]',
    '[ro.build.date.utc]: [1767225600]',
  ].join('\n'),
  PRODID: [
    '[ro.product.model]: [SM-G998B]',
    '[ro.product.device]: [hnnla-m3]',
    '[ro.product.name]: [A1B-200]',
    '[ro.product.brand]: [samsung]',
    '[ro.product.manufacturer]: [HONOR]',
    '[ro.build.product]: [A1B]',
  ].join('\n'),
  SLOT: '[ro.boot.slot_suffix]: [_b]',
  TREBLE: '[ro.treble.enabled]: [true]\n---\n/system_ext\n/product',
  VBMETA: '[ro.boot.vbmeta.device_state]: [unlocked]\n---\nvbmeta\nboot_a\nboot_b',
  RECOVERY: '-rw-r--r-- 1 root root 1000 /cache/recovery/last_log\ndrwxrwxr-x 4 root root /sdcard/TWRP',
  OTATRACE: '-rw-r--r-- 1 root root 100 /data/misc/update_engine_log',
  SYSPART: '/dev/block/dm-0 /system ext4 rw,seclabel 0 0\n/dev/block/dm-1 /vendor ext4 ro,seclabel 0 0',
  INITSVC: '[init.svc.magiskd]: [running]',
  SELCTX: 'uid=2000(shell) gid=2000(shell) context=u:r:shell:s0\n---\ndrwxr-xr-x root root u:object_r:system_file:s0 /system',
  MAPS_SO: '/data/adb/modules/zygisk/libzygisk.so',
  BINDER: '483\n---\n42\tmagisk_service: []',
  ZNFRAME: ' 7640     1 root         zn-daemon\n 8226     1 root         zn-nsdaemon-zygote\n---\n/data/adb/modules/yuehong',
  KEYBOX: '-rw-r--r-- 1 root root 2048 /data/adb/keybox.xml\n---\n/data/adb/modules/playintegrityfix',
  CACERT: '145\n---\n(1) 9a1b2c3d.0\n---\n-rw-r--r-- 1 root root 1116 /system/etc/security/otacerts.zip',
  SYSPROC: '== zygote 1000\nlrwxrwxrwx 1 root root 0 /proc/1000/exe -> /data/local/tmp/zygote',
  SYSPKG: '== com.android.systemui\n    codePath=/data/app/~~xx/systemui-1\n    signatures=[deadbeef]',
})

test('splitBlocks 不被内容里的 % 打乱', () => {
  const b = splitBlocks(DIRTY)
  assert.match(b.get('ID'), /shell/)
  assert.match(b.get('PKGS'), /com\.gameguardian/)
  assert.equal(b.get('SETTINGS').split('---').length, 4)
})

test('检查表完整性：114 项、id 唯一、每项有 why/how/severity', () => {
  assert.equal(CHECKS.length, 114)
  const ids = new Set()
  for (const c of CHECKS) {
    assert.ok(!ids.has(c.id), `重复 id ${c.id}`)
    ids.add(c.id)
    assert.ok(c.why && c.why.length > 10, `${c.id} 缺 why`)
    assert.ok(c.how && c.how.length > 2, `${c.id} 缺 how`)
    assert.ok(['critical', 'high', 'medium', 'low'].includes(c.severity), `${c.id} severity 非法`)
    assert.ok(LAYERS[c.layer], `${c.id} layer 非法`)
  }
  // 分层数量
  assert.equal(CHECKS.filter((c) => c.layer === 'L1').length, 31)
  assert.equal(CHECKS.filter((c) => c.layer === 'L2').length, 23)
  assert.equal(CHECKS.filter((c) => c.layer === 'L3').length, 34)
  assert.equal(CHECKS.filter((c) => c.layer === 'L4').length, 26)
})

test('脏设备：四层全命中、判 HIGH', () => {
  const r = evaluate(captureFacts(splitBlocks(DIRTY)))
  assert.equal(r.verdict, 'HIGH')
  assert.equal(r.score, 100)
  assert.ok(r.layers.every((l) => l.hit))
  const ids = r.items.filter((i) => i.state === 'fail').map((i) => i.id)
  for (const must of ['L1-02', 'L2-01', 'L2-03', 'L3-01', 'L3-02', 'L3-05', 'L4-01']) {
    assert.ok(ids.includes(must), `应命中 ${must}`)
  }
})

test('同一模块不被重复计分（L1-01 与 L1-02 不重叠）', () => {
  const r = evaluate(captureFacts(splitBlocks(DIRTY)))
  const l101 = r.items.find((i) => i.id === 'L1-01')
  const l102 = r.items.find((i) => i.id === 'L1-02')
  assert.equal(l102.state, 'fail')
  // susfs 归 L1-01，kernelsu 归 L1-02
  assert.match(l101.evidence, /susfs/)
  assert.doesNotMatch(l101.evidence, /kernelsu/)
})

test('干净设备判 PASS，且不把 OEM 模块当命中', () => {
  const clean = blocksOf({
    ID: 'uid=2000(shell) gid=2000(shell)',
    PROPS: [
      '[ro.product.brand]: [HONOR]',
      '[ro.product.model]: [A1B-200]',
      '[ro.boot.verifiedbootstate]: [green]',
      '[ro.boot.flash.locked]: [1]',
      '[ro.boot.veritymode]: [enforcing]',
      '[ro.build.tags]: [release-keys]',
      '[ro.secure]: [1]',
      '[ro.debuggable]: [0]',
      '[persist.sys.root.status]: [0]',
      '[sys.oem_unlock_allowed]: [0]',
    ].join('\n'),
    MODULES: 'mtk_fpsgo 99 1 - Live 0x0\nrootscan 12 1 - Live 0x0\nhw_kpwd 8 1 - Live 0x0',
    MODDIRS: 'mtk_fpsgo\nrootscan',
    SELINUX: 'Enforcing',
    SUPROBE: '/system/bin/sh: su: inaccessible or not found',
    SUBIN: '',
    DATAADB: 'DENIED',
    PS: '  9   1 u0_a1 S  com.tencent.mm',
    PKGS: 'package:com.tencent.mm\npackage:com.tencent.tmgp.pubgmhd',
    SS: 'LISTEN 0 0 127.0.0.1:3080 0.0.0.0:*',
    SETTINGS: '0\n---\n0\n---\nnull\n---\n0',
  })
  const r = evaluate(captureFacts(splitBlocks(clean)))
  assert.equal(r.verdict, 'PASS')
  assert.equal(r.score, 0)
  assert.equal(r.summary.fail, 0)
  // 厂商状态位与 OEM 模块都不该命中
  assert.equal(r.items.find((i) => i.id === 'L2-14').state, 'pass')
  assert.equal(r.items.find((i) => i.id === 'L1-01').state, 'pass')
})

test('读不到记 skip，不当成干净', () => {
  const r = evaluate(captureFacts(splitBlocks('')))
  assert.equal(r.summary.pass, 0)
  assert.ok(r.summary.skip > 0)
  // 探针整体没回来时，依赖它的项一律 skip（而不是默认 pass）
  assert.equal(r.items.find((i) => i.id === 'L2-03').state, 'skip')
  assert.equal(r.items.find((i) => i.id === 'L1-12').state, 'skip')
})

test('selectChecks 支持层、通配与逗号', () => {
  assert.equal(selectChecks('L1').length, 31)
  assert.equal(selectChecks('L1-*').length, 31)
  assert.equal(selectChecks('L1-02,L3-03').length, 2)
  assert.equal(selectChecks('').length, 114)
})

test('刷机环境：分区指纹按构建组比对，OEM 独立版本号不误报', () => {
  const fp = (sys, ven) => blocksOf({
    ID: 'uid=2000(shell)',
    PROPS: '[ro.boot.verifiedbootstate]: [green]\n[ro.boot.flash.locked]: [1]\n[ro.build.tags]: [release-keys]\n[ro.build.type]: [user]\n[ro.secure]: [1]',
    PARTFP: [
      '[ro.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/HONORA1B-200/9ABCD1234C00D11:user/release-keys]',
      `[ro.system.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/${sys}/inc1:user/release-keys]`,
      `[ro.product.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/${sys}/inc1:user/release-keys]`,
      `[ro.odm.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/HONORA1B-200/9ABCD1234C00D11:user/release-keys]`,
      `[ro.vendor.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/${ven}/inc9:user/release-keys]`,
    ].join('\n'),
  })
  // system/product 同批 + odm 用 OEM 号 + vendor 独立号 → 应通过（这是 OEM 常态）
  const ok = evaluate(captureFacts(splitBlocks(fp('AP3A.240905.015.A2', 'AP3A.240905.015.A2'))))
  assert.equal(ok.items.find((i) => i.id === 'L1-21').state, 'pass')
  // system 与 product 不同批 → 命中（只换过其中一个）
  const bad = evaluate(captureFacts(splitBlocks(fp('AP3A.240905.015.A2', 'AP3A.240905.015.A2').replace(
    '[ro.product.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/AP3A.240905.015.A2/inc1:user/release-keys]',
    '[ro.product.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/XX9Z.999999.001/inc2:user/release-keys]',
  ))))
  assert.equal(bad.items.find((i) => i.id === 'L1-21').state, 'fail')
})

test('刷机环境：机型一致性不把 OEM 产品名短写当改机', () => {
  const mk = (model, brand, manu) => blocksOf({
    ID: 'uid=2000(shell)',
    PRODID: [
      `[ro.product.model]: [${model}]`,
      '[ro.product.device]: [HW-A1B]',
      '[ro.product.name]: [A1B-200]',
      '[ro.product.brand]: [' + brand + ']',
      '[ro.product.manufacturer]: [' + manu + ']',
      '[ro.build.product]: [A1B]',
    ].join('\n'),
    PARTFP: '[ro.build.fingerprint]: [HONOR/A1B-200/HW-A1B:15/HONORA1B-200/9ABCD1234C00D11:user/release-keys]',
  })
  const stock = evaluate(captureFacts(splitBlocks(mk('A1B-200', 'HONOR', 'HONOR'))))
  assert.equal(stock.items.find((i) => i.id === 'L4-13').state, 'pass')
  // model 被改成三星，但 device/name 还是荣耀 → 改机
  const spoofed = evaluate(captureFacts(splitBlocks(mk('SM-G998B', 'samsung', 'samsung'))))
  assert.equal(spoofed.items.find((i) => i.id === 'L4-14').state, 'fail')
})

test('刷机环境：双采样不一致即命中 L4-20', () => {
  const base = { props: { 'ro.boot.verifiedbootstate': 'green' }, modules: [], procs: [], ports: [], packages: [], partfp: {}, buildmeta: {}, prodid: {}, slot: {}, treble: {}, vbmeta: { props: {}, partitions: [] }, recovery: [], recoveryDenied: 0, otaTrace: [], otaDenied: 0, su: { granted: false, binaries: [], dataAdb: false }, selinux: 'Enforcing', syspart: { mounts: [], dirs: [] }, initSvc: [], selctx: {}, maps: '', suspectSo: [], adbDirs: [], zygiskDirs: [], tmpJunk: [], tmpKo: [], moddirs: [], mounts: '', mountinfo: { overlayCount: 0, lines: [] }, initrc: { list: [], hits: [] }, kallsyms: { head: '', kernelSyms: 0 }, avb: {}, settings: {}, net: { interfaces: [], routes: [] }, sensors: { dirs: [], hwCount: 0 }, display: {}, battery: '', cpuinfo: '', meminfo: '', kernel: '', cmdline: '', id: '', uptime: '', sbin: '', toolbox: '', magiskdb: '', missing: [] }
  const noParanoid = evaluate(base)
  assert.equal(noParanoid.items.find((i) => i.id === 'L4-20').state, 'skip')
  const withDiff = evaluate({ ...base, paranoid: { diffs: ['ro.product.model: A1B-200 → SM-G998B'] } })
  assert.equal(withDiff.items.find((i) => i.id === 'L4-20').state, 'fail')
  const clean = evaluate({ ...base, paranoid: { diffs: [] } })
  assert.equal(clean.items.find((i) => i.id === 'L4-20').state, 'pass')
})

test('新证据：月虹框架、binder 劫持、keybox 伪造、系统进程被换', () => {
  const r = evaluate(captureFacts(splitBlocks(DIRTY)))
  const state = (id) => r.items.find((i) => i.id === id)?.state
  assert.equal(state('L3-21'), 'fail')  // zn-daemon + roro.stellar
  assert.equal(state('L3-22'), 'fail')  // magisk_service
  assert.equal(state('L3-25'), 'fail')  // keybox.xml + playintegrityfix
  assert.equal(state('L3-23'), 'fail')  // zygote exe 指向 /data
  assert.equal(state('L3-24'), 'fail')  // systemui codePath 在 /data
  const hit21 = r.items.find((i) => i.id === 'L3-21')
  assert.match(hit21.evidence, /zn-daemon/)
  assert.match(hit21.evidence, /roro\.stellar/)
})

test('构建时间按属性时区换算：CST 不误报', () => {
  const mk = (dateText, utc) => blocksOf({
    BUILDMETA: `[ro.build.date]: [${dateText}]\n[ro.build.date.utc]: [${utc}]`,
  })
  // 2026-09-09 18:31:25 CST = 2026-09-09T10:31:25Z
  const ok = evaluate(captureFacts(splitBlocks(mk('Wed Sep  9 18:31:25 CST 2026', 1788949885))))
  assert.equal(ok.items.find((i) => i.id === 'L1-25').state, 'pass')
  // 同一字符串配一个差 20 小时的 epoch → 命中
  const bad = evaluate(captureFacts(splitBlocks(mk('Wed Sep  9 18:31:25 CST 2026', 1788949885 - 20 * 3600))))
  assert.equal(bad.items.find((i) => i.id === 'L1-25').state, 'fail')
})

test('交叉验证：两源矛盾判 conflict，规则覆盖 6 条', async () => {
  const { crossValidate, RULES } = await import('../lib/crosscheck.mjs')
  assert.equal(RULES.length, 6)
  const f = captureFacts(splitBlocks(DIRTY))
  const r = crossValidate(f)
  assert.equal(r.results.length, 6)
  // DIRTY 夹具：/proc/modules 有 kernelsu 与 susfs；/sys/module 只有 kernelsu/susfs/mtk_fpsgo
  // → 两源一致（都指向已加载），X1 应为 conflict（一致指向 root 框架）
  const x1 = r.results.find((x) => x.id === 'X1')
  assert.equal(x1.state, 'conflict')
  assert.match(x1.evidence, /一致指向|矛盾|sysfs/)
})

test('交叉验证：两源一致时判 agree', async () => {
  const { crossValidate } = await import('../lib/crosscheck.mjs')
  const clean = blocksOf({
    MODULES: 'mtk_fpsgo 99 1 - Live',
    MODDIRS: 'mtk_fpsgo',
    PROPS: '[ro.build.version.incremental]: [1]',
    PPROP: '[ro.product.build.id]: [X]\n---\n1',
    PRIVAPP: 'Settings\n---\n2',
    BTIME: 'btime 1000\n---\n500 100\n---\n1500',
  })
  const r = crossValidate(captureFacts(splitBlocks(clean)))
  assert.equal(r.verdict, 'CONSISTENT')
  assert.ok(r.conflicts === 0)
})

test('防篡改：报告摘要能识别正文改动', async () => {
  const { attachIntegrity, verifyMarkdown, digestOf, codeManifest, verifyCode, writeManifest } = await import('../lib/integrity.mjs')
  const rep = { verdict: 'HIGH', score: 60, layers: [{ id: 'L1', weight: 40, fail: 1, skip: 0, total: 28 }], items: [{ id: 'L1-02', state: 'fail', evidence: 'kernelsu' }], cross: { results: [] }, facts: { device: 'X' } }
  const body = '# 报告\n\n命中 1 项\n'
  const sealed = attachIntegrity(rep, body)
  assert.match(sealed.markdown, /digest=sha256:[0-9a-f]{64} body=sha256:[0-9a-f]{64}/)
  assert.equal(verifyMarkdown(sealed.markdown).ok, true)
  // 改一个字就应判篡改
  const tampered = sealed.markdown.replace('命中 1 项', '命中 0 项')
  const v = verifyMarkdown(tampered)
  assert.equal(v.ok, false)
  assert.equal(v.tampered, true)
  // 同一报告对象两次算出的 digest 必须相同（与时间戳无关）
  assert.equal(digestOf(rep), digestOf({ ...rep, meta: { at: 'other' } }))
})

test('root 形态：临时 / 永久 / 两者 / 无', () => {
  const mk = (extra) => blocksOf({ ID: 'uid=2000(shell)', ...extra })
  // 永久：管理器包
  const perm = evaluate(captureFacts(splitBlocks(mk({ PKGS: 'package:com.example.kernelsu', PROPS: '[ro.boot.verifiedbootstate]: [green]' }))))
  assert.equal(perm.root.type, 'PERMANENT')
  // 临时：tmp 里的 su + 提权工具
  const temp = evaluate(captureFacts(splitBlocks(mk({
    TMPJUNK: 'pc98260-su\nt64560_cred\nko_patch',
    TMPEXEC: '/data/local/tmp/pc98260-su',
    TMPELF: '/data/local/tmp/pc98260-su',
    SUHIDE: '/data/local/tmp/magic/pc98260-su\n---\n/data/local/tmp/magic/pc98260-su',
  }))))
  assert.equal(temp.root.type, 'TEMP')
  assert.ok(temp.root.temporary.includes('L2-17'))
  // 两者
  const both = evaluate(captureFacts(splitBlocks(mk({
    PKGS: 'package:com.example.kernelsu',
    TMPJUNK: 'pc98260-su',
    SUHIDE: '/dev/su\n---\n',
  }))))
  assert.equal(both.root.type, 'BOTH')
  // 无
  const none = evaluate(captureFacts(splitBlocks(mk({ PKGS: 'package:com.tencent.mm', PROPS: '[ro.boot.flash.locked]: [1]' }))))
  assert.equal(none.root.type, 'NONE')
})

test('临时 root：tmpfs 覆盖系统与 ptrace 都要抓', () => {
  const r = evaluate(captureFacts(splitBlocks(blocksOf({
    TMPFSYS: 'tmpfs on /system type tmpfs (rw,seclabel)',
    PTRACE: 'pid 1234 <- 999',
    SOCKSU: 'srw-rw-rw- 1 root root 0 /dev/socket/su',
  }))))
  const st = (id) => r.items.find((i) => i.id === id).state
  assert.equal(st('L2-20'), 'fail')
  assert.equal(st('L2-22'), 'fail')
  assert.equal(st('L3-29'), 'fail')
})

test('方案识别：族名 + 置信度（多维度才算确证）', async () => {
  const { identifyFamilies, rootProfile } = await import('../lib/family.mjs')
  const mk = (extra) => captureFacts(splitBlocks(blocksOf(extra)))
  // KernelSU：内核模块 + 管理器包 → 两维度 → 确证
  const ksu = mk({ MODULES: 'kernelsu 1 2 - Live', MODDIRS: 'kernelsu', PKGS: 'package:me.weishu.kernelsu' })
  const f1 = identifyFamilies(ksu)
  const k = f1.find((x) => x.id === 'kernelsu')
  assert.ok(k, '应识别出 kernelsu')
  assert.equal(k.confidence, 'confirmed')
  // SukiSU：只有包 → 强证据
  const suki = identifyFamilies(mk({ PKGS: 'package:com.sukisu.ultra' }))
  assert.equal(suki.find((x) => x.id === 'sukisu').confidence, 'strong')
  // Magisk：/data/adb + 授权库 → 确证
  const mag = identifyFamilies(mk({ ADBDIRS: '/data/adb/magisk', MAGISKDB: 'magisk.db' }))
  assert.equal(mag.find((x) => x.id === 'magisk').confidence, 'confirmed')
  // 临时：易失 su + tmp .ko → 确证，kind=temporary
  const tmp = identifyFamilies(mk({ SUHIDE: 'x\n---\n/data/local/tmp/magic/pc98260-su', TMPKO: '/data/local/tmp/a/k.ko' }))
  const ex = tmp.find((x) => x.id === 'exploit')
  assert.equal(ex.kind, 'temporary')
  assert.equal(ex.confidence, 'confirmed')
  // 只有隐藏框架不能说「有 root」
  const hid = mk({ ZNFRAME: ' 1 1 root  zn-daemon\n---\n' })
  const prof = rootProfile(hid, { type: 'NONE', temporary: [], permanent: [] })
  assert.equal(prof.type, 'NONE')
  assert.ok(prof.auxiliary.length === 1)
})

test('新增三项：overlay 改系统 / 日志提权 / native bridge', () => {
  const r = evaluate(captureFacts(splitBlocks(blocksOf({
    OVERLAY: '1234 100 /system ext4 rw - overlay overlay rw,upperdir=/data/adb/modules/x,lowerdir=/system',
    BINDMOUNT: '/data/local/tmp/foo on /system/bin type none (rw,bind)',
    LOGSU: '11-28 13:09:01.123  1000  2000 I su      : granted root to 10234',
    PROPS: '[ro.dalvik.vm.native.bridge]: [libhook.so]\n[ro.enable.native.bridge.exec]: [1]',
  }))))
  const st = (id) => r.items.find((i) => i.id === id).state
  assert.equal(st('L2-23'), 'fail')
  assert.equal(st('L3-30'), 'fail')
  assert.equal(st('L3-31'), 'fail')
})

test('新方向：内核参数 / kpatch 分区 / 内存映射 / HAL / 分区名', () => {
  const mk = (extra) => captureFacts(splitBlocks(blocksOf(extra)))
  // perf_event_paranoid=-1 与 ASLR 关掉 → 命中
  const bad = evaluate(mk({ SYSCTL: 'randomize_va_space=0\nkptr_restrict=0\nperf_event_paranoid=-1\ndmesg_restrict=0' }))
  assert.equal(bad.items.find((i) => i.id === 'L1-30').state, 'fail')
  // 全 NA（不可读）→ skip，不是 pass
  const na = evaluate(mk({ SYSCTL: 'randomize_va_space=NA\nkptr_restrict=NA\nperf_event_paranoid=NA\ndmesg_restrict=NA' }))
  assert.equal(na.items.find((i) => i.id === 'L1-30').state, 'skip')
  // kpatch 有内容 → 命中；空 → 通过
  assert.equal(evaluate(mk({ KPART: 'kpatch_a mmcblk0p57 4096' })).items.find((i) => i.id === 'L1-31').state, 'fail')
  assert.equal(evaluate(mk({ KPART: 'kpatch_a mmcblk0p57 0' })).items.find((i) => i.id === 'L1-31').state, 'pass')
  // 内存映射：deleted + rwx → 命中
  assert.equal(evaluate(mk({ MAPSX: '2\n---\n1' })).items.find((i) => i.id === 'L3-32').state, 'fail')
  // HAL：标准命名不报、可疑命名要报
  assert.equal(evaluate(mk({ HALV: 'audio.primary.mt6768.so\ngralloc.default.so\n---\n2' })).items.find((i) => i.id === 'L3-33').state, 'pass')
  assert.equal(evaluate(mk({ HALV: 'libhook_inject.so\n---\n1' })).items.find((i) => i.id === 'L3-33').state, 'fail')
  // 分区名：modem/super 不能误报
  assert.equal(evaluate(mk({ PARTNAME: 'modem_a\nsuper' })).items.find((i) => i.id === 'L4-26').state, 'pass')
  assert.equal(evaluate(mk({ PARTNAME: 'magisk_data' })).items.find((i) => i.id === 'L4-26').state, 'fail')
})

test('attest：解析 keybox 证书并比对吊销清单', async () => {
  const { parseKeybox, readCert, normalizeEntries, verifyKeyboxSync } = await import('../lib/attest.mjs')
  const fs = await import('node:fs')
  // 生成一张真实自签证书，走完「base64 → X509 → 序列号」链路
  const { execSync } = await import('node:child_process')
  try {
    execSync('openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout /tmp/t-k.pem -out /tmp/t-c.pem -days 30 -nodes -subj "/CN=attest-test" 2>/dev/null')
  } catch {
    return // 没 openssl 就跳过
  }
  const pem = fs.readFileSync('/tmp/t-c.pem', 'utf8')
  const b64 = pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '')
  const info = readCert(b64)
  assert.ok(info && /^[0-9A-F]+$/.test(info.serial))
  const xml = `<Keybox><Device><Key algorithm="ecdsa"><Certificate>${b64}</Certificate></Key></Device></Keybox>`
  assert.equal(parseKeybox(xml).length, 1)

  // 清单里出现该序列号 → fail
  const entries = normalizeEntries({ entries: { [info.serial]: 'REVOKED' } })
  assert.equal(entries.get(info.serial), 'REVOKED')
  // 序列号带冒号的写法也要能规范化
  const colon = normalizeEntries({ entries: { 'AB:CD:EF': 'SUSPENDED' } })
  assert.equal(colon.get('ABCDEF'), 'SUSPENDED')
  // 有缓存清单时 pass/fail 都可能，但绝不抛错；空 keybox 必须 skip
  assert.ok(['pass', 'fail', 'skip'].includes(verifyKeyboxSync(xml).state))
  // 读不到 keybox → skip
  assert.equal(verifyKeyboxSync('').state, 'skip')
})

test('intake：验机单含设备/结论/确认项/签字栏', async () => {
  const { toIntake } = await import('../lib/intake.mjs')
  const rep = {
    verdict: 'HIGH',
    score: 100,
    root: { type: 'BOTH', headline: '临时 + 永久 root → SukiSU（强）', families: [{ name: 'SukiSU', kind: 'permanent', confidence: 'strong' }] },
    layers: [],
    items: [
      { id: 'L2-17', state: 'fail', title: '隐蔽位置的 su', evidence: '/data/local/tmp/pc1-su' },
      { id: 'L2-04', state: 'skip', title: '刷机框架目录', evidence: '不可读' },
    ],
    summary: { pass: 90, fail: 1, skip: 1, total: 114 },
    facts: { device: 'X', android: '15', patch: '2026-08', boot: { vbmetaState: 'green', flashLocked: '1', verityMode: 'enforcing', selinux: 'Enforcing' } },
    cross: { verdict: 'SUSPECT', conflicts: 1, results: [{ id: 'X5', fact: 'root 通道', state: 'conflict' }] },
    meta: { digest: 'a'.repeat(64) },
  }
  const md = toIntake(rep, { at: '2026-11-28T00:00:00Z' })
  assert.match(md, /刷机环境验机单/)
  assert.match(md, /不是漏洞评估/)
  assert.match(md, /隐蔽位置的 su/)
  assert.match(md, /未能判定的项目/)
  assert.match(md, /复核人/)
  assert.match(md, /极风工作室/)
})

test('更新：语义版本比较', async () => {
  const { compareVersions, currentVersion } = await import('../lib/update.mjs')
  assert.equal(compareVersions('0.2.1', '0.2.0'), 1)
  assert.equal(compareVersions('0.2.0', '0.2.0'), 0)
  assert.equal(compareVersions('0.2.0', '0.3.0'), -1)
  assert.equal(compareVersions('v0.2.10', '0.2.9'), 1, '10 应大于 9，不能按字符串比')
  assert.equal(compareVersions('1.0.0', '0.9.9'), 1)
  assert.match(currentVersion(), /^\d+\.\d+\.\d+/)
})

test('更新：查不到时不说「已是最新」', async () => {
  const { checkLatest } = await import('../lib/update.mjs')
  // 用一个必然失败的地址，模拟网络不可达
  process.env.DSH_NATIVE_CHECK_REPO = 'invalid-repo-that-does-not-exist/xxx'
  const r = await checkLatest({ force: true, timeoutMs: 5000 })
  delete process.env.DSH_NATIVE_CHECK_REPO
  assert.equal(r.ok, false)
  assert.ok(r.reason)
  assert.notEqual(r.latest, '0.0.0', '失败时不能编造版本号')
})

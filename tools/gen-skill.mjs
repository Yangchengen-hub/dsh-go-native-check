#!/usr/bin/env node
/**
 * 从 lib/checks.mjs 生成技能书里的「逐条检查表」与附录。
 *
 * 为什么要有这个生成器：
 *   技能书手写 60 条必然和代码漂移——加了检查项忘了写文档，AI 就会按旧手册干活。
 *   这里把 CHECKS 当唯一事实源，SKILL.md 里只留 <!-- gen:checks --> 这类占位。
 *
 *   node tools/gen-skill.mjs          # 写回 skills/native-check/SKILL.md
 *   node tools/gen-skill.mjs --check  # 只检查是否最新（CI / 发布前用）
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { CHECKS, LAYERS } from '../lib/checks.mjs'

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const SKILL = path.join(ROOT, 'skills', 'native-check', 'SKILL.md')

const SEV_TEXT = {
  critical: '致命',
  high: '高',
  medium: '中',
  low: '低',
}

/** 逐条检查表：每条 5 行，机器可读也要人来读。 */
function checksTable() {
  const out = []
  for (const layer of Object.keys(LAYERS)) {
    const own = CHECKS.filter((c) => c.layer === layer)
    out.push(`### ${layer} ${LAYERS[layer].name}（${own.length} 项 · 层权重 ${LAYERS[layer].weight}）`)
    out.push('')
    out.push('| ID | 检查项 | 性质 | 命中后本层计分 |')
    out.push('|---|---|---|---|')
    for (const c of own) {
      out.push(`| ${c.id} | ${c.title} | ${SEV_TEXT[c.severity] || c.severity} | ${LAYERS[layer].weight}（满） |`)
    }
    out.push('')
    for (const c of own) {
      out.push(`#### ${c.id} · ${c.title}`)
      out.push('')
      out.push(`- **反作弊为什么看它**：${c.why}`)
      out.push(`- **怎么查**：\`${c.how}\``)
      if (c.pitfall) out.push(`- **别误判**：${c.pitfall}`)
      out.push(`- **性质**：${SEV_TEXT[c.severity] || c.severity}。命中即视为环境异常，需处置后复测。`)
      out.push('')
    }
  }
  return out.join('\n')
}

/** 附录：刷机链路与检测面对照（属性 / 分区 / 路径 / 包名 / 模块） */
function appendix() {
  const out = []
  out.push('### A. 刷机链路五步 → 对应检查项')
  out.push('')
  out.push('| 刷机步骤 | 留下的痕迹 | 对应检查项 |')
  out.push('|---|---|---|')
  out.push('| ① 开发者选项打开 OEM 解锁 | `sys.oem_unlock_allowed=1` | L1-20、L4-02 |')
  out.push('| ② `fastboot flashing unlock` | `ro.boot.flash.locked=0`、`verifiedbootstate=orange` | L1-04、L1-05 |')
  out.push('| ③ 刷 vbmeta / 关 verity | `veritymode=disabled`、vbmeta digest 变化 | L1-06、L1-09 |')
  out.push('| ④ 刷 recovery / 刷 ROM / 刷 GSI | recovery 日志、TWRP 目录、分区指纹不同批、treble 布局异常 | L1-21、L1-23、L2-15、L3-17 |')
  out.push('| ⑤ 装 root（Magisk / KSU / APatch） | 内核模块、`/data/adb`、管理器包、守护进程 | L1-01~03、L2-01~06、L3-05 |')
  out.push('| ⑥ 装模块 / 隐藏 | modules 目录、zygisk 进程、注入 so | L1-01、L1-15、L3-01、L3-10、L3-11 |')
  out.push('')
  out.push('> 反查思路：某一步的痕迹出现，说明至少走到了那一步。链路上越靠后的痕迹越「贵」——因为它需要前面全部成立。')
  out.push('')
  out.push('### B. 引导链与镜像属性')
  out.push('')
  out.push('| 属性 | 原厂值 | 异常值含义 |')
  out.push('|---|---|---|')
  const props = [
    ['ro.boot.verifiedbootstate', 'green', 'orange=已解锁仍可启动；yellow=自签证书；red=验证失败'],
    ['ro.boot.flash.locked', '1', '0=bootloader 已解锁'],
    ['ro.boot.veritymode', 'enforcing', 'disabled/logging=dm-verity 被关，系统分区可原地改'],
    ['ro.boot.vbmeta.device_state', 'locked', 'unlocked=AVB 允许绕过'],
    ['ro.boot.vbmeta.digest', '与官方一致', '刷过 vbmeta（关 verity、换公钥）后变化'],
    ['ro.secure', '1', '0=adbd 直给 root'],
    ['ro.debuggable', '0', '1=userdebug/eng 编译'],
    ['ro.build.tags', 'release-keys', 'test-keys/dev-keys=非官方签名'],
    ['ro.build.type', 'user', 'userdebug/eng=开发版本'],
    ['ro.build.system_root_image', 'true（现代机型）', '与 /system/system 存在性对不上=分区布局被改'],
    ['sys.oem_unlock_allowed', '0', '1=允许解锁 bootloader（刷机前置）'],
    ['ro.kernel.qemu', '未设置', '1=虚拟机'],
  ]
  for (const [k, ok, bad] of props) out.push(`| \`${k}\` | ${ok} | ${bad} |`)
  out.push('')
  out.push('### C. 分区与指纹')
  out.push('')
  out.push('| 观察点 | 原厂形态 | 异常形态 |')
  out.push('|---|---|---|')
  out.push('| system / system_ext / product 的 build.id | 三者同批（同一个 super 镜像） | 有一个不同 = 单独换过该分区 |')
  out.push('| vendor / vendor_dlkm 的 build.id | 两者同批 | 不同 = 单独换过 vendor |')
  out.push('| odm / bootimage / *_dlkm | 各自独立版本号（厂商单独出） | 不参与同批比较，混比会误报 |')
  out.push('| 整机 `ro.build.fingerprint` | OEM 定制号（如 HONORNLA-…） | 与分区指纹天然不同，**不要求相同** |')
  out.push('| fingerprint 的 device 段 | 与 `ro.product.device` 一致 | 不一致 = 改过机型属性 |')
  out.push('| `ro.product.name` ↔ `ro.build.product` | 产品名的两种写法（NLA-AL00 ↔ NLAL） | 完全无对应关系 = 改过产品标识 |')
  out.push('')
  out.push('### D. 刷机痕迹路径')
  out.push('')
  out.push('| `/data/adb/keybox.xml`、模块内 `keybox.xml` | 伪造 attestation 的证书 |')
  out.push('| `/data/local/tmp/magic/`、`ksu6157/`、`g264/` | 免解锁 root 的 loader 与按内核版本分的 profile |')
  out.push('')
  out.push('| 路径 | 含义 |')
  out.push('|---|---|')
  out.push('| `/data/adb/magisk`、`/data/adb/ksu`、`/data/adb/ap` | 各 root 方案的装配点 |')
  out.push('| `/data/adb/modules/*` | 已装配模块（每个都改系统） |')
  out.push('| `/data/adb/magisk.db` | root 授权数据库 |')
  out.push('| `/data/local/tmp/*.ko` | 手动 insmod 的内核模块 |')
  out.push('| `/data/local/tmp/ksu*`、`*su*`、`boot*.img`、`vbmeta*` | 刷机时推上去的文件 |')
  out.push('| `/cache/recovery/last_log`、`/cache/recovery/command` | 进过 recovery、手动投递过刷机包 |')
  out.push('| `/data/misc/recovery` | recovery 的持久状态 |')
  out.push('| `/sdcard/TWRP`、`/sdcard/OrangeFox` | 自定义 recovery 的备份与配置 |')
  out.push('| `/data/misc/update_engine_log` | OTA 失败的记录（刷机后常见） |')
  out.push('| `/sbin/recovery`、`/system/bin/recovery` | recovery 二进制（user 版一般不暴露） |')
  out.push('')
  out.push('### E. 进程劫持与密钥证明')
  out.push('')
  out.push('| 观察点 | 原厂形态 | 劫持/伪造形态 | 对应检查项 |')
  out.push('|---|---|---|---|')
  out.push('| `service list` | 只有 AOSP + 厂商服务 | 出现 magisk/ksu/stellar/zn- 命名的服务 | L3-22 |')
  out.push('| 系统进程 exe | `/system/bin/*`、`/apex/*` | 指向 `/data`、`/data/adb` | L3-23 |')
  out.push('| 系统应用 codePath | `/system/priv-app/*` | 跑到 `/data/app` 或签名不一致 | L3-24 |')
  out.push('| `keybox.xml` | 不存在（证书在 TEE 里） | 出现 `/data/adb/keybox.xml` 或模块内同名文件 | L3-25 |')
  out.push('| attestation 伪造工具 | 无 | Play Integrity Fix / TrickyStore / KeyAttestation | L3-25 |')
  out.push('| 系统 CA 库 | 约 140–160 个，无用户 CA | 数量异常、出现用户 CA、otacerts.zip 读不到 | L3-26 |')
  out.push('| 隐藏框架进程 | 无 | `zn-daemon`、`zn-nsdaemon-zygote`、`zn-zygisk-companion64`（PPID=1，root） | L3-21 |')
  out.push('')
  out.push('**关于 keybox**：Google 的 Key Attestation 由 TEE 里的密钥签名证书链。刷机圈会塞一份泄漏的 `keybox.xml`，让 attestation 继续「通过」。本工具不联网校验吊销状态，只判「文件/组件是否出现」——因为读得到它，就说明 attestation 已经不再由硬件保证了。')
  out.push('')
  out.push('**关于月虹（roro.stellar）**：社区常用的「一键隐藏」模块。特征是三件套——`zn-` 前缀的 init 守护进程、`roro.stellar.yuehong` / `roro.stellar.manager` 包、以及模块目录。三者出现任一即命中，报告里会写清是哪一种证据。')
  out.push('')
  out.push('### F. 时间与机型交叉')
  out.push('')
  out.push('| 字段 | 应满足 | 违反说明 |')
  out.push('|---|---|---|')
  out.push('| `ro.build.date` ↔ `ro.build.date.utc` | 按属性里的时区缩写换算后一致（±2h） | 改时间工具只改其中一个；`CST` 既可能是 +8 也可能是 −6，两个候选都试 |')
  out.push('| 内核编译时间 ↔ `ro.build.date.utc` | 相差 ≤30 天 | 内核被单独重编/替换 |')
  out.push('| `ro.build.version.incremental` 内嵌日期 ↔ 构建时间 | ≤120 天 | 版本号是拼的（厂商流水号无日期则跳过） |')
  out.push('| 整机补丁级别 ↔ 各分区补丁级别 | ≤90 天 | 某个分区来自另一次 OTA（混刷） |')
  out.push('| `ro.product.model` / `name` / fingerprint.product | 同名维度一致 | 只改一处即露（OEM 的 product 是系列名、device 是硬件代号，不同名维度不比） |')
  out.push('')
  out.push('### F2. 包名黑名单（`pm list packages -3`）')
  out.push('')
  out.push('| 类别 | 匹配特征 | 代表包 |')
  out.push('|---|---|---|')
  out.push('| root 管理器 | `magisk / kernelsu / sukisu / apatch / ksu / supersu` | com.sukisu.nova、me.weishu.kernelsu |')
  out.push('| 框架与隐藏 | `lsposed / xposed / riru / zygisk / shamiko / hide` | org.lsposed.manager |')
  out.push('| 刷机工具 | `twrp / orangefox / fastboot / edl / lineage / crdroid / pixel` | me.twrp.twrpapp |')
  out.push('| 改机伪装 | `device id / fake device / 机型伪装 / app variable` | — |')
  out.push('| 隐藏框架 | `roro.stellar / yuehong / zn- / hide` | roro.stellar.yuehong、roro.stellar.manager |')
  out.push('| 密钥证明伪造 | `keyattest / integrityfix / tricky / pif` | io.github.vvb2060.keyAttestation |')
  out.push('')
  out.push('### G. 端口与进程特征')
  out.push('')
  out.push('| 端口 | 用途 | 判定 |')
  out.push('|---|---|---|')
  out.push('| 27042 / 27043 | Frida 默认 | 命中（L3-03） |')
  out.push('| 23946 | IDA / gdbserver | 命中（L3-03） |')
  out.push('| 8080 / 8888 | 本地 HTTP 代理 | 计入 L3-16 |')
  out.push('')
  out.push('| 进程名特征 | 含义 |')
  out.push('|---|---|')
  out.push('| `zygisk` | Zygisk 注入伴随进程 |')
  out.push('| `frida / frida-server / gum-js / gadget` | 动态插桩 |')
  out.push('| `xposed / lsposed / riru` | Java 层 hook |')
  out.push('| `ksud / magiskd / apd / kpatchd` | root 守护 |')
  out.push('')
  out.push('### H. 内核模块名单')
  out.push('')
  out.push('| 模块名 | 归属 | 说明 |')
  out.push('|---|---|---|')
  out.push('| `kernelsu` / `ksu` / `ksu_*` | L1-02 | KernelSU 本体，内核 hook，不落 su 二进制 |')
  out.push('| `apatch` / `kpatch` / `kpm` | L1-03 | APatch 系（Kernel Patch Module） |')
  out.push('| `susfs` / `sucompat` / `shamiko` / `zygisk` / `riru` / `magisk` | L1-01 | 隐藏与伪装系 |')
  out.push('')
  out.push('> OEM 模块（`mtk_*`、`honor_*`、`hw_*`、`ccci_*`、`mali_*`、`gz_*`、`rootscan`）在名单外，不会命中。')
  return out.join('\n')
}

function render(src) {
  return src
    .replace('<!-- gen:checks -->', checksTable())
    .replace('<!-- gen:appendix -->', appendix())
    .replace(/<!-- gen:count -->/g, String(CHECKS.length))
}

const check = process.argv.includes('--check')
const src = fs.readFileSync(SKILL, 'utf8')
const next = render(src)
if (check) {
  if (src !== next) {
    process.stderr.write('✖ SKILL.md 与 lib/checks.mjs 不一致，跑 node tools/gen-skill.mjs 更新\n')
    process.exit(1)
  }
  process.stdout.write(`✔ SKILL.md 已是最新（${CHECKS.length} 项）\n`)
} else {
  fs.writeFileSync(SKILL, next)
  process.stdout.write(`✔ 已写入 ${SKILL}（${CHECKS.length} 项，${next.split('\n').length} 行）\n`)
}

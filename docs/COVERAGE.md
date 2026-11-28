# 检测覆盖对照表

> 这张表的用途：把「哪些查了、哪些查不到、哪些压根没做」摊开。
> 覆盖了 114 项不稀奇，能说清缺口在哪才叫专业。**本机可读性**一列来自真机实测（HONOR NLA-AL00 / Android 15 / 无 root 的 adb shell）。

图例：✔ 已覆盖 ｜ ◐ 部分覆盖 ｜ ✘ 未覆盖（本工具不做）｜ 🔒 本机读不到（权限）

---

## 1. 引导链与系统镜像

| 检测点 | 业界手段 | 本工具 | 本机可读 |
|---|---|---|---|
| bootloader 解锁状态 | `ro.boot.flash.locked` | L1-04 | ✔ |
| AVB 链状态 | `ro.boot.verifiedbootstate` | L1-05 | ✔ |
| vbmeta 设备状态 | `ro.boot.vbmeta.device_state` | L1-08 | ✔ |
| vbmeta 摘要 | `ro.boot.vbmeta.digest` | L1-09 | ✔ |
| dm-verity | `ro.boot.veritymode` | L1-06 | ✔ |
| 分区校验结果 | `partition.*.verified` | L1-07 | ✔ |
| 系统签名 | `ro.build.tags` | L1-11 | ✔ |
| build 类型 | `ro.build.type` | L1-12 | ✔ |
| 编译者/宿主 | `ro.build.user/host` | L1-13 | ✔ |
| 内核版本串 | `/proc/version` | L1-14 | ✔ |
| 内核编译时间 | 版本串尾部 | L1-26 | ✔ |
| 内核模块表 | `/proc/modules` | L1-01/02/03 | ✔ |
| sysfs 模块节点 | `/sys/module` | L1-18 | ✔ |
| mount 异常 | `mount` | L1-15 | ✔ |
| overlay 改系统 | `mountinfo` 的 upperdir | L2-23 | ✔ |
| kallsyms | `/proc/kallsyms` | L1-16 | 🔒 kptr_restrict |
| kernel cmdline | `/proc/cmdline` | L1-19 | 🔒 |
| init rc | `/init*.rc` | L1-17 | ✔ |
| 分区指纹一致性 | 各分区 fingerprint | L1-21 | ✔ |
| system-as-root | `ro.build.system_root_image` | L1-22 | ✔ |
| recovery 二进制 | `/sbin/recovery` 等 | L1-23 | 🔒 部分 |
| build 增量号 | `ro.build.version.incremental` | L1-24 | ✔ |
| 构建时间 ↔ UTC | `ro.build.date` vs `.utc` | L1-25 | ✔ |
| 安全内核参数 | `perf_event_paranoid` 等 | L1-30 | ◐ 仅 perf 可读 |
| kpatch 分区内容 | `/sys/class/block/*/size` | L1-31 | ✔ |
| **分区表完整性（GPT/hash）** | 读分区表原始字节 | ✘ | — |
| **TEE / TrustZone 内部状态** | 需 TEE 会话 | ✘ | — |
| **bootloader 计数器（防回滚）** | 厂商私有接口 | ✘ | — |

## 2. 提权与分区完整性

| 检测点 | 业界手段 | 本工具 | 本机可读 |
|---|---|---|---|
| su 通道 | `su -c id` | L2-01 | ✔ |
| su 落点 | 8 个常见路径 | L2-02 | ✔ |
| 隐蔽 su（临时） | `/dev/su`、`pc*-su` | L2-17 | ✔ |
| `/data/adb` | `ls` | L2-03 | 🔒 |
| 框架目录 | `/data/adb/{magisk,ksu,ap}` | L2-04 | 🔒 |
| 授权数据库 | `magisk.db` | L2-05 | 🔒 |
| 守护进程 | `ps` | L2-06 | ✔ |
| SELinux 模式 | `getenforce` | L2-07 | ✔ |
| 系统分区可写 | `mount` | L2-08 | ✔ |
| 老式 root 目录 | `/sbin`、`/system/xbin` | L2-09 | ✔ |
| tmp 落地物 | `/data/local/tmp` | L2-10 | ✔ |
| tmp 内核模块 | `*.ko` | L2-11 | ✔ |
| tmp 提权工具 | `+x` + ELF 魔数 | L2-18 | ✔ |
| tmp 时间窗 | `ls -lt` | L2-19 | ✔ |
| tmpfs 覆盖系统 | `mount` | L2-20 | ✔ |
| root 非系统进程 | `ps` + 白名单 | L2-21 | ✔ |
| ptrace 附加 | `TracerPid` | L2-22 | ✔ |
| busybox | `which` | L2-12 | ✔ |
| adbd 身份 | `id` | L2-13 | ✔ |
| root 属性 | `persist.sys.root*` | L2-14 | ✔ |
| recovery/TWRP 残留 | `/cache/recovery` | L2-15 | 🔒 |
| OTA 痕迹 | `update_engine_log` | L2-16 | 🔒 |
| **su 请求的审计日志** | `/data/misc/audit` | ✘ | 🔒 |
| **SELinux 策略差异** | 反编译 policy | ✘ | 需 root |

## 3. 注入框架与工具

| 检测点 | 本工具 | 本机可读 |
|---|---|---|
| zygisk 进程 | L3-01 | ✔ |
| frida 进程 | L3-02 | ✔ |
| 注入端口（27042/27043/23946） | L3-03 | ✔ |
| xposed 进程 | L3-04 | ✔ |
| root 管理器包 | L3-05 | ✔ |
| 框架/隐藏包 | L3-06 | ✔ |
| 刷机工具包 | L3-07 | ✔ |
| 改机伪装工具 | L3-08 | ✔ |
| 注入 so 映射 | L3-09 | ✔ |
| 模块目录（zygisk/riru） | L3-10 | 🔒 |
| 模块清单 | L3-11 | 🔒 |
| 系统区框架包 | L3-12 | ✔ |
| init 服务残留 | L3-13 | ✔ |
| SELinux 上下文 | L3-14 | ✔ |
| recovery 启动标志 | L3-15 | ◐ |
| 代理端口 | L3-16 | ✔ |
| Treble/GSI | L3-17 | ✔ |
| A/B 槽位 | L3-18 | ✔ |
| 内核模块参数目录 | L3-19 | ✔ |
| adb 连接 | L3-20 | ◐ |
| 月虹/zn- 隐藏框架 | L3-21 | ✔ |
| binder 服务劫持 | L3-22 | ✔ |
| 系统进程 exe | L3-23 | 🔒 |
| 系统应用替换 | L3-24 | ✔ |
| keybox 伪造组件 | L3-25 | ◐ |
| 系统 CA / otacerts | L3-26 | ◐ |
| 系统应用数量交叉 | L3-27 | ✔ |
| 注入框架三源 | L3-28 | ✔ |
| su socket | L3-29 | ✔ |
| 日志里的提权记录 | L3-30 | ◐ |
| native bridge 注入 | L3-31 | ✔ |
| 内存映射异常 | L3-32 | ✔ |
| vendor HAL 命名 | L3-33 | ✔ |
| **keybox 证书吊销** | L3-34 | 🔒 需 keybox |
| **Zygote 注入（maps 级）** | ✘ | 🔒 需 root |
| **内核 inline hook（比对符号表）** | ✘ | 🔒 需 root |
| **硬件断点 / perf 级监控** | ✘ | — |

## 4. 密钥证明与环境一致性

| 检测点 | 本工具 | 本机可读 |
|---|---|---|
| 模拟器指纹 | L4-03 | ✔ |
| QEMU 属性 | L4-04 | ✔ |
| 传感器特征 | L4-05 | ◐ |
| 代理设置 | L4-06 | ✔ |
| VPN 接口 | L4-07 | ✔ |
| CPU 与机型 | L4-08 | ◐ |
| 电池 | L4-09 | ✔ |
| 分辨率模板 | L4-10 | ✔ |
| 基带 | L4-11 | ◐ |
| 云机线索 | L4-12 | ◐ |
| 机型四向交叉 | L4-13/21 | ✔ |
| 品牌与指纹 | L4-14 | ✔ |
| 指纹与机型对应 | L4-15 | ✔ |
| 补丁 ↔ 构建时间 | L4-16 | ✔ |
| 构建年龄 | L4-17 | ✔ |
| 分区版本对齐 | L4-18 | ✔ |
| CPU 架构与 ABI | L4-19 | ✔ |
| 双采样一致性 | L4-20 | ✔ |
| 增量号日期 | L4-22 | ✔ |
| 分区补丁级别 | L4-23 | ✔ |
| 系统时钟 | L4-24 | ✔ |
| root 通道交叉 | L4-25 | ✔ |
| 异常分区名 | L4-26 | ✔ |
| **Play Integrity 实际判定** | ✘ | 需 App 侧调用 |

## 5. 交叉验证与防篡改

| 检测点 | 本工具 |
|---|---|
| 模块表 ↔ sysfs | X1 / L1-27 |
| 属性服务 ↔ build.prop | X2 / L1-28 |
| pm ↔ 磁盘目录 | X3 / L3-27 |
| btime ↔ date（时钟） | X4 / L4-24 |
| su ↔ 模块/落点/管理器 | X5 / L4-25 |
| 注入框架三源 | X6 / L3-28 |
| 报告摘要（digest + body） | `--verify` |
| 代码清单自检 | `--manifest` / `--selftest` |
| 双采样（动态伪造） | `--paranoid` |

---

## 明确不做的（以及为什么）

| 项目 | 不做理由 |
|---|---|
| 隐藏痕迹 / 过检测 | 定位是「看清现状」，不是「藏起来」。任何隐藏方案都会被下次扫描翻出。 |
| 漏洞定级（CVE/CVSS） | 本工具查的是**状态**不是**缺陷**。装了 KSU 不等于有漏洞。 |
| 服务端侧风控 | 需要厂商/平台侧数据，本机拿不到。 |
| TEE 内部状态、bootloader 计数器 | 需要厂商私有接口或 TEE 会话。 |
| 物理侧（拆机、探针） | 不在软件范围。 |
| 自动处置（卸载/删除） | 只读原则。处置建议写给用户，由用户决定。 |

## 本机（HONOR NLA-AL00，无 root）读不到的项 —— 共 14 项

`L1-16` kallsyms · `L1-19` cmdline · `L1-22` system-as-root 属性 · `L1-23` recovery 二进制 · `L2-04` 框架目录 · `L2-05` 授权库 · `L2-15` recovery 残留 · `L2-16` OTA 痕迹 · `L3-10` 模块目录 · `L3-11` 模块清单 · `L3-23` 系统进程 exe · `L3-25`/`L3-34` keybox · `L4-20` 双采样（未开 `--paranoid`）

**这 14 项全部是「读不到」，不是「没有」。** 报告里逐条标了原因；要判定它们，需要 root 侧复核或开 `--paranoid`。

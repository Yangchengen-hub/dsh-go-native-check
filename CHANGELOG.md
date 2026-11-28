# 更新日志

版本号规则：**主版本**改检测口径或报告格式（旧报告解读方式变化）；**次版本**加检查项/新功能；**修订**修误报、改文案。

---

## [0.2.1] — 2026-11-28

### 新增
- **自动更新**：引擎启动 8 秒后后台比对仓库版本（缓存 12 小时），有更新时状态条显示「· 可更新」、面板出现「更新」按钮
- 更新前自动备份到 `backups/<旧版本>-<时间>`，`--rollback` 可回滚
- CLI：`--check-update` / `--update` / `--rollback`

### 修复
- `REPO` 原为模块顶层常量，运行期改环境变量无效（自建镜像与测试都会踩）；改为每次调用读取

### 说明
- 只比对版本号 + 整包替换文件，不执行远程代码；网络不可达时如实报「查不到」，不谎报「已是最新」

---

## [0.2.0] — 2026-11-28（未发布，私有）

> 114 项检查。这一版把「刷机环境检测」从 60 项做到 114 项，并补齐交叉验证、防篡改、方案识别、临时 root、密钥证明与验机单。

### 新增检测

**方案识别（族级）**
- 六族指纹：KernelSU / SukiSU / APatch / Magisk / 临时提权(exploit) / 隐藏框架
- 置信度三档：≥2 个不同维度=确证，单维=强，间接=弱
- 输出 `root.type`（TEMP / PERMANENT / BOTH / NONE）+ 族名 + 证据维度

**临时 root 专项 8 项**
- L1-29 内核模块模板（`ksu-template`/`susfs_guard`/`ko_patch`）
- L2-17 隐蔽位置 su（`/dev/su`、`/data/local/tmp/pc<pid>-su` 等 10 处）
- L2-18 tmp 下提权工具（`+x` + ELF 魔数 + 文件名）
- L2-19 tmp 24 小时内的可疑新文件
- L2-20 tmpfs 覆盖 `/system`、`/vendor`
- L2-21 root 身份的非系统进程
- L2-22 进程被 ptrace
- L3-29 su 通信 socket

**新方向 5 项**
- L1-30 安全内核参数（`perf_event_paranoid=-1` 等）
- L1-31 `kpatch`/`kernel` 分区有内容
- L3-32 内存映射异常（`(deleted)`、`rwx` 匿名段）
- L3-33 vendor HAL 命名可疑
- L4-26 分区表自建分区名

**劫持与密钥证明 6 项**
- L3-21 月虹/`zn-` 隐藏框架 · L3-22 binder 服务劫持 · L3-23 系统进程 exe
- L3-24 系统应用替换 · L3-25 keybox 伪造组件 · L3-26 系统 CA/otacerts
- L3-34 keybox 证书吊销状态（比对 Google 吊销清单，离线优先）

**交叉验证 6 条规则**
- X1 模块表↔sysfs · X2 属性服务↔build.prop · X3 pm↔磁盘目录
- X4 btime↔date · X5 su↔模块/落点/管理器 · X6 注入框架三源
- 两源矛盾比单项命中更硬；≥2 条冲突时判定强制为「已刷机」

**防篡改**
- 报告摘要：`digest`（结构化结论）+ `body`（正文），`--verify` 校验
- 代码清单 `integrity.json` + `--selftest`

**验机单**
- `--intake`：只留结论与证据，带时间戳、摘要、签字栏

### 变更

- 报告语义从「命中/风险」改为「确认存在 / 未见异常」；明确**这不是漏洞评估**
- 21 个高频项补具体处置（`fix` 字段），具体到路径与命令
- 胶囊文案「开始检测」；新增状态条、回合脚注、欢迎卡
- 「关于极风」面板：三张二维码 + 可点按钮（QQ 群复制 / Telegram 跳转）

### 修复（均为真机实测发现的误报）

| 问题 | 修复 |
|---|---|
| `CST` 被 Node 当美中部时区，构建时间误报 22 小时 | 显式拆字段 + 时区双候选 |
| 整机与分区 fingerprint 不同号被判混刷 | 按构建组比对（system/product 一组，vendor 一组），排除 odm/bootimage |
| `/proc/modules` 有 kernelsu、`/sys/module` 无 → 曾判「一致」 | 改为两源矛盾即报 |
| `com.sum` 类 socket 名（`consumer`）被判 su socket | 取 socket 名做整词匹配 |
| `dshroot-*.tgz` 被当提权工具 | 去掉宽泛的 `root` 关键词 |
| `/debug_ramdisk` 被当 root 残留 | 只认 `/sbin`、`/system/xbin` |
| `ro.build.product=NLAL` ↔ `device=HNNLA-M3` 被判改机 | 改比 `name` ↔ `build.product`（子序列匹配） |
| 分区名 `modem`（含 mod）、`super`（含 su）误报 | 精确匹配 + 排除标准分区 |
| `native bridge=0`（默认值）被判注入 | 认可 `0` 与 `libnb.so` |
| `pm -s` 数量天然多于 priv-app 目录 | 只在「包明显少于目录」时报 |
| 24 个标准 HAL（`audio.primary.*`）被判注入 | 改为只抓名字可疑的 |
| `ro.build.host=cn-bj-tx-*`（厂商 OTA 流水线）被判自编译 | 白名单加云厂商前缀 |

### 工程

- 探针 78 个，一次 `adb shell` 跑完（约 15 秒；`--paranoid` 翻倍）
- 检查表由 `lib/checks.mjs` 生成技能书（`tools/gen-skill.mjs --check` 防漂移）
- 卡片预览渲染器（`tools/preview.mjs` + `render-preview.py`）
- 测试 22 个（含误报回归、交叉规则、摘要篡改检测、attest 链路、验机单结构）

---

## [0.1.1] — 2026-11-28

### 修复
- 安装路径改走 `codeload.github.com`（`raw.githubusercontent.com` 在部分网络被 reset）
- `install.sh` 默认仓库改为实际地址，支持 `DSH_NATIVE_CHECK_MIRROR`
- 技能书单条复核命令改用 `$SERIAL` 占位，不写死本机串号

## [0.1.0] — 2026-11-28

- 首个版本：60 项检查（四层）、技能书、CLI、一键安装
- 隐私脱敏：开发机型号 / 流水号 / loader 目录 → 占位值

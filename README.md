# dsh-go-native-check

> **状态：开发中（WIP）** —— 仓库暂为私有，功能未收尾，完成后才会公开。当前版本只作内部验证，不建议直接分发。

**刷机环境检测**：以最严苛的口径判断一台 Android 设备是否处于「已解锁 / 已刷机 / 已改机」状态。

91 项分层检查，逐条给 `pass / fail / skip` + 原始证据 + 处置。只读采集，不写设备、不联网。

给 [dsh-go](https://github.com/deepseek-ai/dsh) 手机客户端做的：装完就有输入框上方的「刷机检测」胶囊、原生结果面板、模型可调的 `flash_check` 工具，以及一本能被 AI **逐条执行**的技能书 `skills/native-check/SKILL.md`（844 行，由检查表生成）。

## 一行安装

```sh
curl -fsSL https://codeload.github.com/Yangchengen-hub/dsh-go-native-check/tar.gz/refs/heads/main | tar xz
cd dsh-go-native-check-main && sh install.sh
```

不落地直接跑远程脚本：

```sh
sh -c "$(curl -fsSL https://codeload.github.com/Yangchengen-hub/dsh-go-native-check/tar.gz/refs/heads/main | tar xzO --wildcards '*/install.sh')"
```

> 用 `codeload.github.com` 而不是 `raw.githubusercontent.com`：后者在部分网络会被 reset。需要镜像时设 `DSH_NATIVE_CHECK_MIRROR=https://ghproxy.net/https://github.com`。

装完在 App 的「引擎」页重启一次引擎，然后说一句「**这机器刷过没，按最严的口径查一遍**」。

npm（发布后）：`dsh plugin --profile web add dsh-go-native-check`

## 91 项按「刷机链路」分层

刷机是一条有顺序的链：`开发者选项 → OEM 解锁 → fastboot unlock → 刷 vbmeta/关 verity → 刷 recovery/ROM/GSI → 装 root → 装模块`。每一步都留痕，越靠后越难作假。

| 层 | 项数 | 查什么 | 权重 |
|---|---|---|---|
| **L1 引导链与系统镜像** | 26 | `ro.boot.*` 引导链状态、vbmeta、verity、内核模块（KSU/APatch/隐藏系）、mount 异常、kallsyms、init rc、cmdline、**各分区 fingerprint 一致性**、recovery 二进制、build 类型/签名/编译者 | 40 |
| **L2 提权与分区完整性** | 16 | `su` 通道与 8 个落点、`/data/adb` 与框架目录、授权 db、守护进程、SELinux、**各分区是否 rw**、老式 root 目录、tmp 落地物与 `.ko`、busybox、adbd 身份、recovery/TWRP 残留、OTA 痕迹 | 30 |
| **L3 刷机工具与模块** | 26 | zygisk/frida/xposed 进程、注入端口、管理器与框架包、**刷机工具包**、改机伪装工具、注入 so、模块目录与清单、init 服务、SELinux 上下文、recovery 启动标志、Treble/GSI、A/B 槽位 | 20 |
| **L4 环境一致性** | 23 | 型号/设备名/品牌/产品名自相矛盾、指纹与机型对应、补丁与构建时间倒挂、CPU 与 ABI、基带、传感器、模拟器/云机特征、**双采样一致性** | 10 |

评分：每层 ≥1 条命中即计满该层权重，同层不叠加。
`0` → **原厂** ｜ `<20` → 轻微改动 ｜ `<50` → 明显改动 ｜ 其余 **已刷机**。

`skip`（读不到）不计分但一定出现在报告里。**把「读不到」当「干净」是这类报告最贵的错**——探针没返回数据时强制判 skip。

## 三招「最严苛」

1. **分区指纹交叉校验（L1-21）**：只换过 vendor 或只换过 system，`build.id` 就会与同批分区不同。这是抓「混刷」最有效的一招——纯用户态的 root 方案改不了它。
2. **双采样（`--paranoid`）**：同一台机器连采两次比对属性与模块表。静态伪造改不掉「两次一致」这个约束；两次不一致，几乎只可能是动态伪造或容器重建。
3. **属性自相矛盾（L4-13~15）**：改机工具改 `ro.product.model`，常漏 `ro.vendor.product.device`、`ro.product.name`、fingerprint 的 device 段。交叉一比就露。

## 真机输出（本机实测）

```text
# 刷机环境检测 · 已刷机（风险分 100/100）

- 设备：示例设备 A1B-200 · Android 15 (SDK 35) · 补丁 2026-08-01
- 引导：verifiedboot=green · flash_locked=1 · verity=enforcing · SELinux=Enforcing
- 采样：91 项检查（命中 5 · 通过 73 · 未判定 13）

L1 ✖ L1-02  /proc/modules 含 kernelsu
L2 ✖ L2-11  /data/local/tmp 下 10 个 .ko（kernelsu-honor.ko 等）
L3 ✖ L3-05  com.example.rootmgr 已安装
L3 ✖ L3-21  月虹 / zn- 系隐藏框架（zn-daemon、com.example.hiddenmod）
L4 ✖ L4-02  开发者选项开着
```

**这份结果说明为什么必须分层**：引导链全绿、`flash.locked=1`、`verity=enforcing`、`su` 也不存在——只看这几项会得出「原厂」的错误结论。但内核里躺着 `kernelsu`：KSU 系走内核 hook，本来就不落 `su` 文件、也不改 `verifiedbootstate`。所以 L1 权重 40。

11 项未判定也逐条列出（kallsyms 被 `kptr_restrict` 挡、`/proc/cmdline` 不可读、`/data/adb` 与 `/cache/recovery` Permission denied…），每条都注明「这是加固/隔离正常，不是问题」。


## 卡片长什么样

检测完有两张卡片：**工具卡**（聊天里一轮结果的折叠卡）和**面板**（对话详情 → 插件 → 刷机环境）。

已刷机态：

![工具卡](docs/preview/tool-card.png)

![面板](docs/preview/panel.png)

原厂态（配色跟着判定走）：

![原厂面板](docs/preview/panel-pass.png)

### 排版规格

| 位置 | 字号（App 的 size） | 字重 | 颜色 |
|---|---|---|---|
| 判定词（已刷机 / 原厂） | `display`（面板）/ `title`（工具卡） | bold | 语义色：红 / 绿 / 琥珀 / 青 |
| 分区小标题（判定、分层、命中 N 项） | `caption` / `subtitle` | medium / semibold | 灰 / 正文黑 |
| 列表标题（`L1-02 KernelSU 内核模块`） | `body` | medium | 正文黑 |
| 证据与副标题 | `caption` | regular | 灰 |
| 页脚（时间、项数、双采样） | `caption` | regular | 灰 |
| 分数 | 环形 `progress` 自带数字 | — | 语义色描边 |

### 几条刻意的取舍

- **颜色只表达语义**：绿=原厂、青=轻微、琥珀=明显、红=已刷机；`muted` 专给未判定。根节点的 `accent` 跟着判定变，整张卡的色条、按钮、环形都一致。
- **判定用 `text` 不用 `metric`**：`metric` 的 `style` 由 App 保留（校验器会提示「此样式已忽略」），想做大字只能用 `text` + `textStyle`。所以判定是 `text(display/bold)`，右边配环形分数。
- **不在文案里塞 ✔/✖**：部分设备字体没有 U+2716/U+2714，会画成方框。状态一律用 `list` 的 `icon` + `tone` 表达。
- **`badge` 只放数字**：`compare` 没有 `tone` 字段，「全过」和「命中 1」会是同一个颜色。所以 badge 写 `1/24` 这种客观值，状态交给 callout 与颜色。
- **命中项一律单列表**：按层顺序排、`trailing` 标层号。四层各套一个分组卡会把一屏撑成两屏。
- **证据截断到 80 字**：完整证据在 Markdown 报告里，卡片只负责让人扫一眼定位到条目。
- **工具卡压在 8 KiB 内**：命中只放 3 条，其余写「另有 N 项，打开面板看全表」。

### 自己看效果

```sh
npm run preview      # 渲染 docs/preview/*.png（真机数据用 node tools/preview.mjs）
```

`tools/preview.mjs` 把视图 JSON 落盘，`tools/render-preview.py` 按同一套字号/配色画成 PNG。它**不是** App 的真实渲染（圆角、阴影、安全区由 App 决定），只用来对齐层级与配色——改样式前后可以直接对比。

## 技能书就是执行手册

`skills/native-check/SKILL.md`（844 行）不是介绍文档，是**检查清单 + 执行协议**：

- 「执行协议」9 条：一次采集逐条判定、三种状态分开报、不许靠名字定罪、每条要指回证据、同一痕迹只算一次、区分「装了」和「在跑」、逐条列完、只读、改完必须复测
- 「按刷机链路分层」：链路六步 → 每步留下什么痕迹 → 对应哪条检查
- 91 项逐条展开：为什么这条能证明刷过 / 怎么查（到 `%%TAG%%`）/ 别误判 / 性质
- 「判读」：`skip` 的三种成因分别怎么说
- 「误报清单」12 条：OEM 模块、整机与分区 fingerprint 不同号、`ro.build.product=NLAL` 与 device `HW-A1B` 不同、`/debug_ramdisk`、`build.host=cn-bj-tx-*`…
- 「处置路线」：按目标选做法（只想不被当刷机 / 清 root / 清残留 / 回未解锁 / 改机属性无法修回 / 验机）
- 附录：刷机链路对照、引导链属性字典、分区与指纹规则、刷机痕迹路径、包名黑名单、端口/进程、内核模块名单

**手册与代码同一份事实源**：`node tools/gen-skill.mjs` 从 `lib/checks.mjs` 生成；`--check` 确认没漂移（加检查项忘了写文档会直接失败）。

## 用法

```sh
node bin/native-check.mjs                  # 91 项全表
node bin/native-check.mjs --brief          # 只列命中
node bin/native-check.mjs --paranoid       # 双采样（最严苛）
node bin/native-check.mjs --checks L1      # 只跑引导链层
node bin/native-check.mjs --checks L1-02,L3-05
node bin/native-check.mjs --list           # 列出 91 项
node bin/native-check.mjs --json           # 机器可读
```

工具 `flash_check` 参数：`serial`、`checks`（`"L2-*"`）、`paranoid`、`brief`。`flash_check_list` 返回清单。

```js
import { scan } from 'dsh-go-native-check/scan'
const r = scan({ checks: 'L1', paranoid: true })
console.log(r.verdict, r.score, r.summary)
```

| 环境变量 | 作用 |
|---|---|
| `DSH_NATIVE_CHECK_SERIAL` | 默认设备序列号 |
| `DSH_NATIVE_CHECK_ADB` | 自定义 adb 可执行文件 |

## 只读，可复核

一次 `adb shell` 跑完 60 个探针，全部读操作：

```
id · getprop（含 ro.boot.* / ro.build.* / partition.*.verified）· /proc/{version,uptime,cpuinfo,meminfo,cmdline,modules,kallsyms,mountinfo,net,self/maps,self/status}
/sys/module · /sys/fs/selinux · mount · init*.rc · 各分区 fingerprint · /dev/block/by-name
su -c id · 8 个 su 落点 · /data/adb 与子目录 · /data/local/tmp 与 *.ko
/cache/recovery · /data/misc/recovery · /sdcard/TWRP · /data/misc/update_engine_log
ss -ltn · ps -A · pm list packages · settings get global · ip addr · wm size · dumpsys battery
```

不写 `/data`、不改属性、不关 SELinux、不卸载任何东西。

## 结构

```
lib/capture.mjs   采集（一次 adb shell，52 个探针，%%TAG%% 分块）
lib/parse.mjs     解析（失败只记「未知」；Permission denied 与 No such file 分开统计）
lib/checks.mjs    检查表（91 项）                        ← 改口径改这里
lib/judge.mjs     判定（探针缺失即 skip、层权重、逐条报告）
lib/scan.js       入口（含双采样比对）
lib/tool.js       flash_check / flash_check_list + 工具卡
lib/view.js       面板视图 + 工具卡（8 KiB 预算）
skills/native-check/SKILL.md   技能书（检查表由 checks.mjs 生成）
tools/gen-skill.mjs            生成器（--check 防漂移）
bin/native-check.mjs           CLI
install.sh                     一键安装
```

## 加一条检查项

1. `lib/checks.mjs` 追加一条（`id / layer / title / severity / why / how / run / pitfall`），`how` 第一段写探针名（如 `MODULES → ...`）——探针缺失时自动 skip。
2. 需要新数据就在 `lib/capture.mjs` 的 `TAGS` 加命令，并在 `lib/parse.mjs` 的 `captureFacts` 补字段。
3. `npm test`、`node tools/gen-skill.mjs`、`node tools/gen-skill.mjs --check`。



## 装好之后，立刻能看到的三处

不需要先跑检测，装完重启引擎就有：

| 位置 | 显示 |
|---|---|
| 输入框上方**状态条** | `刷机环境 · 点我开始检测` → 测过变 `已刷机 100/100 · 命中 5`，点开是结果卡 |
| 每条回复的**脚注** | 每次回复下方一行结论，或入口提示 |
| 输入框上方**胶囊「开始检测」** | 点一下直接扫，约 15 秒，结果以工具卡出现在对话里 |

面板第一次打开是**欢迎卡**（点「开始检测」就直接开扫）：

![欢迎卡](docs/preview/welcome.png)

技能书里也写死了第 0 条纪律：**会话首次触达就先跑一次**，不反问、不先讲口径——用户在对话里提到检测，第一件事就是出卡片。

## 装上就能看到的「关于」卡

不需要先跑检测——装好后在 **全部功能 → 关于极风**（或输入框加号面板里的「关于极风」）点开，就是一张完整的卡片：

![关于卡](docs/preview/about.png)

三张二维码都在卡片里，且每张都能点：

| 位置 | 点击行为 |
|---|---|
| 「复制群号」按钮 | 复制 `1083612300`，toast 提示「群号已复制」 |
| 「打开 Telegram」按钮 | `https://t.me/TELGRAMES`，App 确认后跳浏览器 |
| 「复制赞赏说明」按钮 | 复制赞赏码说明文字 |
| QQ / Telegram 二维码 | 直接扫，或点上面的按钮 |

检测报告末尾的致谢信同样可点：Markdown 里 Telegram 是 `[点我跳转 @TELGRAMES](https://t.me/TELGRAMES)`，QQ 群号给的是加粗数字 + 提示「在 App 里点『关于极风』可一键复制」。

**为什么二维码用缩略图**：视图面板总预算 32 KiB，三张 600px 原图 base64 合计 78 KiB，会被 App 截断。`docs/contact/thumbs/*.jpg` 是 200px/q42 的版本，base64 合计 22.7 KiB，手机上扫得动（对应物理约 400×600）。

## 联系与支持

**极风工作室（Jifeng Studio）**

| 渠道 | 地址 |
|---|---|
| QQ 群 | `1083612300` · 极风的聊天室 |
| Telegram | `@TELGRAMES` |
| 微信 | 赞赏码见下（自愿打赏，不影响任何功能） |

<table>
<tr>
<td align="center"><b>QQ 群</b><br><img src="docs/contact/qq-group.jpg" width="260" alt="QQ 群 1083612300"></td>
<td align="center"><b>Telegram</b><br><img src="docs/contact/telegram.jpg" width="260" alt="@TELGRAMES"></td>
<td align="center"><b>微信赞赏码</b><br><img src="docs/contact/wechat-pay.jpg" width="260" alt="微信赞赏"></td>
</tr>
</table>

问题反馈优先走 QQ 群或 Telegram；提 issue 时附上 `node bin/native-check.mjs --json` 的输出（已包含版本与设备摘要，**请自行删掉型号与序列号**）。

## 版权

© 2026 **极风工作室（Jifeng Studio）** · MIT License

使用本工具生成的检测报告归你所有，可自由分发和二次修改；转载代码请保留版权声明。

## 卸载

```sh
dsh plugin --profile web remove dsh-go-native-check
rm -rf ~/.dsh/dsh-go/plugins/dsh-go-native-check ~/.dsh/skills/native-check
```

## 发布前要改

仓库已发布：<https://github.com/Yangchengen-hub/dsh-go-native-check>。Fork 后要改 `install.sh` 的 `DSH_NATIVE_CHECK_REPO` 与 `package.json` 的 `repository/homepage/bugs`，再 `git tag vX.Y.Z && npm publish`（`private: false`，`files` 已列好）。

MIT.

---

© 2026 极风工作室（Jifeng Studio）· MIT

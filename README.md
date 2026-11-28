# 刷机环境检测 · dsh-go-native-check

> **极风工作室（Jifeng Studio）** 出品 · **开源公益项目** · MIT License
> 状态：**已发布 v0.2.0** · 114 项检查 · [更新日志](CHANGELOG.md)

一句话：**113 项只读检查，判断一台 Android 手机到底解锁没有、刷过没有、改过没有**——逐条给证据和处置，读不到的项如实标成「未判定」，不糊弄。

装在 dsh-go 手机 App 里，装完就能用；也能当命令行工具单独跑。

---

## 目录

- [一、这是什么](#一这是什么)
- [二、名称与术语](#二名称与术语建议先读)
- [三、亮点](#三亮点)
- [四、它查什么：91 项 / 四层](#四它查什么91-项--四层)
- [五、安装](#五安装)
- [六、使用](#六使用)
- [七、怎么读报告](#七怎么读报告)
- [八、注意事项](#八注意事项重要)
- [九、常见问题](#九常见问题)
- [十、更新与卸载](#十更新与卸载)
- [十一、联系与支持](#十一联系与支持)
- [十二、交叉验证与防篡改](#十二交叉验证与防篡改)
- [十三、两类 root 都能抓](#十三两类-root-都能抓)
- [十四、扩展到的新方向](#十四扩展到的新方向)
- [十五、这不是漏洞扫描](#十五这不是漏洞扫描)
- [十六、Key Attestation 吊销校验](#十六key-attestation-吊销校验)
- [十七、收机验机单](#十七收机验机单)
- [十八、开源公益](#十八开源公益)
- [十九、版权](#十九版权)
- [附：文档索引](#附文档索引)
- [附：给开发者](#附给开发者)

---

## 一、这是什么

刷机这件事留下的痕迹是分层的：解锁 bootloader 改的是引导链，刷 ROM 改的是分区，装 root 改的是内核或系统目录，装隐藏模块改的是运行时视图。**每一层的痕迹，能藏的程度完全不同。**

这个工具按这四层去查，一共 91 项：

- **只读**：不写 `/data`、不改系统属性、不关 SELinux、不卸载任何东西、不联网
- **逐条**：每一项都有 ID（`L1-02` 这种）、命令、判据、命中证据、处置建议
- **能复核**：报告里每条命中都能指回原始证据，你可以自己 `adb shell` 再跑一遍

它**不是**「过检测工具」，不会帮你隐藏痕迹。它的价值是**看清现状**——包括看清「哪一项其实读不到，所以无法判定」。

---

## 二、名称与术语（建议先读）

名字有点长，拆开看：

| 名称 | 含义 |
|---|---|
| **dsh-go** | 手机上的那个 App（DeepSeek Harness 的安卓客户端）。插件跑在它里面。 |
| **dsh-go-native-check** | 这个项目的包名/仓库名。`native-check` 是技能名，`dsh-go-` 前缀表示它属于 dsh-go 生态。 |
| **刷机环境检测** | 中文产品名，界面上显示的就是这个。 |
| **flash_check** | 模型可调用的**工具名**（英文，给模型看的）。 |
| **关于极风 / About** | 联系方式卡片的面板名。 |
| **L1 / L2 / L3 / L4** | 四个检测层，见[第四节](#四它查什么91-项--四层)。 |
| **权重 40 / 30 / 20 / 10** | 每层命中后计入的风险分。层内不叠加（原因见[第七节](#七怎么读报告)）。 |
| **pass / fail / skip** | 每项检查的三种结果：通过 / 命中 / **读不到、未判定**。 |
| **skip** | 重点：**不等于干净**。权限读不到就记 skip，绝不当成通过。 |
| **双采样（paranoid）** | 连采两次比对属性，抓「动态伪造」。 |
| **风险分** | 0–100。`0` 原厂 ｜ `<20` 轻微改动 ｜ `<50` 明显改动 ｜ 其余已刷机。 |

---

## 三、亮点

1. **91 项，不是 9 项。** 从引导链属性到 `service list` 的 binder 服务名，逐条落到可执行命令上。
2. **分区指纹分组比对**——只换过 `vendor` 或只换过 `system`，`build.id` 就会和同批分区不同。这是抓「混刷」最有效的一招，纯用户态 root 方案改不了它。
3. **双采样抓动态伪造**。同一台机器连采两次，属性必须一致；不一致只可能是 hook 在改属性或容器重建。
4. **时间链校验。** `ro.build.date` 与 `date.utc` 按时区换算比对（`CST` 既可能是 +8 也可能是 −6，两个候选都试）、内核编译时间与系统构建时间、增量号内嵌日期、分区补丁级别——改时间的工具常只改一处。
5. **机型四向交叉。** `model` / `name` / `device` / `fingerprint.product` 四个来源互比，只比同名维度（OEM 的 product 是系列名、device 是硬件代号，不同名维度不比）。
6. **进程劫持检测。** `service list` 里异常命名的 binder 服务、系统进程 `exe` 是否跑到 `/data`、SystemUI/Settings 的 `codePath` 与签名。
7. **密钥证明伪造检测。** `keybox.xml`、Play Integrity Fix、TrickyStore、KeyAttestation——刷机圈让 attestation「继续通过」的那套东西。
8. **隐藏框架专项。** 「月虹」这类一键隐藏模块的三件套：`zn-` 前缀 init 守护进程、`roro.stellar.*` 包、模块目录，任一命中即报。
9. **skip 语义严格。** 探针没返回数据就判 skip，报告里单列一块「读不到，不计分」。**把读不到当干净是这类报告最贵的错**，这里从结构上堵死。
10. **技能书是执行手册，不是介绍。** 869 行、12 章，AI 按条执行；检查表由代码生成（`gen-skill.mjs --check` 防漂移）。
11. **卡片能看。** 判定大字 + 环形风险分 + 四层小卡 + 命中/未判定分块；三处入口（状态条、回合脚注、胶囊）装完即可见。
12. **只读、不联网、可复核。** 58 个探针一次 `adb shell` 跑完，全部读操作；每条结论都能自己再验一遍。

---

## 四、它查什么：91 项 / 四层

刷机是一条有顺序的链：`开发者选项 → OEM 解锁 → fastboot unlock → 刷 vbmeta/关 verity → 刷 recovery/ROM/GSI → 装 root → 装模块`。每一步都留痕，越靠后越难作假。

| 层 | 项数 | 查什么 | 权重 |
|---|---|---|---|
| **L1 引导链与系统镜像** | 31 | `ro.boot.*` 引导链状态、vbmeta、verity、内核模块（KSU/APatch/隐藏系）、mount 异常、kallsyms、init rc、cmdline、分区指纹一致性、recovery 二进制、build 类型/签名/编译者、构建时间链 | 40 |
| **L2 提权与分区完整性** | 22 | `su` 通道与 8 个落点、`/data/adb` 与框架目录、授权数据库、守护进程、SELinux、各分区是否 rw、老式 root 目录、tmp 落地物与 `.ko`、recovery/TWRP 残留、OTA 痕迹 | 30 |
| **L3 刷机工具与模块** | 34 | zygisk/frida/xposed 进程、注入端口、管理器包、刷机工具包、改机伪装工具、注入 so、模块清单、init 服务、SELinux 上下文、binder 劫持、系统进程/应用、keybox 伪造、系统 CA、月虹框架 | 20 |
| **L4 环境一致性** | 26 | 机型四向交叉、品牌/指纹对应、补丁与构建时间倒挂、增量号日期、分区补丁级别、CPU 与 ABI、基带、传感器、模拟器/云机特征、双采样一致性 | 10 |

完整 91 条在技能书 `skills/native-check/SKILL.md`（每项写明：为什么这条能证明刷过 / 怎么查 / 别误判 / 性质）。

---

## 五、安装

### 前置条件

- Android 手机，装了 **dsh-go** App
- **ADB 通道可用**（App 的「ADB 自动连接」插件连上本机，通常显示 `127.0.0.1:4786`）
- 不需要 root。**但没有 root 时，读 `/data/adb`、`/cache/recovery` 这类目录会判 skip**，见[注意事项](#八注意事项重要)。

### 方式一：一行命令（推荐）

```sh
curl -fsSL https://codeload.github.com/Yangchengen-hub/dsh-go-native-check/tar.gz/refs/heads/main | tar xz
cd dsh-go-native-check-main && sh install.sh
```

不落地直接跑远程脚本：

```sh
sh -c "$(curl -fsSL https://codeload.github.com/Yangchengen-hub/dsh-go-native-check/tar.gz/refs/heads/main | tar xzO --wildcards '*/install.sh')"
```

> 用 `codeload.github.com` 而不是 `raw.githubusercontent.com`：后者在部分网络会被 reset，实测连续三次 `ECONNRESET`。需要镜像时设 `DSH_NATIVE_CHECK_MIRROR=https://ghproxy.net/https://github.com`。

脚本做三件事：把技能落到 `~/.dsh/skills/native-check/`、把插件复制到 `~/.dsh/dsh-go/plugins/dsh-go-native-check/`、`dsh plugin --profile web add` 装进 profile（并核对 `dependencies` 与 `bundles` 两处都写上了才算成功）。

懒人版：下载后在仓库目录跑 `sh install.sh`。

### 方式二：npm（发布后）

```sh
dsh plugin --profile web add dsh-go-native-check
```

### 装完必须做一步

在 dsh-go 的 **「引擎」页重启一次引擎**。不重启的话，工具卡和面板还是旧版本。

---

## 六、使用

### 三处入口（装完即可见，不用先跑检测）

| 位置 | 显示 | 点击 |
|---|---|---|
| 输入框上方**状态条** | `刷机环境 · 点我开始检测`，测过变 `已刷机 100/100 · 命中 5` | 打开结果面板 |
| 每条回复的**脚注** | 每次回复下方一行结论或入口提示 | 不可点（只是提示） |
| 输入框上方**胶囊「开始检测」** | 常驻 | 直接扫（约 15 秒），出工具卡到对话里 |

面板首次打开是**欢迎卡**：

![欢迎卡](docs/preview/welcome.png)

### 对 AI 说话就行

装好后直接说：

- 「这机器刷过没，按最严的口径查一遍」
- 「帮我看看有没有 root / 刷机痕迹」
- 「能当测试机用吗」

模型会调 `flash_check` 工具，把结果卡片给出来。技能书里第 0 条纪律是：**会话首次触达就先跑一次**，不反问、不先讲口径。

### 工具参数

| 参数 | 作用 |
|---|---|
| `serial` | 多台设备时指定，如 `127.0.0.1:4786` |
| `checks` | 只跑部分项：`"L1"`、`"L1-02,L3-05"`、`"L2-*"` |
| `paranoid` | 双采样（耗时翻倍，最严苛） |
| `brief` | 只回命中摘要 |

### 命令行（不装插件也能用）

```sh
node bin/native-check.mjs                  # 91 项全表
node bin/native-check.mjs --brief          # 只列命中
node bin/native-check.mjs --paranoid       # 双采样
node bin/native-check.mjs --checks L1      # 只跑引导链层
node bin/native-check.mjs --list           # 列出 91 项清单
node bin/native-check.mjs --json           # 机器可读
```

退出码：`0` = 原厂/低风险，`2` = 中高风险，`1` = 采集失败。适合塞进脚本或 CI。

环境变量：

| 变量 | 作用 |
|---|---|
| `DSH_NATIVE_CHECK_SERIAL` | 默认设备序列号 |
| `DSH_NATIVE_CHECK_ADB` | 自定义 adb 可执行文件 |
| `DSH_NATIVE_CHECK_MIRROR` | 安装时的 GitHub 镜像 |

---

## 七、怎么读报告

### 三种状态

| 状态 | 含义 | 报告里怎么写 |
|---|---|---|
| **pass** | 查了，值正常 | ✔ + 关键值（如 `verifiedbootstate=green`） |
| **fail** | 查了，有痕迹 | ✖ + 证据 + 处置 |
| **skip** | 读不到，无法判定 | – + 为什么读不到 |

**skip 分三种成因，说法完全不同**：

| 成因 | 例子 | 正确说法 |
|---|---|---|
| 系统加固，本来不给读 | `/proc/kallsyms` 空、`/proc/cmdline` 拒绝 | 「读不到，属正常加固」 |
| 权限隔离，说明环境正常 | `/data/adb` Permission denied | 「隔离正常」——好信号 |
| 该有却没有 | 传感器与 hal 皆空、分区指纹解析不出 | 「无法判定」 |

### 评分

每层只要有 ≥1 条命中就计满该层权重，**同层不叠加**。

`0` → **原厂** ｜ `<20` → 轻微改动 ｜ `<50` → 明显改动 ｜ 其余 **已刷机**

为什么不叠加：L1 里「`kernelsu` 模块」和「`flash.locked=0`」任意一条都足以说明这台机器不是原厂，按条数累加会把风险判断变成积分游戏。

### 一个真实例子

```text
已刷机 100/100 · 91 项（命中 5 · 通过 73 · 未判定 13）
L1-02  /proc/modules 含 kernelsu
L2-11  /data/local/tmp 下 10 个 .ko
L3-05  com.example.rootmgr 已安装
L3-21  月虹 / zn- 系隐藏框架
L4-02  开发者选项
```

**这份结果的价值在于分层**：`verifiedbootstate=green`、`flash.locked=1`、`verity=enforcing`、`su` 二进制也不存在——只看这几项会得出「原厂」的错误结论。但内核里躺着 `kernelsu`：KSU 系走内核 hook，本来就不落 `su` 文件、也不改引导链状态。这就是 L1 权重 40 的原因。

---

## 八、注意事项（重要）

### 1. 它是只读的，不替你改
不卸模块、不关 SELinux、不删 `/data/adb`。处置建议是写给**你**去做的。要动手的部分请自行确认后果。

### 2. 覆盖面取决于 ADB 权限
没 root 时，以下项会判 **skip**（不是 pass）：`/data/adb` 及其子目录、`/cache/recovery`、`/data/misc/recovery`、OTA 目录、`/proc/kallsyms`、`/proc/cmdline`、系统进程 `exe`。想判定这些，需要 root 侧复核——报告里每条的「怎么查」都写了命令。

### 3. skip ≠ 干净
如果 L1/L2 全是 skip，**不能说「未发现刷机痕迹」**。工具本身从结构上避免了这种误读：探针没返回数据就强制 skip。

### 4. 已知误报与例外（判之前先排除）
| 现象 | 为什么不是命中 |
|---|---|
| `mtk_*`、`honor_*`、`hw_*`、`ccci_*`、`mali_*`、`gz_*`、`rootscan` 模块 | OEM 组件 |
| `persist.sys.root.status=0` | 厂商状态位，`0` = 没有 root |
| 整机 fingerprint 与分区 fingerprint 不同号 | OEM 常态：整机是定制号，分区是 AOSP 构建号 |
| `odm`、`bootimage`、`*_dlkm` 指纹与 system 不同 | 这些分区厂商单独出包 |
| `ro.build.product=A1B` 与 `ro.product.device=HW-A1B` 不同 | 前者产品名短写，后者硬件代号 |
| `/debug_ramdisk` 存在 | Android 10+ 正常 tmpfs 挂载点 |
| `tunl0`、`gretap0`、`erspan0` | 内核自带隧道占位接口（DOWN） |
| `build.host=cn-bj-tx-*`、`build.user=test` | 厂商 OTA 流水线（腾讯云/阿里云构建机） |

完整 12 条在技能书第 6 章。

### 5. 时间与时区
`ro.build.date` 带时区缩写（`CST` 既可能是中国 +8，也可能是美中部 −6），工具两个候选都试，命中任一即算一致，容差 ±2 小时。所以「时间不一致」这类命中，先看证据里的换算结果，再决定要不要深挖。

### 6. 报告含设备信息，外发前自己删
报告里有设备型号、构建号、已装包名、`/data` 下的路径。发到群里或提 issue 之前，**请删掉型号与序列号**。

### 7. 不是「过检测」工具
它不会让一台改过的机器看起来是原厂。反过来说：**任何声称能「过检测」的隐藏方案，都有被下一次扫描翻出来的位置**——本工具就是按这些位置设计的。

### 8. 免解锁 root 的「可否认性」
用漏洞拿 root、`insmod` 内核模块、不解 BL 的方案（社区常见），特点是**重启即消失**：模块不写分区，loader 不自启。所以「重启后再扫全绿」不等于没 root 过——持久证据在 `/data/local/tmp` 的 loader 与 `.ko`（L2-10 / L2-11 就是查这个）。

### 9. 只在你有权限的设备上用
自己的机器随便测；别人的机器，先拿到同意。

---

## 九、常见问题

**Q：为什么同样是 Honor，别人扫出来是原厂，我这台是已刷机？**
A：看命中的是哪一层。如果只有 L1-02（内核模块）+ L2-11（tmp 里的 `.ko`），那是内核态 root 的痕迹，和机型无关。

**Q：为什么 `su` 不存在，还是判定已刷机？**
A：KernelSU 系走内核 hook，用户态不落 `su` 二进制、不起守护进程。`su -c id` 失败不代表没 root——L1 看的是 `/proc/modules`。

**Q：为什么 `/data/adb` 显示 skip？**
A：没 root 读不到。这是**权限限制**，不是「没有问题」。要判定得用 root 侧命令复核。

**Q：双采样有什么用？**
A：静态伪造改不掉「两次采样一致」这个约束。两次不一致，几乎只可能是 hook 在动态改属性，或容器重建。

**Q：能只查某一层吗？**
A：能。`--checks L1` 或工具参数 `checks: "L1"`；单项用 `L1-02,L3-05`。

**Q：会不会读写我的手机？**
A：不会。58 个探针全是读命令（`cat`、`getprop`、`ls`、`ps`、`dumpsys`、`settings get`），不写 `/data`、不改属性、不联网。

**Q：装完看不到状态条/胶囊？**
A：先在「引擎」页重启一次引擎；再确认当前主机是本机（`/etc/dsh-app/runtime.json` 存在才有原生界面能力）。

---

## 十、更新与卸载

**更新**：仓库目录 `git pull` 后重跑 `sh install.sh`，然后重启引擎。
**卸载**：

```sh
dsh plugin --profile web remove dsh-go-native-check
rm -rf ~/.dsh/dsh-go/plugins/dsh-go-native-check ~/.dsh/skills/native-check
```

---

## 十一、联系与支持

**极风工作室（Jifeng Studio）**

| 渠道 | 地址 |
|---|---|
| QQ 群 | `1083612300` · 极风的聊天室 |
| Telegram | `@TELGRAMES` |
| 微信 | 赞赏码见下（**自愿打赏，不影响任何功能**） |

<table>
<tr>
<td align="center"><b>QQ 群</b><br><img src="docs/contact/qq-group.jpg" width="240" alt="QQ 群 1083612300"></td>
<td align="center"><b>Telegram</b><br><img src="docs/contact/telegram.jpg" width="240" alt="@TELGRAMES"></td>
<td align="center"><b>微信赞赏码</b><br><img src="docs/contact/wechat-pay.jpg" width="240" alt="微信赞赏"></td>
</tr>
</table>

提问题时请附 `node bin/native-check.mjs --json` 的输出（**请先删掉型号与序列号**）。

---

## 十二、交叉验证与防篡改

单项检查最容易被针对性伪装：改属性的工具只改属性，改 mount 的工具只改 mount。所以每一项结论都尽量用**两个独立来源**再确认一次。

### 六条交叉规则

| 规则 | 事实 | 两个来源 | 冲突意味着什么 |
|---|---|---|---|
| **X1** | 内核模块是否存在 | `/proc/modules` ↔ `/sys/module` | 只有一边有 = 有人清了 sysfs（隐藏模块标准手法） |
| **X2** | 属性服务是否被改 | `getprop` ↔ `/product/etc/build.prop` | 运行时属性与磁盘真值不一致 = 属性被运行时覆盖 |
| **X3** | 系统应用被隐藏 | `pm list packages -s` ↔ `/system/priv-app` 目录 | 包数明显少于目录数 = 有包被隐藏 |
| **X4** | 系统时钟被改 | `/proc/stat` btime + `/proc/uptime` ↔ `date` | 恒等式破了 = 时钟被动过 |
| **X5** | root 通道状态 | `su -c id` ↔ 模块 / su 落点 / 管理器 | 模块在但 su 不可用 = 通道被隐藏或未授权 |
| **X6** | 注入框架活性 | 进程 ↔ 模块目录 ↔ 注入端口 | 只有一源可见 = 另外两源被隐藏 |

报告里会单列一张「交叉验证」表，并给出可信度：`一致` / `可疑`（1 条冲突）/ `疑似篡改`（≥2 条冲突）。

**冲突比单项命中更硬**——它证明「有人动过手」，而不只是「这里有个东西」。另外：交叉验证有 2 条以上冲突时，判定会被强制拉到 `已刷机`，不会被单项分数洗白。

### 报告防篡改

每份报告末尾有一行摘要：

```html
<!-- dsh-go-native-check digest=sha256:2c95… body=sha256:bd64… schema=1 -->
```

- `digest` 是**结构化结论**的摘要（判定、分数、每条状态与证据、交叉结论）
- `body` 是这段 Markdown 正文的摘要

报告转手后校验：

```sh
node bin/native-check.mjs --verify report.md
# ✔ 未被修改（schema=1）
# ✖ 正文与摘要不符——报告在发出后被修改过
```

### 代码自检

```sh
node bin/native-check.mjs --manifest   # 生成 integrity.json（13 个文件的 sha256）
node bin/native-check.mjs --selftest   # 校验本机代码与清单是否一致
```

`--selftest` 会列出被改动、被删除、清单外新增的文件。它不是数字签名（没有私钥，挡不住有意的重写再算一遍摘要），**它挡的是无痕改动**：改一个数字就留下摘要不一致的痕迹。

---

## 十三、两类 root 都能抓

刷机圈有两类 root，痕迹完全不同——**只查一类必然漏另一类**：

| 类型 | 特征 | 典型方案 | 重启后 |
|---|---|---|---|
| **永久 root** | `/data/adb` 有模块、管理器常驻、守护进程、su 落盘、内核模块常驻 | Magisk、KernelSU、APatch 正常安装 | 仍在 |
| **临时 root** | su 在易失位置（`/dev/su`、`/data/local/tmp/pc<pid>-su`）、tmp 里有 cred/exploit/payload、tmpfs 覆盖 `/system`、root 非系统进程、被 ptrace、su socket、tmp 近期写入 | CVE 提权、bootrom 漏洞、免解锁 insmod | **消失** |

报告里会直接给结论：

```
root 形态：临时 + 永久 root（临时证据 L1-29/L2-11/L2-17/L2-18 · 永久证据 L3-05）
```

这就是本机实测的输出：临时证据是 tmp 里的模块模板、`.ko`、`pc98260-su`、提权工具；永久证据是 `com.sukisu.nova` 管理器。

### 不止「临时/永久」，还给方案名与置信度

「已刷机」不足以下判断。报告会指出**具体是哪一族、有几条证据、置信度多少**：

```
root 判读：临时 + 永久 root → SukiSU / KSU 衍生（强） · 临时提权（exploit）（确证） · 辅助：隐藏框架（月虹类）

| 方案 | 类型 | 置信度 | 证据（维度: 命中值） |
| SukiSU / KSU 衍生 | 永久 | 强证据 | 管理器包: com.sukisu.nova |
| 临时提权（exploit） | 临时 | 确证 | 易失 su: /data/local/tmp/magic/pc98260-su；tmp .ko: kernelsu-honor.ko |
| 隐藏框架（月虹类） | 辅助 | 确证 | 进程: stellar_server；包名: roro.stellar.manager |
```

| 置信度 | 判据 |
|---|---|
| **确证** | 同一族有 ≥2 个**不同维度**的证据（模块 + 管理器包；`/data/adb` + 守护进程） |
| **强** | 1 条直接证据，族特征明确但孤证 |
| **弱** | 只有间接线索 |

两条纪律：**认不出就报 unknown，不硬塞给某个族**；**只有隐藏框架时不能说「有 root」**（隐藏框架可以独立存在）。

**临时 root 专项的 8 项**：

| ID | 查什么 |
|---|---|
| L1-29 | 内核模块模板文件（`ksu-template`、`susfs_guard`、`ko_patch`）——免解锁方案独有 |
| L2-11 | `/data/local/tmp` 下的 `.ko` |
| L2-17 | 隐蔽位置的 su（`/dev/su`、`/data/local/tmp/pc<pid>-su` 等 10 处） |
| L2-18 | tmp 下的提权工具（+x + ELF 魔数 + 文件名特征） |
| L2-19 | tmp 目录 24 小时内的可疑新文件 |
| L2-20 | tmpfs 覆盖 `/system`、`/vendor`（临时改机） |
| L2-21 | root 身份的非系统进程（排除 init/vold/zygote 等白名单） |
| L2-22 | 进程被 ptrace 附加 |
| L3-29 | su 通信 socket |

**最重要的一句提醒**：临时 root 重启后会全绿。所以「重启后扫一遍没东西」**不能**推翻之前命中过的 L1-29 / L2-17 / L2-18——那些落地物留在 `/data/local/tmp`，是持久的。

---

## 十四、扩展到的新方向

传统检测点（su、模块、包名、端口、属性）之外，这几层是「不依赖 root 痕迹」的独立证据：

| ID | 新方向 | 为什么它能说明问题 |
|---|---|---|
| **L1-30** | 安全内核参数（`perf_event_paranoid`、`randomize_va_space`、`kptr_restrict`、`dmesg_restrict`） | Android 默认 `perf_event_paranoid=3`；被改成 **-1** 等于允许任何进程采样内核事件——注入与侧信道的前置条件，跟 root 无关 |
| **L1-31** | `kpatch` / `kernel` 分区是否有内容 | 出厂通常为空；有数据说明往里写过内核补丁，且重启不消失 |
| **L3-32** | 内存映射异常（`(deleted)` 映射、`rwx` 匿名段） | 内存马的两个特征：so 删了但映射还在、出现可写可执行的裸代码 |
| **L3-33** | `/vendor/lib64/hw` 里的 HAL 命名 | 把自造 .so 冒充 HAL，是绕过 zygisk 注入系统服务的另一条路 |
| **L4-26** | 分区表里的自建分区名 | 刷机工具可能建 `su`/`root`/`magisk` 分区放载荷，比文件痕迹更底层 |

本机实测 `L1-30` 直接命中：

```
✖ L1-30 安全内核参数被放宽
  证据：perf_event_paranoid=-1（允许任何进程采样内核事件）
```

而 `L1-31`、`L3-32`、`L3-33`、`L4-26` 全过——这四项覆盖的是**另一类手法**，本机没用，所以干净。

---

## 十五、这不是漏洞扫描

报告的语气是**确认**，不是**告警**。区别很重要：

| ❌ 不是这样 | ✅ 是这样 |
|---|---|
| 「发现高危漏洞 3 个」 | 「确认存在 3 项：内核模块模板、tmp 里的 `.ko`、管理器包」 |
| 「风险评分 100 分（危险）」 | 「风险分 100/100 表示**偏离原厂的程度**，不是安全等级」 |
| 「你被入侵了」 | 「这台设备上确实有这些文件/进程/属性，都能按证据自己复核」 |

**为什么不做漏洞定级**：这套工具查的是「状态」，不是「可被利用的缺陷」。装了 KernelSU 不等于有漏洞，它只是「这台机器不是原厂状态」。把状态说成漏洞，会让处置方向跑偏——用户该做的是决定「要不要留着」，而不是去打补丁。

每条确认项都带四列，保证「对症」：

```
| # | 确认存在 | 在哪里（证据） | 它是什么 | 对症处置 |
| 1 | L2-17 隐蔽位置的 su | /data/local/tmp/magic/pc98260-su | 临时 root 不把 su 放进 /system，而是塞在易失位置 | rm -f /data/local/tmp/*-su（需 root），重启后确认不再出现 |
```

- **在哪里**：能自己复核的路径/包名/属性值
- **它是什么**：一句话说明这东西的作用（为什么会被检出）
- **对症处置**：具体命令或操作步骤，不是「建议处理」

21 个高频项有专门写的处置（`lib/checks.mjs` 的 `fix` 字段），其余用层级模板。

---

## 十六、Key Attestation 吊销校验

刷机圈会塞一份泄漏的 `keybox.xml`，让 Google 的硬件密钥证明继续「通过」。那些 keybox 里的证书，大多已被 Google 吊销——本工具能比对。

```sh
node bin/native-check.mjs --attest                  # 联网拉吊销清单（写入缓存）
node bin/native-check.mjs --attest-file status.json # 离线导入清单
node bin/native-check.mjs                           # 之后 L3-34 会用缓存比对 keybox 证书
```

**为什么默认离线**：`android.googleapis.com` 在部分网络不可达（本机实测 `CONNECT_TIMEOUT`）。所以：

| 情况 | 行为 |
|---|---|
| 有缓存清单 | 解析 keybox 证书 → 比对序列号 → 被吊销则确认 |
| 没有清单 | **判 skip**（「已解析 N 张证书，但没有吊销清单」），**绝不判通过** |
| 网络不可达 | `--attest` 明确报错并给出离线用法，不假装成功 |

镜像：`DSH_ATTEST_URL=https://你的镜像/status.json`。

**校验链路**（端到端验证过）：`keybox.xml` → base64 DER → X509 → 序列号 → 比对 `entries`（兼容带冒号与不带冒号两种写法）→ `REVOKED` / `SUSPENDED` / 未命中。

---

## 十七、收机验机单

二手收机、送测、保修争议，需要一份「某年某月某日这台机器是这个状态」的凭证：

```sh
node bin/native-check.mjs --intake            # 写到 /sdcard/Download/DSH-Go/验机单-<时间>.md
node bin/native-check.mjs --intake ./out      # 指定目录
```

面板里也有「导出验机单」按钮（跑过检测之后出现）。

验机单和普通报告的区别：

| 普通报告 | 验机单 |
|---|---|
| 114 项逐条铺开 | 只留结论与证据（验机看结论） |
| 面向自己排障 | 面向交付：带设备标识、时间戳、报告摘要 |
| 无签字栏 | 有「检测人 / 复核人 / 备注」三栏待填 |

拿到验机单的人可以：在同型设备上重跑比对结论；或用 `--verify` 确认「正文没被改过」。

---

## 十八、开源公益

这个项目是**开源公益项目**，不是商业产品。具体说清楚，避免误会：

| 承诺 | 说明 |
|---|---|
| **永久免费** | 97 项检查全部开放。没有付费版、没有功能阉割、没有次数限制、没有「高级版解锁更多层」这种东西。 |
| **不收集任何数据** | 不联网、不上报、无遥测、无账号、无激活。检测结果只留在你自己的机器上。 |
| **不需要关注或加群** | QQ 群和 Telegram 只是交流渠道。不加群、不关注，全部功能照常可用。 |
| **赞赏纯自愿** | 赞赏码是打赏，不是付费墙：不打赏不影响任何功能，也不解锁任何东西。 |
| **代码可审计** | MIT 开源，全部逻辑（58 个探针、91 条判据）都在 `lib/` 里，可逐行核对、可 fork、可二次开发。 |
| **报告归你** | 你跑出来的检测报告归你所有，随便分发、随便改。 |

**一点必要的说明**：MIT 许可证允许任何人自由使用本项目，**包括商业用途**——这是许可证给的自由，我们不能也不会限制。上面这些是**极风工作室自己的立场**：原版永久免费、不设付费功能。如果哪天你看到有人把这份代码包装成收费服务，那不是我们做的。

---

## 十九、版权

© 2026 **极风工作室（Jifeng Studio）** · MIT License

- 你用它生成的检测报告归你所有，可自由分发、二次修改
- 转载或二次开发代码请保留版权声明与出处
- 「刷机环境检测」「极风工作室」名称与卡片设计归极风工作室
- 本项目为开源公益项目：原版永久免费、不收集数据、不设付费功能

---

## 附：文档索引

| 文档 | 内容 |
|---|---|
| [检测覆盖对照表](docs/COVERAGE.md) | 114 项覆盖了哪些、本机哪些读不到、哪些明确不做——**回答「有没有漏」** |
| [更新日志](CHANGELOG.md) | 每个版本改了什么、修了哪些误报（含误判原因） |
| [安全与边界](SECURITY.md) | 报告摘要能挡什么/挡不住什么、数据流向、责任边界 |
| [参与开发](CONTRIBUTING.md) | 怎么加检查项、六条规矩、测试与校验命令 |
| [技能书](skills/native-check/SKILL.md) | 958 行：执行协议 + 114 项逐条 + 判读 + 误报清单 + 附录 |

## 附：给开发者

### 结构

```
lib/capture.mjs   采集（一次 adb shell，58 个探针，%%TAG%% 分块）
lib/parse.mjs     解析（失败只记「未知」；Permission denied 与 No such file 分开统计）
lib/checks.mjs    检查表（91 项）                        ← 改口径改这里
lib/judge.mjs     判定（探针缺失即 skip、层权重、逐条报告）
lib/view.js       卡片（工具卡 / 面板 / 欢迎卡，v2 样式）
lib/about.mjs     品牌、联系方式、关于卡（单一来源）
lib/tool.js       flash_check / flash_check_list
lib/scan.js       入口（含双采样比对）
skills/native-check/SKILL.md   技能书（检查表由 checks.mjs 生成）
tools/gen-skill.mjs            生成器（--check 防漂移）
tools/preview.mjs + render-preview.py   卡片预览渲染
bin/native-check.mjs           CLI
install.sh                     一键安装
```

### 加一条检查项

1. `lib/checks.mjs` 追加一条（`id / layer / title / severity / why / how / run / pitfall`），`how` 第一段写探针名（如 `MODULES → ...`）——探针缺失时会自动判 skip。
2. 需要新数据就在 `lib/capture.mjs` 的 `TAGS` 加命令，并在 `lib/parse.mjs` 的 `captureFacts` 补字段。
3. `npm test` → `node tools/gen-skill.mjs` → `node tools/gen-skill.mjs --check`。

### 校验与预览

```sh
npm test                                   # 12 个测试
node /path/to/dsh-go-plugin/kit/bin/check.mjs . --load --budget panel
npm run preview                            # 渲染 docs/preview/*.png
```

### 待办（WIP）

- [ ] `--attest`：联网校验 Google attestation 吊销列表
- [ ] 收机验机模式：一次性快照 + 可导出报告
- [ ] 真机确认新卡片渲染（当前引擎可能仍加载旧模块）
- [ ] npm 发布（`private: false` 已备好）

---

© 2026 极风工作室（Jifeng Studio）· MIT

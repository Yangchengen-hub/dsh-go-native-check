# 参与开发

## 加一条检查项

1. 在 `lib/checks.mjs` 里追加：

```js
{
  id: 'L2-24',            // 层-序号，全表唯一
  layer: L2,              // L1/L2/L3/L4
  title: '简短名称',       // ≤ 20 字，报告和卡片都会用到
  severity: 'high',       // critical/high/medium/low
  why: '这条能说明什么（讲机制，不背结论）',
  how: '探针名 → 读什么（第一个词必须是大写探针名）',  // 探针缺失时自动判 skip
  pitfall: '什么情况下会误报',                        // 可选但强烈建议
  fix: '对症处置：具体命令或路径',                    // 可选，没有就用层级模板
  run(f) {
    return pass('证据') | fail('证据') | skip('为什么读不到')
  },
}
```

2. 需要新数据 → `lib/capture.mjs` 的 `TAGS` 加一条命令（只读！），`lib/parse.mjs` 的 `captureFacts` 补字段。
3. 跑 `npm test` → `node tools/gen-skill.mjs` → `node tools/gen-skill.mjs --check`。

## 规矩

| 规矩 | 原因 |
|---|---|
| **只读** | 不写设备、不改属性、不卸载 |
| **读不到 = skip** | 绝不把「读不到」当成「干净」；探针缺失时自动 skip |
| **一条痕迹只算一次** | 同一现象归一条检查项，不重复计分 |
| **误报优先修** | 每条 `pitfall` 都来自真机踩坑；新增项先想清楚谁会被误伤 |
| **命令要能在无 root 下跑** | 读不到的用 `skip`，不要写只有 root 才能跑的命令 |
| **不加网络请求** | 除了 `--attest`（显式触发、只访问公开吊销清单） |

## 测试

```sh
npm test          # 22 个测试：检查表完整性、判定、交叉规则、摘要、attest、验机单
```

新增检查项时至少补一个用例：命中 / 不命中 / 读不到 三种情况。

## 校验与预览

```sh
node /path/to/dsh-go-plugin/kit/bin/check.mjs . --load --budget panel   # 插件清单与视图
npm run preview                                                         # 渲染卡片 PNG
node bin/native-check.mjs --manifest && node bin/native-check.mjs --selftest
```

## 提交信息

```
feat: 加了什么（项数变化）
fix: 修了什么误报 / 什么 bug
docs: 文档
```

修误报时在 body 里写清「原来怎么误判、为什么」。这类信息比代码本身有用。

#!/usr/bin/env node
/**
 * 卡片预览：用一次真实扫描（或内置样例）渲染两套视图，写到 docs/preview/*.json。
 *
 * 为什么要有：卡片是纯 JSON，肉眼看不到。写完样式先在这里渲染一份，
 * 能直接 grep 到字号/颜色/层级有没有写错，也能在仓库里留个对照。
 *
 *   node tools/preview.mjs            # 真机扫描后渲染
 *   node tools/preview.mjs --sample   # 不连设备，用内置样例
 *   node tools/preview.mjs --json     # 打印到 stdout
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { toPanelView, toToolCard } from '../lib/view.js'
import { aboutView, contactThumbs } from '../lib/about.mjs'

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const OUT = path.join(ROOT, 'docs', 'preview')

/** 样例报告：用于离线预览与文档对比。 */
const SAMPLE = {
  verdict: 'HIGH',
  score: 100,
  layers: [
    { id: 'L1', name: '引导链与系统镜像', short: '引导链', weight: 40, total: 24, fail: 1, skip: 4, hit: true,
      items: [{ id: 'L1-02', layer: 'L1', title: 'KernelSU 内核模块', severity: 'critical', state: 'fail', evidence: '/proc/modules 含 kernelsu' }] },
    { id: 'L2', name: '提权与分区完整性', short: '提权分区', weight: 30, total: 16, fail: 1, skip: 4, hit: true,
      items: [{ id: 'L2-11', layer: 'L2', title: '/data/local/tmp 的内核模块', severity: 'critical', state: 'fail', evidence: '/data/local/tmp/loader/mod-XXXX.ko 等 10 个' }] },
    { id: 'L3', name: '刷机工具与模块', short: '刷机工具', weight: 20, total: 20, fail: 1, skip: 2, hit: true,
      items: [{ id: 'L3-05', layer: 'L3', title: 'root 管理器已安装', severity: 'critical', state: 'fail', evidence: 'com.example.rootmgr' }] },
    { id: 'L4', name: '环境一致性', short: '环境一致', weight: 10, total: 20, fail: 1, skip: 1, hit: true,
      items: [{ id: 'L4-02', layer: 'L4', title: '开发者选项', severity: 'low', state: 'fail', evidence: 'development_settings_enabled=1' }] },
  ],
  items: [],
  summary: { pass: 65, fail: 4, skip: 11, total: 80 },
  facts: {
    device: '示例设备 A1B-200',
    android: '15 (SDK 35)',
    patch: '2026-08-01',
    build: 'A1B-200Builder 9.0.0.236',
    boot: { vbmetaState: 'green', flashLocked: '1', verityMode: 'enforcing', selinux: 'Enforcing' },
    counts: { modules: 518, packages: 43, processes: 772, ports: 6 },
    listen: [3080, 5037, 9230, 33579, 43379, 4786],
    missingProbes: [],
  },
  meta: { serial: '127.0.0.1:4786', ms: 6288, paranoid: true, at: new Date().toISOString() },
}
SAMPLE.items = SAMPLE.layers.flatMap((l) => l.items)

/** 原厂样例：展示干净状态的绿系配色与「全过」排版。 */
const SAMPLE_CLEAN = {
  ...SAMPLE,
  verdict: 'PASS',
  score: 0,
  layers: SAMPLE.layers.map((l) => ({ ...l, fail: 0, skip: 2, hit: false, items: [] })),
  items: [],
  summary: { pass: 72, fail: 0, skip: 8, total: 80 },
  meta: { ...SAMPLE.meta, ms: 6120 },
}

const argv = process.argv.slice(2)
const sample = argv.includes('--sample')
const toStdout = argv.includes('--json')

let report = SAMPLE
let ms = SAMPLE.meta.ms
if (!sample) {
  const { scan } = await import('../lib/scan.js')
  process.stderr.write('采集真机数据 …（约 6 秒）\n')
  report = scan({ paranoid: false })
  ms = report.meta.ms
}

const cache = {
  at: Date.now(),
  report,
  error: '',
  ago: '刚刚',
  count: report.summary.total,
}

const panel = toPanelView(cache, { locale: 'zh' })
const panelEn = toPanelView(cache, { locale: 'en' })
const card = toToolCard(report)
const cleanCache = { at: Date.now(), report: SAMPLE_CLEAN, error: '', ago: '刚刚', count: 80 }
const panelPass = toPanelView(cleanCache, { locale: 'zh' })
const cardPass = toToolCard(SAMPLE_CLEAN)

const welcome = toPanelView({ at: 0, report: null, error: '', ago: '', count: 91 }, { locale: 'zh' })
const about = aboutView('zh', contactThumbs())
const aboutEn = aboutView('en', contactThumbs())

const payload = { meta: { ms, paranoid: Boolean(report.meta?.paranoid), at: new Date().toISOString() }, panel, panelEn, toolCard: card, panelPass, toolCardPass: cardPass }

if (toStdout) {
  process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`)
} else {
  fs.mkdirSync(OUT, { recursive: true })
  fs.writeFileSync(path.join(OUT, 'panel.zh.json'), `${JSON.stringify(panel, null, 2)}\n`)
  fs.writeFileSync(path.join(OUT, 'panel.en.json'), `${JSON.stringify(panelEn, null, 2)}\n`)
  fs.writeFileSync(path.join(OUT, 'tool-card.json'), `${JSON.stringify(card, null, 2)}\n`)
  fs.writeFileSync(path.join(OUT, 'panel-pass.json'), `${JSON.stringify(panelPass, null, 2)}\n`)
  fs.writeFileSync(path.join(OUT, 'about.json'), `${JSON.stringify(about, null, 2)}\n`)
  fs.writeFileSync(path.join(OUT, 'welcome.json'), `${JSON.stringify(welcome, null, 2)}\n`)
  fs.writeFileSync(path.join(OUT, 'tool-card-pass.json'), `${JSON.stringify(cardPass, null, 2)}\n`)
  const bytes = (v) => Buffer.byteLength(JSON.stringify(v), 'utf8')
  process.stdout.write(
    [
      `✔ 预览已写入 ${path.relative(ROOT, OUT)}/`,
      `  panel.zh.json   ${bytes(panel)} 字节 / 32 KiB 预算`,
      `  panel.en.json   ${bytes(panelEn)} 字节`,
      `  tool-card.json  ${bytes(card)} 字节 / 8 KiB 预算`,
      `  panel-pass.json ${bytes(panelPass)} 字节（原厂态）`,
      `  about.json      ${bytes(about)} 字节 / 32 KiB（关于卡）`,
      `  面板组件数 ${JSON.stringify(panel).split('"type"').length - 1} · 工具卡 ${JSON.stringify(card).split('"type"').length - 1}`,
    ].join('\n') + '\n',
  )
}

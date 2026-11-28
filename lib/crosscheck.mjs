/**
 * 交叉验证：同一事实必须有两个独立来源。
 *
 * 为什么需要它：
 *   单项检查最容易被针对性伪装——改属性的工具只改属性，改 mount 的工具只改 mount。
 *   但只要同一事实的**第二个来源**没被一起改，两者就对不上，冲突本身就是证据，
 *   而且比任何单项命中都更硬：它证明「有人动过手」，而不只是「这里有个东西」。
 *
 * 三种结论：
 *   agree     两个来源一致（都干净，或都指向同一结论）
 *   conflict  两个来源矛盾 —— 这是最重的信号，通常意味着有针对性的隐藏
 *   skip      至少一个来源读不到（记 skip，不当成 agree）
 *
 * 每条规则返回 { id, fact, state, sources: [{name, value, state}], evidence }
 */

const pass = (evidence) => ({ state: 'agree', evidence })
const bad = (evidence) => ({ state: 'conflict', evidence })
const skip = (evidence) => ({ state: 'skip', evidence })

const src = (name, value, state = 'ok') => ({ name, value, state })

export const RULES = [
  {
    id: 'X1',
    fact: '内核模块是否存在',
    // /proc/modules 是模块链表；/sys/module 是模块的 sysfs 节点。正常 insmod 两者都有。
    // 只有 /proc/modules 有、/sys/module 没有 → 有人清了 sysfs（SUSFS/隐藏模块的典型手法）。
    run(f) {
      const inProc = f.modules.some((m) => /^(kernelsu|ksu|apatch|kpatch|kpm)/i.test(m))
      const inSys = (f.moddirs || []).some((m) => /^(kernelsu|ksu|apatch|kpatch|kpm)/i.test(m))
      const extraSys = (f.modalias?.dirs || []).length > 0
      const sources = [
        src('/proc/modules', inProc ? '有 root 框架模块' : f.modules.length ? `${f.modules.length} 个模块，无框架` : '空'),
        src('/sys/module', inSys ? '有同名目录' : '无同名目录'),
      ]
      if (!f.modules.length && !(f.moddirs || []).length) return skip('两个来源都读不到')
      if (inProc && !inSys && !extraSys) {
        return bad('两个来源矛盾：/proc/modules 里有 root 框架模块，/sys/module 却没有对应目录——sysfs 被清理过，是隐藏模块的典型手法')
      }
      if (inProc && inSys) return bad(`两个来源一致指向已加载：/proc/modules 与 /sys/module 都有`)
      if (!inProc && inSys) return bad('/sys/module 有目录但 /proc/modules 没有——模块表被过滤')
      return pass('两个来源一致：都没有 root 框架模块')
    },
  },
  {
    id: 'X2',
    fact: '属性服务 ↔ 磁盘属性文件',
    // getprop 读属性服务；/product/etc/build.prop 是磁盘真值。
    // 注意：/system/build.prop 在多数机型是 -rw------- root，读不到；
    // 能读的是 /product/etc/build.prop，里面是 ro.product.build.* / ro.product.product.*。
    // 改机工具改属性服务时，磁盘文件不会跟着变，同名键一比就露。
    run(f) {
      const pairs = Object.entries(f.pprop || {})
        .filter(([k]) => k !== 'ro.product.build.date') // 时区字符串格式不稳，跳过
        .map(([k, v]) => ({ k, a: f.props[k], b: v }))
        .filter((p) => p.a && p.b)
      if (!pairs.length) {
        return skip(f.ppropKeyCount > 0 ? '属性文件里的键在属性服务中不存在（分区属性未加载）' : '/product/etc/build.prop 读不到')
      }
      const diff = pairs.filter((p) => String(p.a).trim() !== String(p.b).trim())
      if (diff.length) {
        return bad(
          `属性服务与磁盘文件不一致：${diff
            .slice(0, 3)
            .map((d) => `${d.k} getprop=${d.a} ↔ build.prop=${d.b}`)
            .join(' · ')}`,
        )
      }
      return pass(`${pairs.length} 个键与 /product/etc/build.prop 完全一致`)
    },
  },
  {
    id: 'X3',
    fact: '系统应用数量',
    // pm 列表走 package manager；/system/priv-app 是磁盘目录。包被隐藏时两者会差很多。
    run(f) {
      const dirs = (f.privapp || []).length
      const declared = f.sysPkgCount || 0
      if (!dirs && !declared) return skip('两个来源都读不到')
      if (!dirs) return skip('/system/priv-app 读不到，只有 pm 计数')
      if (!declared) return skip('pm list packages -s 无输出')
      // pm -s 的数量天然多于 /system/priv-app 目录数：它还包含 /product、/system_ext 的包，
      // 而且一个目录可能对应多个 apk。所以只在「包明显少于目录」时才算异常——
      // 那才是「有包被隐藏」（隐藏会让 pm 少报，而不是多报）。
      if (declared < dirs * 0.7) {
        return bad(`/system/priv-app 有 ${dirs} 个目录，pm -s 只报 ${declared} 个包——有包被隐藏`)
      }
      return pass(`磁盘 ${dirs} 个目录 / pm 报 ${declared} 个包（pm 含其他分区，数量正常偏多）`)
    },
  },
  {
    id: 'X4',
    fact: '系统时钟',
    // btime 是内核启动时刻（epoch），uptime 是运行秒数，两者相加应等于当前时间。
    // 改时钟的工具不会同时改 btime，于是这个恒等式会破。
    run(f) {
      const { btime, uptime, now } = f.clock || {}
      if (!btime || !uptime || !now) return skip('btime / uptime / date 有缺失')
      const derived = btime + uptime
      const drift = Math.round(Math.abs(now - derived))
      if (drift > 300) {
        return bad(`date ${now} 与 btime+uptime ${Math.round(derived)} 相差 ${drift} 秒——系统时钟被改过`)
      }
      return pass(`btime+uptime 与 date 相差 ${drift} 秒`)
    },
  },
  {
    id: 'X5',
    fact: 'root 通道可用性',
    // 模块在 ≠ su 可用。两源一起看才知道是「没装」还是「装了但被隐藏/禁用」。
    run(f) {
      // 探针没回来时不能说「无 root 通道」——空数据 ≠ 干净
      const missing = new Set(f.missing || [])
      if (missing.has('SUPROBE') && missing.has('MODULES')) return skip('su 与模块表都没采到，无法交叉')
      const modLoaded = f.modules.some((m) => /^(kernelsu|ksu|apatch|kpatch|kpm)/i.test(m))
      const suBin = (f.su?.binaries || []).length > 0
      const grant = Boolean(f.su?.granted)
      const mgr = (f.packages || []).some((p) => /magisk|kernelsu|sukisu|apatch/i.test(p))
      const sources = [
        src('su -c id', grant ? 'uid=0' : '不可用'),
        src('root 框架', modLoaded ? '模块已加载' : suBin ? 'su 落盘' : mgr ? '管理器已装' : '无'),
      ]
      if (grant && !modLoaded && !suBin) return bad('su 可用但找不到模块或 su 文件——通道被隐藏了')
      if (!grant && (modLoaded || suBin || mgr)) {
        return bad(
          `su 不可用，但${modLoaded ? '内核模块已加载' : suBin ? '存在 su 文件' : '管理器已安装'}——root 通道存在但当前被隐藏或未授权`,
        )
      }
      if (grant) return bad('su 直接可用（两个来源都指向 root）')
      return pass('两个来源一致：无 root 通道')
    },
  },
  {
    id: 'X6',
    fact: '注入框架活性',
    // 进程 / 模块目录 / 端口 三个来源。三者都空才算干净；只有进程在、目录读不到时，不能说「没装模块」。
    run(f) {
      // 进程表与端口表都缺，就谈不上「三源一致」
      const missing = new Set(f.missing || [])
      if (missing.has('PS') && missing.has('SS')) return skip('进程表与端口表都没采到，无法交叉')
      const proc = (f.procs || []).some((p) => /zygisk|frida|lsposed|xposed/i.test(p.name))
      const dir = (f.zygiskDirs || []).length > 0
      const port = (f.ports || []).some((p) => [27042, 27043, 23946].includes(p))
      const known = [proc, dir, port].filter(Boolean).length
      if (!proc && !dir && !port) return pass('三个来源一致：无注入框架痕迹')
      const which = [proc && '进程', dir && '模块目录', port && '端口'].filter(Boolean).join(' + ')
      // 只有一源时，剩下两源很可能是被隐藏而不是真没有
      if (known === 1) {
        const miss = [!proc && '进程', !dir && '模块目录', !port && '端口'].filter(Boolean).join('、')
        return bad(`只有${which}可见，其余（${miss}）缺失——注入框架可能被部分隐藏`)
      }
      return bad(`多源指向注入框架：${which}`)
    },
  },
]

/** 跑全部规则。 */
export function crossValidate(facts) {
  const results = []
  for (const rule of RULES) {
    let r
    try {
      r = rule.run(facts) || {}
    } catch (error) {
      r = { state: 'skip', evidence: `规则异常：${error?.message || error}` }
    }
    results.push({
      id: rule.id,
      fact: rule.fact,
      state: ['agree', 'conflict'].includes(r.state) ? r.state : 'skip',
      evidence: r.evidence || '',
    })
  }
  const conflicts = results.filter((r) => r.state === 'conflict')
  return {
    results,
    conflicts: conflicts.length,
    agree: results.filter((r) => r.state === 'agree').length,
    skipped: results.filter((r) => r.state === 'skip').length,
    /** 只要有冲突，整体可信度就下降——报告里要显式说明。 */
    verdict: conflicts.length >= 2 ? 'TAMPERED' : conflicts.length === 1 ? 'SUSPECT' : 'CONSISTENT',
  }
}

/** 给报告的摘要段用。 */
export function crossSummary(locale = 'zh') {
  const t = !String(locale || '').startsWith('en')
  return t
    ? '交叉验证：同一事实用两个独立来源比对（/proc/modules ↔ /sys/module、getprop ↔ build.prop、pm ↔ 磁盘目录、btime ↔ date）。两源矛盾比单项命中更硬——它证明有人动过手。'
    : 'Cross-check: each fact is verified against a second independent source. A conflict is stronger than a single hit.'
}

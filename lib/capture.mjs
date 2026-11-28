/**
 * 采集层：一次 adb shell 跑完全部只读探针。
 *
 * 为什么要一次跑完：
 *   · 减少往返与时序差（同一时刻的状态才可比）；
 *   · 反作弊/审计系统看到的是一条连接，不是几十条；
 *   · 技能书里每个检查点都指到某个 %%TAG%%，出问题时能单点复跑。
 *
 * 全部是读操作：不写 /data、不改属性、不关 SELinux、不联网。
 */
import { spawnSync } from 'node:child_process'

/** [TAG, 命令]。命令里的双引号安全：整体作为一个 argv 交给设备 sh。 */
export const TAGS = [
  // ── 基础身份与属性 ────────────────────────────────────────────
  ['ID', 'id'],
  ['PROPS', 'getprop'],
  ['VERSION', 'cat /proc/version 2>/dev/null'],
  ['UPTIME', 'cat /proc/uptime 2>/dev/null'],
  ['CPUINFO', 'head -40 /proc/cpuinfo 2>/dev/null'],
  ['MEMINFO', 'grep -E "^(MemTotal|SwapTotal)" /proc/meminfo 2>/dev/null'],
  ['CMDLINE', 'cat /proc/cmdline 2>/dev/null'],

  // ── L1 内核 / 引导链 ─────────────────────────────────────────
  ['MODULES', 'cat /proc/modules 2>/dev/null'],
  ['MODDIRS', 'ls -1 /sys/module 2>/dev/null | head -400'],
  ['KALLSYMS', 'head -3 /proc/kallsyms 2>/dev/null; echo ---; grep -cE " (ksu_|kernelsu_|kallsyms_lookup_name)$" /proc/kallsyms 2>/dev/null'],
  ['MOUNTS', 'mount 2>/dev/null | head -80'],
  ['MOUNTINFO', 'grep -cE " (overlay|tmpfs|none) " /proc/self/mountinfo 2>/dev/null; echo ---; grep -E "/system|/vendor|/data/adb|magisk" /proc/self/mountinfo 2>/dev/null | head -20'],
  ['INITRC', 'ls -1 /init*.rc /system/etc/init/*.rc 2>/dev/null | head -40; echo ---; grep -lEi "magisk|kernelsu|ksu" /init*.rc /system/etc/init/*.rc 2>/dev/null | head -5'],
  ['SELINUX', 'getenforce 2>/dev/null'],
  ['SELPOL', 'ls -l /sys/fs/selinux/policy /sys/fs/selinux/enforce 2>/dev/null; cat /sys/fs/selinux/enforce 2>/dev/null'],
  ['AVB', 'getprop | grep -E "^\\[partition\\..*\\.verified\\]|^\\[ro\\.boot\\.(verifiedbootstate|veritymode|flash\\.locked|vbmmeta.*|warranty_bit)\\]" 2>/dev/null'],

  // ── L2 root / su 通道 ───────────────────────────────────────
  ['SUPROBE', 'su -c id 2>&1 | head -3'],
  ['SUBIN', 'for f in /system/bin/su /system/xbin/su /sbin/su /system_ext/bin/su /debug_ramdisk/su /data/adb/ksu/bin/su /data/adb/magisk/su /su/bin/su; do [ -e "$f" ] && echo "$f"; done 2>/dev/null'],
  ['SBIN', 'ls -1d /sbin /system/xbin /debug_ramdisk 2>/dev/null; ls -1 /sbin 2>/dev/null | head -10'],
  ['DATAADB', 'ls -1 /data/adb 2>/dev/null || echo DENIED'],
  ['ADBDIRS', 'ls -1d /data/adb/* /data/adb/modules/* 2>/dev/null | head -30'],
  ['MAGISKDB', 'ls -l /data/adb/magisk.db /data/adb/ksu/*.db 2>/dev/null'],
  ['TMPJUNK', 'ls -1 /data/local/tmp 2>/dev/null | head -40'],
  ['TMPKO', 'find /data/local/tmp -maxdepth 3 -name "*.ko" 2>/dev/null | head -10'],
  ['SYSRW', 'mount | grep -E " /system | /vendor | /system/bin " 2>/dev/null | head -5'],
  ['TOOLBOX', 'which busybox toybox 2>/dev/null; ls -l /system/bin/busybox 2>/dev/null'],

  // ── L3 注入 / 工具 / 进程 ───────────────────────────────────
  ['PS', 'ps -A -o PID,PPID,USER,NAME 2>/dev/null'],
  ['PKGS', 'pm list packages -3 2>/dev/null'],
  ['SYSPKGS', 'pm list packages -s 2>/dev/null | grep -Ei "xposed|magisk|supersu|frida" | head -10'],
  ['SS', 'ss -ltn 2>/dev/null'],
  ['TCP', 'cat /proc/net/tcp 2>/dev/null'],
  ['TCP6', 'cat /proc/net/tcp6 2>/dev/null'],
  ['ZYGISK', 'ls -1d /data/adb/modules/zygisksu /data/adb/modules/riru* /data/adb/modules/lsposed* 2>/dev/null; ls -1 /data/adb/ksu/modules 2>/dev/null | head -10'],
  ['MAPS_SO', 'cat /proc/self/maps 2>/dev/null | grep -Eo "/[^ ]*\\.so" | grep -Ei "substrate|xposed|riru|zygisk|frida|dobby|sandhook|whale|epic" | head -10'],
  ['ADBCONN', 'ss -tn 2>/dev/null | grep -c ":5037\\|:5555\\|:4786"'],
  ['PROCSTAT', 'cat /proc/self/status 2>/dev/null | grep -E "^(TracerPid|Seccomp|NoNewPrivs|CapEff)"'],

  // ── 刷机环境专属探针 ─────────────────────────────────────────
  ['VBMETA', 'getprop | grep -E "^\\[ro\\.boot\\.vbmeta" 2>/dev/null; echo ---; ls -1 /dev/block/by-name 2>/dev/null | grep -Ei "vbmeta|boot|recovery|super" | head -12'],
  ['PARTFP', 'getprop | grep -E "build\\.fingerprint|build\\.flavor|build\\.description" 2>/dev/null'],
  ['BUILDMETA', 'getprop | grep -E "^\\[ro\\.build\\.(type|user|host|date|date\\.utc|id|version\\.incremental|version\\.security_patch|version\\.release|version\\.sdk)\\]" 2>/dev/null'],
  ['PRODID', 'getprop | grep -E "^\\[ro\\.(product|build)\\.(model|device|name|board|brand|manufacturer|product|flavor)\\]|^\\[ro\\.vendor\\.product\\.(device|model|name)\\]" 2>/dev/null'],
  ['SLOT', 'getprop | grep -E "^\\[ro\\.(boot\\.slot|virtual_ab|boot\\.dynamic_partitions|boot\\.force_normal_boot)" 2>/dev/null'],
  ['TREBLE', 'getprop | grep -Ei "^\\[ro\\.(treble|system\\.build\\.type|gsi|build\\.system_root_image|build\\.system_other)" 2>/dev/null; echo ---; ls -1 /system/system 2>/dev/null | head -3; ls -1d /system_ext /product /odm 2>/dev/null'],
  ['RECOVERY', 'ls -l /sbin/recovery /system/bin/recovery /cache/recovery/last_log /data/misc/recovery /data/media/TWRP /sdcard/TWRP /sdcard/OrangeFox /sdcard/Fox 2>&1 | head -12'],
  ['OTATRACE', 'ls -1 /data/misc/update_engine_log /data/ota /data/ota_package /cache/update.zip /cache/recovery/command 2>&1 | head -10'],
  ['SYSPART', 'mount | grep -E " /(system|system_ext|vendor|product|odm|my_product) " 2>/dev/null | head -8; echo ---; ls -1d /vendor /odm /product /system_ext 2>/dev/null'],
  ['INITSVC', 'getprop | grep -E "^\\[init\\.svc\\." 2>/dev/null | grep -vE "=stopped|=running|=restarting|=restart" | head -10'],
  ['SELCTX', 'id -Z 2>/dev/null; echo ---; ls -Zd /system /data/adb 2>/dev/null'],
  // ── 临时 root（重启即消失的那类）─────────────────────────────
  ['SUHIDE', 'for f in /dev/su /dev/socket/su /data/local/tmp/su /tmp/su /dev/.su /data/local/tmp/.su /sbin/.su /dev/zero_su /mnt/vendor/persist/su /data/vendor/su; do [ -e "$f" ] && ls -l "$f"; done 2>/dev/null; echo ---; find /data/local/tmp -maxdepth 2 -name "*-su" -o -maxdepth 2 -name "su" 2>/dev/null | head -10'],
  ['TMPEXEC', 'find /data/local/tmp -maxdepth 2 -type f -perm -111 2>/dev/null | head -24'],
  ['TMPELF', 'for f in $(find /data/local/tmp -maxdepth 2 -type f 2>/dev/null | head -30); do head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d " \n" | grep -q "7f454c46" && echo "$f"; done 2>/dev/null | head -12'],
  ['TMPTIME', 'date +%s; echo ---; ls -lt /data/local/tmp 2>/dev/null | head -10'],
  ['SOCKSU', 'ls -l /dev/socket 2>/dev/null | awk "{print \\$NF}" | grep -Ei "^(su|su[._].*|root[a-z_]*|magisk[a-z_]*|ksu[a-z_]*|inject[a-z_]*)$" | head -8'],
  ['PTRACE', 'for p in $(ls /proc 2>/dev/null | grep -E "^[0-9]+$" | head -50); do t=$(grep -m1 TracerPid /proc/$p/status 2>/dev/null | tr -dc "0-9"); [ -n "$t" ] && [ "$t" != "0" ] && echo "pid $p <- $t"; done 2>/dev/null | head -6'],
  ['TMPFSYS', 'mount 2>/dev/null | grep -E "tmpfs on /(system|vendor|product|odm|system_ext)" | head -5'],
  // ── 内核参数 / 分区 / 内存映射 / HAL ─────────────────────────
  ['SYSCTL', 'for k in randomize_va_space kptr_restrict perf_event_paranoid dmesg_restrict; do printf "%s=" $k; cat /proc/sys/kernel/$k 2>/dev/null || echo NA; done'],
  ['KPART', 'for n in kpatch_a kpatch_b kernel_a kernel_b cdt_a; do l=$(ls -l /dev/block/by-name/$n 2>/dev/null | sed "s/.*-> //"); if [ -n "$l" ]; then b=$(basename "$l"); echo "$n $b $(cat /sys/class/block/$b/size 2>/dev/null || echo NA)"; fi; done'],
  ['MAPSX', 'grep -c "(deleted)" /proc/self/maps 2>/dev/null; echo ---; grep -cE "rwx.*00:00 0" /proc/self/maps 2>/dev/null'],
  ['HALV', 'ls -1 /vendor/lib64/hw 2>/dev/null | head -80; echo ---; ls -1 /vendor/lib64/hw 2>/dev/null | wc -l'],
  ['PARTNAME', 'ls -1 /dev/block/by-name 2>/dev/null | grep -Ei "^(su|su_[a-z0-9]+|root|roots?_[a-z0-9]+|magisk[a-z0-9_]*|ksu[a-z0-9_]*|apatch[a-z0-9_]*|hide_[a-z0-9]+|inject[a-z0-9_]*|mods|mod_[a-z0-9]+)$" | head -6'],
  // ── 更狠的覆盖面 ────────────────────────────────────────────
  ['LOGSU', 'timeout 4 logcat -d -b main,system,events 2>/dev/null | grep -iE "su: |su_access|granted root|uid=0 root|magisk|kernelsu|ksud" | tail -8'],
  ['OVERLAY', 'grep -E "upperdir=/data|/data/adb" /proc/self/mountinfo 2>/dev/null | head -6'],
  ['BINDMOUNT', 'mount 2>/dev/null | grep -E " on /(system|vendor|product|odm)( |/)" | grep -viE "/dev/block|/dev/root|overlay" | head -5'],

  ['PPROP', 'grep -E "^ro[.](product|build)[.]" /product/etc/build.prop 2>/dev/null | head -24; echo ---; grep -cE "^ro[.]" /product/etc/build.prop 2>/dev/null'],
  ['BTIME', 'grep btime /proc/stat 2>/dev/null; echo ---; cat /proc/uptime 2>/dev/null; echo ---; date +%s 2>/dev/null'],
  ['PRIVAPP', 'ls -1 /system/priv-app 2>/dev/null | head -200; echo ---; pm list packages -s 2>/dev/null | wc -l'],
  ['MODALIAS', 'ls -1d /sys/module/*su* /sys/module/*ksu* /sys/module/*magisk* 2>/dev/null; echo ---; wc -l < /proc/modules 2>/dev/null'],
  // ── 进程劫持 / 密钥证明 / 隐藏框架 ───────────────────────────
  ['BINDER', 'timeout 10 service list 2>/dev/null > /data/local/tmp/.nc_binder 2>/dev/null; wc -l < /data/local/tmp/.nc_binder 2>/dev/null; echo ---; grep -Ei "magisk|ksu|stellar|yuehong|hide|spoof|inject|hook|fake|zn-" /data/local/tmp/.nc_binder 2>/dev/null | head -10; rm -f /data/local/tmp/.nc_binder 2>/dev/null'],
  ['SYSPROC', 'for n in zygote system_server surfaceflinger; do p=$(ps -A -o PID,NAME 2>/dev/null | grep -w "$n" | head -1 | awk "{print \\$1}"); [ -n "$p" ] && { echo "== $n $p"; timeout 3 ls -l /proc/$p/exe 2>&1 | head -1; timeout 3 cat /proc/$p/cmdline 2>/dev/null | tr "\\0" " "; echo; }; done'],
  ['SYSPKG', 'for p in com.android.systemui com.android.settings android; do echo "== $p"; dumpsys package $p 2>/dev/null | grep -E "codePath=|signatures=" | head -2; done'],
  ['CACERT', 'ls -1 /system/etc/security/cacerts 2>/dev/null | wc -l; echo ---; ls -1 /data/misc/user/0/cacerts-added 2>&1 | head -5; echo ---; ls -l /system/etc/security/otacerts.zip /apex/com.android.conscrypt/cacerts 2>&1 | head -3'],
  ['KEYBOX', 'for f in /data/adb/keybox.xml /data/adb/modules/*/keybox.xml /data/adb/modules/*/system/etc/security/keybox.xml /sdcard/keybox.xml /data/local/tmp/keybox.xml; do [ -e "$f" ] && ls -l "$f"; done 2>/dev/null; echo ---; ls -1d /data/adb/modules/*pif* /data/adb/modules/*integrity* /data/adb/modules/tricky_store /data/adb/modules/*tricky* /data/adb/modules/*yuehong* /data/adb/modules/*stellar* 2>/dev/null | head -10; echo ---; head -c 24000 /data/adb/keybox.xml 2>/dev/null | tr -d "\\r"'],
  ['ZNFRAME', 'ps -A -o PID,PPID,USER,NAME 2>/dev/null | grep -E "zn-|stellar|yuehong"; echo ---; ls -1d /data/adb/modules/*zn* 2>/dev/null | head -5'],
  // ── L4 调试 / 环境 ──────────────────────────────────────────
  ['SETTINGS', 'settings get global adb_enabled 2>/dev/null; echo ---; settings get global development_settings_enabled 2>/dev/null; echo ---; settings get global http_proxy 2>/dev/null; echo ---; settings get global airplane_mode_on 2>/dev/null'],
  ['NET', 'ip addr show 2>/dev/null | grep -E "^[0-9]+: |inet " | head -20; echo ---; ip route 2>/dev/null | head -5'],
  ['SENSORS', 'ls -1 /sys/class/sensors 2>/dev/null | head -10; echo ---; ls -1 /vendor/lib64/hw 2>/dev/null | grep -ci sensor'],
  ['DISPLAY', 'wm size 2>/dev/null; wm density 2>/dev/null'],
  ['BATTERY', 'dumpsys battery 2>/dev/null | grep -E "level|status|temperature|present" | head -5'],
]

export function buildScript() {
  return TAGS.map(([tag, cmd]) => `echo ''; echo "%%${tag}%%"; ${cmd}`).join('; ')
}

export function adbBin() {
  return process.env.DSH_NATIVE_CHECK_ADB || process.env.ADB || 'adb'
}

export function listDevices() {
  const r = spawnSync(adbBin(), ['devices'], { encoding: 'utf8', timeout: 20_000 })
  return String(r.stdout || '')
    .split('\n')
    .slice(1)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      const [serial, state] = l.split(/\s+/)
      return { serial, state }
    })
}

export function pickSerial(explicit) {
  if (explicit) return explicit
  if (process.env.DSH_NATIVE_CHECK_SERIAL) return process.env.DSH_NATIVE_CHECK_SERIAL
  const devs = listDevices().filter((d) => d.state === 'device')
  if (devs.length === 1) return devs[0].serial
  if (!devs.length) throw new Error('没有在线的 adb 设备：先在「ADB 自动连接」里连上手机')
  throw new Error(`有 ${devs.length} 台设备在线，用 serial 参数指定一台：${devs.map((d) => d.serial).join(', ')}`)
}

export function runCapture(serial, timeoutMs = 90_000) {
  const args = []
  if (serial) args.push('-s', serial)
  args.push('shell', buildScript())
  const r = spawnSync(adbBin(), args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024 })
  if (r.error) throw new Error(`adb 调用失败：${r.error.message}`)
  if (r.status !== 0) {
    const err = String(r.stderr || '').trim() || `adb 退出码 ${r.status}`
    throw new Error(`adb 采集失败：${err}`)
  }
  return String(r.stdout || '')
}

export const TAG_NAMES = TAGS.map(([t]) => t)

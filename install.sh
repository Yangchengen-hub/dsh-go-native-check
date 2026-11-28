#!/bin/sh
# dsh-go-native-check 一键安装
#
#   sh install.sh                    从当前目录装（在仓库里跑）
#   sh install.sh --npm              从 npm 装（包名 dsh-go-native-check）
#   sh install.sh --profile web      指定 profile（默认 web）
#   sh install.sh --skill-only       只装技能，不装插件
#   sh install.sh --dry              只打印要做什么，不改任何文件
#
# 一行安装（二选一，都只用 codeload：raw.githubusercontent 在部分网络会被重置）：
#   curl -fsSL https://codeload.github.com/Yangchengen-hub/dsh-go-native-check/tar.gz/refs/heads/main | tar xz
#   cd dsh-go-native-check-main && sh install.sh
#
# 或者直接跑远程脚本：
#   sh -c "$(curl -fsSL https://codeload.github.com/Yangchengen-hub/dsh-go-native-check/tar.gz/refs/heads/main | tar xzO --wildcards '*/install.sh')"

#
# 它做三件事：
#   1. 把包放到 $DSH_HOME/dsh-go/plugins/dsh-go-native-check（引擎重置时保留）
#   2. 把技能落成 $DSH_HOME/skills/native-check/SKILL.md（宿主启动时自动扫）
#   3. dsh plugin --profile web add 装进 profile，并核对 dependencies 与 bundles
set -e

DSH_ROOT="${DSH_HOME:-$HOME/.dsh}"
PROFILE=web
MODE=local
DRY=0
HERE=$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo "")
PKG=dsh-go-native-check

say() { printf '%s\n' "$*"; }
die() {
  printf '✖ %s\n' "$*" >&2
  printf '\n  自查没用就把上面的输出贴到仓库 issue。\n' >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --npm) MODE=npm; shift ;;
    --skill-only) MODE=skill; shift ;;
    --dry) DRY=1; shift ;;
    --profile) [ -n "$2" ] || die "--profile 后面要跟 profile 名"; PROFILE=$2; shift 2 ;;
    --profile=*) PROFILE=${1#--profile=}; shift ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "不认识的参数：$1" ;;
  esac
done

say ""
say "════════════════════════════════════════"
say " dsh-go-native-check 安装"
say "════════════════════════════════════════"
say ""

command -v dsh >/dev/null 2>&1 || die "找不到 dsh 命令：确认 dsh-go 已装好，且 dsh 在 PATH 里"
command -v node >/dev/null 2>&1 || die "找不到 node：dsh-go 的引擎自带 node，但它得在 PATH 里"

TMP=""
cleanup() { [ -n "$TMP" ] && rm -rf "$TMP" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

# ── 找包源 ──────────────────────────────────────────────────────
SRC=""
if [ "$MODE" = "npm" ]; then
  say "▸ 包源：npm（$PKG）"
elif [ -n "$HERE" ] && [ -f "$HERE/package.json" ] && grep -q "\"name\": *\"$PKG\"" "$HERE/package.json"; then
  SRC="$HERE"
  say "▸ 包源：本地目录 $SRC"
else
  # curl | sh 时 $0 不是文件，本地也没有仓库：从 GitHub 取源码包
  REPO="${DSH_NATIVE_CHECK_REPO:-Yangchengen-hub/dsh-go-native-check}"
  BRANCH="${DSH_NATIVE_CHECK_BRANCH:-main}"
  # codeload 比 raw.githubusercontent 稳（后者在国内常被 reset）。
  # 需要镜像时：DSH_NATIVE_CHECK_MIRROR=https://ghproxy.net/https://github.com
  MIRROR="${DSH_NATIVE_CHECK_MIRROR:-}"
  if [ -n "$MIRROR" ]; then
    URL="$MIRROR/$REPO/archive/refs/heads/$BRANCH.tar.gz"
  else
    URL="https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH"
  fi
  say "▸ 包源：$REPO@$BRANCH"
  TMP=$(mktemp -d) || die "建不了临时目录"
  say "  下载中 …"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$URL" -o "$TMP/pkg.tar.gz" || die "下载失败：$URL（仓库地址改了？用 --npm 或手动 clone）"
  else
    wget -qO "$TMP/pkg.tar.gz" "$URL" || die "下载失败：$URL"
  fi
  tar -xzf "$TMP/pkg.tar.gz" -C "$TMP" || die "解包失败（下载的是错误页？）"
  SRC=$(find "$TMP" -maxdepth 2 -name package.json -exec grep -l "\"name\": *\"$PKG\"" {} \; 2>/dev/null | head -1 | xargs -r dirname)
  [ -n "$SRC" ] || die "解出来的包里没找到 $PKG"
fi
say ""

# ── 技能（不装插件也能用）──────────────────────────────────────
SKILL_DEST="$DSH_ROOT/skills/native-check"
if [ -d "$SRC" ] && [ -f "$SRC/skills/native-check/SKILL.md" ]; then
  if [ "$DRY" = "1" ]; then
    say "▸ [dry] 会把技能装到 $SKILL_DEST"
  else
    say "▸ 装技能 → $SKILL_DEST"
    mkdir -p "$SKILL_DEST" || die "建不了 $SKILL_DEST"
    cp "$SRC/skills/native-check/SKILL.md" "$SKILL_DEST/SKILL.md" || die "复制 SKILL.md 失败"
    say "  ✔ 技能已就位"
  fi
else
  say "▸ 包里没有 skills/native-check/SKILL.md，跳过技能（插件仍然可用）"
fi
say ""

if [ "$MODE" = "skill" ]; then
  say "════════════════════════════════════════"
  say " 只装了技能。用一句「检查这台手机有没有 root 风险」触发。"
  say "════════════════════════════════════════"
  exit 0
fi

# ── 插件 ────────────────────────────────────────────────────────
PLUGIN_DIR="$DSH_ROOT/dsh-go/plugins/$PKG"
if [ "$MODE" = "npm" ]; then
  if [ "$DRY" = "1" ]; then
    say "▸ [dry] dsh plugin --profile $PROFILE add $PKG"
  else
    say "▸ 装插件（npm）：dsh plugin --profile $PROFILE add $PKG"
    OUT=$(dsh plugin --profile "$PROFILE" add "$PKG" 2>&1) || {
      printf '%s\n' "$OUT" | sed 's/^/  /'
      die "dsh plugin add 失败。常见原因是另一个进程占着写锁：等十几秒重跑。"
    }
    printf '%s\n' "$OUT" | sed 's/^/  /'
  fi
else
  [ -d "$SRC" ] || die "包源目录不存在：$SRC"
  if [ "$DRY" = "1" ]; then
    say "▸ [dry] 会复制 $SRC → $PLUGIN_DIR，然后 dsh plugin --profile $PROFILE add $PLUGIN_DIR"
  else
    say "▸ 复制插件 → $PLUGIN_DIR"
    mkdir -p "$DSH_ROOT/dsh-go/plugins" || die "建不了插件目录"
    # 覆盖安装：先把旧目录挪开，失败还能退回去
    if [ -d "$PLUGIN_DIR" ]; then
      rm -rf "$PLUGIN_DIR.old" 2>/dev/null || true
      mv "$PLUGIN_DIR" "$PLUGIN_DIR.old" || die "旧版本挪不开（有进程占着？）"
    fi
    mkdir -p "$PLUGIN_DIR" || die "建不了 $PLUGIN_DIR"
    for item in package.json cordis.patch.yml lib bin skills prompts tools README.md LICENSE; do
      [ -e "$SRC/$item" ] && cp -r "$SRC/$item" "$PLUGIN_DIR/" 2>/dev/null || true
    done
    [ -f "$PLUGIN_DIR/package.json" ] || die "复制后没找到 package.json，安装中止（旧版本在 $PLUGIN_DIR.old）"
    say "  ✔ 文件已就位"

    say "▸ 装进 profile「$PROFILE」"
    if OUT=$(dsh plugin --profile "$PROFILE" add "$PLUGIN_DIR" 2>&1); then
      printf '%s\n' "$OUT" | sed 's/^/  /'
      say "  ✔ 插件已装入"
    else
      printf '%s\n' "$OUT" | sed 's/^/  /'
      # 返回非零不等于没装上：写锁超时也会非零，但依赖已经写进 profile 了
      CHECK=$(DSH_PROFILE_CHECK="$PROFILE" node -e '
        try {
          const h = process.env.DSH_HOME || process.env.HOME + "/.dsh"
          const j = require(h + "/profiles/" + process.env.DSH_PROFILE_CHECK + "/package.json")
          const v = j && j.dependencies && j.dependencies["dsh-go-native-check"]
          const b = (j && j.dsh && j.dsh.profile && j.dsh.profile.bundles) || []
          if (v && Array.isArray(b) && b.includes("dsh-go-native-check")) process.stdout.write(String(v))
        } catch {}
      ' 2>/dev/null) || CHECK=""
      if [ -n "$CHECK" ]; then
        say "  ⚠ 装配那一步失败了（多半是写锁），但依赖已在 profile 里（$CHECK）：重启 App 一次即可"
      else
        say "  ✖ 真没装上。等十几秒重跑一次：sh install.sh"
        exit 1
      fi
    fi
  fi
fi

say ""
say "════════════════════════════════════════"
say " 装好了"
say "════════════════════════════════════════"
say "  技能   $DSH_ROOT/skills/native-check/SKILL.md"
say "  插件   $PLUGIN_DIR"
say "  胶囊   输入框上方「刷机检测」"
say "  面板   对话详情 → 插件 → 刷机环境 / 关于极风（或「全部功能」）"
say "  工具   flash_check（模型可直接调用）"
say ""
say "下一步：先在 App 的「引擎」页重启一次引擎，然后"
say "  · 点「全部功能 → 关于极风」看联系方式与赞赏码"
say "  · 或者说一句「这机器刷过没，按最严的口径查一遍」"
say ""
say "卸载：dsh plugin --profile $PROFILE remove $PKG && rm -rf \"$PLUGIN_DIR\" \"$SKILL_DEST\""

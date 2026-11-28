#!/usr/bin/env python3
"""
把 docs/preview/*.json 渲染成 PNG 示意图。

为什么要它：卡片是 JSON，肉眼判断不了「好不好看」。这个脚本按 App 的 v2 样式语义
（display/title/subtitle/caption 四级字号、语义色、surface 卡片、gap/padding）画一张
近似图，改样式前后可以直接对比。

不是 App 的真实渲染：字形、圆角、阴影与安全区由 App 定，这里只对齐**层级与配色**。
字体用系统的 Noto Sans CJK SC；粗体用描边模拟（这台机器的 ttc 只有 Regular 字重）。

  python3 tools/render-preview.py                 # 渲染 docs/preview/*.json
  python3 tools/render-preview.py --scale 2       # 2 倍分辨率（默认 2）
"""
import json
import os
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREVIEW = os.path.join(ROOT, "docs", "preview")

CJK = "/system/fonts/NotoSansCJK-Regular.ttc"
MONO = "/system/fonts/DroidSansMono.ttf"

# 字号（2x 画布）：对应 App 的 display/title/subtitle/body/caption/mono
SIZE = {"display": 56, "title": 40, "subtitle": 33, "body": 30, "caption": 24, "mono": 26}
COLOR = {
    "red": "#C0392B", "orange": "#C05621", "amber": "#B7791F", "green": "#2E7D32",
    "teal": "#00796B", "blue": "#1565C0", "indigo": "#3F51B5", "violet": "#6D28D9",
    "pink": "#BE185D", "gray": "#6B7280", "accent": "#C0392B",
}
TEXT = "#111827"
MUTED = "#9CA3AF"
SURFACE = "#F7F8FA"
CARD = "#FFFFFF"
BORDER = "#E5E7EB"
GAP = {"XS": 6, "S": 16, "M": 24, "L": 40}
PAD = 40
WIDTH = 720  # 360dp @2x


class Renderer:
    def __init__(self, scale=2, dry=True):
        self.scale = scale
        self.dry = dry
        self.accent = "#C0392B"
        self._fonts = {}
        self.img = None
        self.d = None

    # ── 字体 ────────────────────────────────────────────────────
    def font(self, size, weight="regular", mono=False):
        key = (size, weight, mono)
        if key in self._fonts:
            return self._fonts[key]
        path = MONO if mono else CJK
        index = 0 if mono else 2  # 2 = Noto Sans CJK SC
        try:
            f = ImageFont.truetype(path, size, index=index)
        except Exception:
            f = ImageFont.truetype(CJK, size, index=2)
        self._fonts[key] = f
        return f

    def stroke(self, weight):
        return {"bold": 2, "semibold": 1, "medium": 0}.get(weight, 0)

    def sw(self, text, size, weight="regular", mono=False):
        f = self.font(size, weight, mono)
        try:
            return self.d.textlength(text, font=f) if self.d else f.getbbox(text)[2]
        except Exception:
            return len(text) * size * 0.6

    def th(self, size):
        return int(size * 1.45)

    def text(self, x, y, s, size, color=TEXT, weight="regular", mono=False, max_w=None):
        if max_w:
            s = self.clip(s, size, max_w, weight, mono)
        if not self.dry:
            self.d.text((x, y), s, font=self.font(size, weight, mono), fill=color,
                        stroke_width=self.stroke(weight), stroke_fill=color)
        return y + self.th(size)

    def clip(self, s, size, max_w, weight="regular", mono=False):
        if self.sw(s, size, weight, mono) <= max_w:
            return s
        out = s
        while out and self.sw(out + "…", size, weight, mono) > max_w:
            out = out[:-1]
        return out + "…"

    # ── 组件 ────────────────────────────────────────────────────
    def node(self, n, x, y, w):
        t = n.get("type")
        st = n.get("style") or {}
        if t == "stack":
            gap = GAP.get(st.get("gap", "S"), 16)
            for i, c in enumerate(n.get("children") or []):
                if i:
                    y += gap
                y = self.node(c, x, y, w)
            return y
        if t == "row":
            return self.row(n, x, y, w)
        if t == "text":
            size = SIZE.get(st.get("size", "body"), 30)
            color = COLOR.get(st.get("color", ""), TEXT if st.get("color") != "gray" else MUTED)
            if n.get("spans"):
                spans = n["spans"]
                cx = x
                line_h = self.th(size)
                for sp in spans:
                    txt = sp.get("text", "")
                    col = COLOR.get(sp.get("color", ""), TEXT)
                    wt = sp.get("weight", "regular")
                    tw = self.sw(txt, size, wt)
                    if cx + tw > x + w and cx > x:
                        cx = x
                        y += line_h
                    self.text(cx, y, txt, size, col, wt)
                    cx += tw
                return y + line_h
            txt = n.get("text", "")
            if not txt:
                return y
            lines = self.wrap(txt, size, w, st.get("weight", "regular"))
            max_lines = st.get("maxLines")
            if max_lines:
                lines = lines[:max_lines]
            for ln in lines:
                self.text(x, y, ln, size, color, st.get("weight", "regular"), st.get("mono", False))
                y += self.th(size)
            return y
        if t == "divider":
            if not self.dry:
                self.d.line([(x, y + 8), (x + w, y + 8)], fill=BORDER, width=2)
            return y + 18
        if t == "progress":
            return self.ring(n, x, y, w)
        if t == "keyValue":
            return self.keyvalue(n, x, y, w)
        if t == "compare":
            return self.compare(n, x, y, w)
        if t == "list":
            return self.list(n, x, y, w)
        if t == "callout":
            return self.callout(n, x, y, w)
        if t == "actions":
            return self.actions(n, x, y, w)
        if t == "image":
            return self.image(n, x, y, w)
        if t == "emptyState":
            y = self.text(x, y, self.clip(n.get("title", ""), SIZE["subtitle"], w), SIZE["subtitle"], TEXT, "semibold")
            y += 6
            y = self.text(x, y, n.get("description", ""), SIZE["caption"], MUTED)
            return y
        return y

    def wrap(self, s, size, w, weight="regular"):
        """按宽度折行：中文按字符，英文按空格。"""
        if self.sw(s, size, weight) <= w:
            return [s]
        out, cur = [], ""
        for ch in s:
            if self.sw(cur + ch, size, weight) > w and cur:
                out.append(cur)
                cur = ch.lstrip()
            else:
                cur += ch
        if cur:
            out.append(cur)
        return out

    def row(self, n, x, y, w):
        st = n.get("style") or {}
        cols = st.get("columns", "equal")
        kids = n.get("children") or []
        gap = GAP.get(st.get("gap", "M"), 24)
        if cols == "equal" or not isinstance(cols, list):
            weights = [1] * len(kids)
        else:
            weights = cols
        total = sum(weights) or 1
        avail = w - gap * (len(kids) - 1)
        cx = x
        ymax = y
        for i, c in enumerate(kids):
            cw = int(avail * weights[i] / total)
            y2 = self.node(c, cx, y, cw)
            ymax = max(ymax, y2)
            cx += cw + gap
        return ymax

    def ring(self, n, x, y, w):
        tone = COLOR.get(n.get("tone", "gray"), MUTED)
        label = n.get("label", "")
        val = n.get("value", 0)
        mx = n.get("max", 100)
        r = 52
        cxc = x + w - r - 6
        cyc = y + r + 6
        if not self.dry:
            self.d.arc([cxc - r, cyc - r, cxc + r, cyc + r], -90, 270, fill=BORDER, width=12)
            sweep = -90 + 360 * (val / mx if mx else 0)
            if val:
                self.d.arc([cxc - r, cyc - r, cxc + r, cyc + r], -90, sweep, fill=tone, width=12)
            self.d.text((cxc, cyc), str(val), font=self.font(SIZE["title"], "bold"), fill=TEXT, anchor="mm",
                        stroke_width=2, stroke_fill=TEXT)
        ly = cyc + r + 16
        cap = str(n.get("caption", ""))
        if not self.dry:
            self.d.text((x + w, ly), cap, font=self.font(SIZE["caption"], "medium"), fill=MUTED, anchor="ra")
        return ly + self.th(SIZE["caption"])

    def keyvalue(self, n, x, y, w):
        for it in n.get("items") or []:
            if isinstance(it, list):
                label, value = it[0], (it[1] if len(it) > 1 else "")
            else:
                label, value = it.get("label", ""), it.get("value", "")
            lw = int(w * 0.34)
            self.text(x, y, str(label), SIZE["caption"], MUTED)
            self.text(x + lw, y, str(value), SIZE["caption"] + 2, TEXT)
            y += self.th(SIZE["caption"]) + 6
        return y

    def compare(self, n, x, y, w):
        items = n.get("items") or []
        per_row = 2
        gap = 16
        cw = int((w - gap * (per_row - 1)) / per_row)
        y0 = y
        for i, it in enumerate(items):
            col = i % per_row
            row_i = i // per_row
            if col == 0 and row_i:
                y0 = ymax + gap
            cx = x + col * (cw + gap)
            h = self.card(it, cx, y0, cw)
            ymax = max(y0 + h, ymax) if col else y0 + h
            if col == per_row - 1 or i == len(items) - 1:
                y = ymax
        return y

    def card(self, it, x, y, w):
        pad = 18
        rows = it.get("rows") or []
        h = pad * 2 + self.th(SIZE["caption"]) + 8 + len(rows) * (self.th(SIZE["caption"]) + 4)
        if not self.dry:
            self.d.rounded_rectangle([x, y, x + w, y + h], radius=16, fill=SURFACE, outline=BORDER, width=2)
            badge = it.get("badge", "")
            bw = (self.sw(str(badge), SIZE["caption"], "semibold") + 10) if badge else 0
            self.d.text((x + pad, y + pad), self.clip(it.get("title", ""), SIZE["caption"], w - pad * 2 - bw, "semibold"),
                        font=self.font(SIZE["caption"], "semibold"), fill=TEXT)
            if badge:
                self.d.text((x + w - pad, y + pad), badge, font=self.font(SIZE["caption"], "semibold"),
                            fill=MUTED, anchor="ra")
            ry = y + pad + self.th(SIZE["caption"]) + 8
            for r in rows:
                self.d.text((x + pad, ry), str(r[0]), font=self.font(SIZE["caption"] - 2), fill=MUTED)
                self.d.text((x + w - pad, ry), str(r[1]) if len(r) > 1 else "", font=self.font(SIZE["caption"] - 2),
                            fill=TEXT, anchor="ra")
                ry += self.th(SIZE["caption"]) + 4
        return h

    def list(self, n, x, y, w):
        tone_col = {"bad": COLOR["red"], "warn": COLOR["amber"], "good": COLOR["green"],
                    "muted": MUTED, "info": COLOR["blue"]}
        for it in n.get("items") or []:
            col = tone_col.get(it.get("tone", ""), TEXT)
            if not self.dry:
                self.d.ellipse([x, y + 12, x + 12, y + 24], fill=col)
            tr = str(it.get("trailing", "") or "")
            tw = 96 if tr else 0
            self.text(x + 26, y, it.get("title", ""), SIZE["body"] - 2, TEXT, "medium", max_w=w - 26 - tw - 8)
            if tr and not self.dry:
                self.d.text((x + w, y), tr, font=self.font(SIZE["caption"]), fill=MUTED, anchor="ra")
            y += self.th(SIZE["body"] - 2) + 4
            sub = it.get("subtitle", "")
            if sub:
                y = self.text(x + 26, y, sub, SIZE["caption"], MUTED, max_w=w - 26)
                y += 8
        return y

    def callout(self, n, x, y, w):
        tone = n.get("tone", "info")
        col = {"good": COLOR["green"], "warn": COLOR["amber"], "bad": COLOR["red"], "info": COLOR["blue"]}.get(tone, MUTED)
        lines = self.wrap(n.get("text", ""), SIZE["body"] - 4, w - 48)
        h = len(lines) * self.th(SIZE["body"] - 4) + 32
        if not self.dry:
            self.d.rounded_rectangle([x, y, x + w, y + h], radius=14, fill="#F2F7F3" if tone == "good" else SURFACE)
            self.d.rectangle([x, y, x + 6, y + h], fill=col)
            ty = y + 16
            for ln in lines:
                self.d.text((x + 24, ty), ln, font=self.font(SIZE["body"] - 4), fill=TEXT)
                ty += self.th(SIZE["body"] - 4)
        return y + h

    def image(self, n, x, y, w):
        src = n.get('src', '')
        if not isinstance(src, str) or not src.startswith('data:image'):
            return y
        try:
            import base64, io
            raw = base64.b64decode(src.split(',', 1)[1])
            im = Image.open(io.BytesIO(raw)).convert('RGB')
        except Exception:
            return y
        iw = int(w * (0.62 if w > 500 else 1.0))
        ih = int(im.size[1] * iw / im.size[0])
        if not self.dry:
            im2 = im.resize((iw, ih), Image.LANCZOS)
            self.img.paste(im2, (x + (w - iw) // 2, y))
            self.d.rounded_rectangle([x + (w - iw) // 2, y, x + (w - iw) // 2 + iw, y + ih],
                                     radius=12, outline=BORDER, width=2)
        return y + ih + 8

    def actions(self, n, x, y, w):
        accent_color = self.accent
        items = n.get("items") or []
        h = 0
        cx = x
        for it in items:
            label = it.get("label", "")
            bw = int(self.sw(label, SIZE["body"], "semibold")) + 56
            bh = self.th(SIZE["body"]) + 20
            h = max(h, bh)
            if not self.dry:
                self.d.rounded_rectangle([cx, y, cx + bw, y + bh], radius=bh // 2, fill=accent_color)
                self.d.text((cx + bw // 2, y + bh // 2), label, font=self.font(SIZE["body"], "semibold"),
                            fill="#FFFFFF", anchor="mm")
            cx += bw + 16
        return y + h


def render(json_path, out_path, accent="red", title=None, scale=2):
    data = json.load(open(json_path, encoding="utf-8"))
    if "children" not in data:
        data = data
    # 第一遍：算高度
    r = Renderer(scale, dry=True)
    h = r.node(data, PAD, PAD + 20, WIDTH - PAD * 2)
    total_h = int(h + PAD + 72)

    img = Image.new("RGB", (WIDTH, total_h), "#EEF0F3")
    d = ImageDraw.Draw(img)
    r = Renderer(scale, dry=False)
    r.img, r.d = img, d
    r.accent = COLOR.get(data.get("accent", accent), COLOR["red"])
    # 卡片底板
    d.rounded_rectangle([PAD // 2, PAD // 2, WIDTH - PAD // 2, total_h - PAD // 2], radius=28, fill=CARD, outline=BORDER, width=2)
    # accent 色条
    d.rounded_rectangle([PAD // 2, PAD // 2, WIDTH - PAD // 2, PAD // 2 + 8], radius=4,
                        fill=COLOR.get(data.get("accent", accent), COLOR["red"]))
    y = PAD + 24
    if data.get("title"):
        y = r.text(PAD, y, data["title"], SIZE["subtitle"], MUTED, "medium") + 28
    r.node(data, PAD, y, WIDTH - PAD * 2)
    img.save(out_path)
    print(f"✔ {os.path.basename(out_path)}  {WIDTH}x{total_h}")


if __name__ == "__main__":
    scale = 2
    if "--scale" in sys.argv:
        scale = int(sys.argv[sys.argv.index("--scale") + 1])
    os.makedirs(PREVIEW, exist_ok=True)
    render(os.path.join(PREVIEW, "panel.zh.json"), os.path.join(PREVIEW, "panel.png"), scale=scale)
    render(os.path.join(PREVIEW, "tool-card.json"), os.path.join(PREVIEW, "tool-card.png"), scale=scale)
    if os.path.exists(os.path.join(PREVIEW, "panel-pass.json")):
        render(os.path.join(PREVIEW, "panel-pass.json"), os.path.join(PREVIEW, "panel-pass.png"), scale=scale)
    if os.path.exists(os.path.join(PREVIEW, "welcome.json")):
        render(os.path.join(PREVIEW, "welcome.json"), os.path.join(PREVIEW, "welcome.png"), scale=scale)
    if os.path.exists(os.path.join(PREVIEW, "about.json")):
        render(os.path.join(PREVIEW, "about.json"), os.path.join(PREVIEW, "about.png"), scale=scale)
    if os.path.exists(os.path.join(PREVIEW, "tool-card-pass.json")):
        render(os.path.join(PREVIEW, "tool-card-pass.json"), os.path.join(PREVIEW, "tool-card-pass.png"), scale=scale)

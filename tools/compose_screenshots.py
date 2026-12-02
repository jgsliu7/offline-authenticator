"""Compose Web Store screenshots (1280x800) from the raw captures.

    python3 tools/compose_screenshots.py

Reads docs/screenshots/raw/*.png and writes docs/store/*.png, plus the README picture. Needs Pillow,
which is development tooling only: nothing in the extension depends on it.
"""
import os
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, 'docs', 'screenshots', 'raw')
STORE = os.path.join(ROOT, 'docs', 'store')
W, H = 1280, 800

# Fonts for the captions, as (regular, bold) pairs; a face inside a collection is (path, index).
# The first pair that can draw the text is used. Nothing here is assumed to exist: the Chinese
# system font of older macOS versions, PingFang.ttc, is gone in newer ones.
FONTS = {
    'en': [
        ('/System/Library/Fonts/Helvetica.ttc', ('/System/Library/Fonts/Helvetica.ttc', 1)),
        ('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'),
        ('C:/Windows/Fonts/segoeui.ttf', 'C:/Windows/Fonts/segoeuib.ttf'),
    ],
    'zh': [
        (('/System/Library/Fonts/Hiragino Sans GB.ttc', 0), ('/System/Library/Fonts/Hiragino Sans GB.ttc', 2)),
        (('/System/Library/Fonts/STHeiti Light.ttc', 1), ('/System/Library/Fonts/STHeiti Medium.ttc', 1)),
        ('/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc', '/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc'),
        ('/usr/share/fonts/truetype/wqy/wqy-microhei.ttc', '/usr/share/fonts/truetype/wqy/wqy-microhei.ttc'),
        ('C:/Windows/Fonts/msyh.ttc', 'C:/Windows/Fonts/msyhbd.ttc'),
    ],
}


def faces(spec, size):
    """Every face a font spec can mean: one face, or each face of a collection in turn."""
    path, index = (spec, None) if isinstance(spec, str) else spec
    if not os.path.exists(path):
        return
    number = 0 if index is None else index
    while True:
        try:
            yield ImageFont.truetype(path, size, index=number)
        except OSError:
            if index is not None:
                raise
            return
        if index is not None:
            return
        number += 1


def ink(font, char):
    image = Image.new('L', (96, 96), 0)
    ImageDraw.Draw(image).text((4, 4), char, font=font, fill=255)
    return image.tobytes()


def can_draw(font, text):
    """False when a character would come out as the font's "no such glyph" box."""
    nothing = ink(font, '\u0378')   # an unassigned code point
    return all(char.isspace() or ink(font, char) != nothing for char in text)


def font(language, size, bold, text):
    """The first font for the language that can draw `text` at `size`."""
    for regular, heavy in FONTS['en' if language == 'en' else 'zh']:
        for spec in ([heavy, regular] if bold else [regular]):
            for face in faces(spec, size):
                if can_draw(face, text):
                    return face
    sys.exit('no font found that can draw %r; install Noto Sans CJK, or add a font to FONTS in this script' % text[:16])


def background(dark, size=(W, H)):
    """A quiet vertical gradient."""
    image = Image.new('RGB', size)
    draw = ImageDraw.Draw(image)
    top, bottom = ((28, 30, 36), (14, 15, 19)) if dark else ((247, 249, 253), (225, 232, 246))
    for y in range(size[1]):
        t = y / (size[1] - 1)
        draw.line([(0, y), (size[0], y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(top, bottom)))
    return image


def tile():
    """The small promo tile, 440x280: the icon, the name, and one line."""
    image = background(False, (440, 280))
    icon = Image.open(os.path.join(ROOT, 'extension', 'icons', 'icon-128.png')).convert('RGBA')
    image.paste(icon, (34, 76), icon)
    draw = ImageDraw.Draw(image)
    name = 'Offline Authenticator'
    line = 'Codes in one click. Offline.'
    draw.text((182, 100), name, font=font('en', 22, True, name), fill=(31, 35, 41))
    draw.text((182, 138), line, font=font('en', 17, False, line), fill=(90, 98, 110))
    image.save(os.path.join(STORE, 'store-tile.png'), optimize=True)
    print('wrote store-tile.png')


def compose(target, names, title, lines, language='en', dark=False):
    """One to three screens side by side under a title, scaled down to fit and never up."""
    shots = [Image.open(os.path.join(RAW, name + '.png')).convert('RGBA') for name in names]
    gap = 40 if len(shots) == 3 else 56
    top = 236 if len(lines) > 1 else 206
    available = (W - 144 - gap * (len(shots) - 1), H - top - 44)
    scale = min(1.0, available[0] / sum(shot.width for shot in shots), available[1] / max(shot.height for shot in shots), 0.8)
    sizes = [(round(shot.width * scale), round(shot.height * scale)) for shot in shots]
    x = (W - (sum(width for width, _ in sizes) + gap * (len(sizes) - 1))) // 2
    y = top + (available[1] - max(height for _, height in sizes)) // 2

    image = background(dark)
    draw = ImageDraw.Draw(image)
    fg = (238, 240, 244) if dark else (31, 35, 41)
    muted = (154, 160, 166) if dark else (107, 114, 128)
    draw.text((72, 56), title, font=font(language, 40, True, title), fill=fg)
    line_y = 122
    for line in lines:
        draw.text((72, line_y), line, font=font(language, 23, False, line), fill=muted)
        line_y += 36
    for shot, (width, height) in zip(shots, sizes):
        shot = shot.resize((width, height), Image.LANCZOS)
        shadow = Image.new('RGBA', shot.size, (0, 0, 0, 0))
        ImageDraw.Draw(shadow).rounded_rectangle((0, 0, width - 1, height - 1), radius=18, fill=(0, 0, 0, 110 if dark else 60))
        image.paste(shadow, (x + 3, y + 7), shadow)
        image.paste(shot, (x, y), shot)
        x += width + gap
    image.save(os.path.join(STORE, target + '.png'), optimize=True)
    print('wrote', target + '.png')


def readme_picture():
    """docs/screenshots/popup.png: the English popup on a light background, trimmed to its content."""
    shot = Image.open(os.path.join(RAW, 'popup-list.png')).convert('RGBA')
    canvas = Image.new('RGB', (shot.width + 80, shot.height + 80), (247, 249, 253))
    shadow = Image.new('RGBA', shot.size, (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle((0, 0, shot.width - 1, shot.height - 1), radius=18, fill=(0, 0, 0, 45))
    canvas.paste(shadow, (44, 48), shadow)
    canvas.paste(shot, (40, 40), shot)
    canvas.save(os.path.join(os.path.dirname(RAW), 'popup.png'), optimize=True)
    print('wrote docs/screenshots/popup.png')


CAPTIONS = {
    'en': [
        ('store-1-codes', ['popup-list'], 'Codes in one click',
         ['Click a row to copy its code. Type to filter.', 'Sealed on disk. No password to set up.',
          'The extension cannot connect to the network.']),
        ('store-2-setup', ['setup-1-consent'], 'One screen, and you are in',
         ['Read what the extension stores, and agree. No password to choose.',
          'Want a master password? It is one option away, in the settings.']),
        ('store-3-backup', ['manage-top', 'manage-import-card'], 'Backups you can read without the extension',
         ['Encrypted backups, import, and settings.', 'One permission. No account. Nothing leaves your device.']),
        ('store-4-password', ['manage-password', 'popup-locked'], 'A master password, if you want one',
         ['Without one, your computer\'s login protects your codes.',
          'With one, what the browser stores from then on cannot be read without it.']),
    ],
    'zh': [
        ('store-1-codes', ['popup-list'], '点一下，验证码就复制好了',
         ['点一行即复制，输入可以筛选。', '落盘即加密，不用设密码。', '扩展无法连接网络。']),
        ('store-2-setup', ['setup-1-consent'], '一屏就开始',
         ['看看扩展保存什么，点同意。不用设密码。', '想要主密码？设置里就有一个选项。']),
        ('store-3-backup', ['manage-top', 'manage-import-card'], '备份不依赖扩展也能读',
         ['加密备份、导入和设置。', '只有一个权限，不需要账号，数据不离开设备。']),
        ('store-4-password', ['manage-password', 'popup-locked'], '想要主密码，也可以',
         ['不设的话，由你电脑的登录保护验证码。', '设了之后，浏览器此后存下的文件，没有密码就读不出来。']),
    ],
}


def main():
    if not os.path.isdir(RAW):
        sys.exit('run `node tests/screenshots.mjs` and `node tests/screenshots.mjs --dark` first')
    os.makedirs(STORE, exist_ok=True)
    for language, entries in CAPTIONS.items():
        suffix = '' if language == 'en' else '-zh'
        for target, names, title, lines in entries:
            compose(target + suffix, [name + suffix for name in names], title, lines, language)
    compose('store-5-dark', ['dark-popup-list'], 'Light and dark', ['Follows the appearance of your system.'], 'en', dark=True)
    tile()
    readme_picture()


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Renderiza a saída de um comando como PNG de terminal (evidência), com cabeçalho e rodapé."""
import argparse
import hashlib
import os
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SIZE, COLS, MAX_LINES = 15, 118, 46
BG, FG, BAR, DIM = (30, 34, 41), (208, 208, 208), (45, 50, 60), (140, 146, 156)
PALETTE = {30: (90, 90, 90), 31: (224, 108, 117), 32: (152, 195, 121), 33: (229, 192, 123), 34: (97, 175, 239),
           35: (198, 120, 221), 36: (86, 182, 194), 37: (208, 208, 208), 90: (128, 128, 128), 91: (255, 120, 120),
           92: (170, 230, 140), 93: (250, 215, 140), 94: (120, 190, 255), 95: (220, 140, 240), 96: (110, 210, 220),
           97: (255, 255, 255)}
ANSI = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])")
OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
SECRET_PATTERNS = [
    (re.compile(r"(shodan\s+init\s+)[^\s\x22\x27;|&]+", re.I), r"\1********"),
    (re.compile(r"(hibp-api-key:\s*)[^\s\x22\x27;|&]+", re.I), r"\1********"),
    (re.compile(r"(Authorization:\s*Bearer\s+)[^\s\x22\x27;|&]+", re.I), r"\1********"),
]


def secrets_from_env():
    vals = []
    for k, v in os.environ.items():
        if re.search(r"KEY|TOKEN|SECRET|PASS", k, re.I) and len(v) >= 6:
            vals.append(v)
    for v in os.environ.get("CAP_MASK", "").split(","):
        if len(v.strip()) >= 4:
            vals.append(v.strip())
    return sorted(set(vals), key=len, reverse=True)


def mask(text, vals):
    for v in vals:
        text = text.replace(v, "********")
    for rx, rep in SECRET_PATTERNS:
        text = rx.sub(rep, text)
    return text


def limpar_linhas(raw):
    """Normaliza CR/LF e barras de progresso: de cada linha fica o último trecho após \\r."""
    raw = raw.replace("\r\n", "\n")
    out = []
    for ln in raw.split("\n"):
        if "\r" in ln:
            partes = [p for p in ln.split("\r") if p.strip()]
            ln = partes[-1] if partes else ""
        out.append(ln)
    while out and not out[-1].strip():
        out.pop()
    return out


def tokens(line):
    """Quebra uma linha em (texto, cor, negrito), tratando só os códigos SGR de cor."""
    line = OSC.sub("", line)
    cor, bold, pos, res = FG, False, 0, []
    for m in ANSI.finditer(line):
        if m.start() > pos:
            res.append((line[pos:m.start()], cor, bold))
        pos = m.end()
        if m.group(2) != "m":
            continue
        for c in (m.group(1) or "0").split(";"):
            if not c.isdigit():
                continue
            c = int(c)
            if c == 0:
                cor, bold = FG, False
            elif c == 1:
                bold = True
            elif c in PALETTE:
                cor = PALETTE[c]
            elif c == 39:
                cor = FG
    if pos < len(line):
        res.append((line[pos:], cor, bold))
    return [(t.replace("\x1b", ""), c, b) for t, c, b in res]


def quebrar(toks):
    """Quebra os tokens de uma linha em linhas visuais de até COLS colunas."""
    visuais, atual, col = [], [], 0
    for texto, cor, bold in toks:
        texto = texto.expandtabs(8)
        while texto:
            livre = COLS - col
            parte, texto = texto[:livre], texto[livre:]
            atual.append((parte, cor, bold))
            col += len(parte)
            if col >= COLS and texto:
                visuais.append(atual)
                atual, col = [], 0
    visuais.append(atual)
    return visuais


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--cmd", required=True)
    ap.add_argument("--exit", type=int, default=0)
    ap.add_argument("--dur", default="0")
    ap.add_argument("--start", required=True)
    ap.add_argument("--caso", default="CASO")
    ap.add_argument("--cwd", default="/case")
    a = ap.parse_args()

    vals = secrets_from_env()
    raw = Path(a.raw).read_text(errors="replace")
    raw = mask(raw, vals)
    cmd = mask(a.cmd, vals)
    raw = re.sub(r"^Script (started|done) on [^\n]*\n?", "", raw, flags=re.M)
    linhas = limpar_linhas(raw)

    texto_limpo = "\n".join(OSC.sub("", ANSI.sub("", l)) for l in linhas)
    sha = hashlib.sha256(texto_limpo.encode()).hexdigest()
    Path(a.log).write_text(
        f"# caso: {a.caso}\n# inicio: {a.start}\n# comando: {cmd}\n# saida_sha256: {sha}\n# exit: {a.exit}\n"
        f"# duracao_s: {a.dur}\n\n{texto_limpo}\n", encoding="utf-8")

    visuais = []
    for ln in linhas:
        visuais.extend(quebrar(tokens(ln)))
    omitidas = 0
    if len(visuais) > MAX_LINES:
        omitidas = len(visuais) - (MAX_LINES - 1)
        visuais = visuais[:8] + [[(f"... ({omitidas} linhas omitidas; texto completo em {a.log}) ...", DIM, False)]] + \
                  visuais[8 + omitidas:]

    f, fb = ImageFont.truetype(FONT, SIZE), ImageFont.truetype(FONT_B, SIZE)
    cw = f.getlength("M")
    lh = SIZE + 5
    pad, topo, rodape = 14, 30, 26
    prompt = [[(f"{a.caso} ", (97, 175, 239), True), (f"{a.cwd} $ ", (152, 195, 121), True), (cmd, FG, True)]]
    pv = []
    for p in prompt:
        pv.extend(quebrar(p))
    todas = pv + visuais
    w = int(COLS * cw + 2 * pad)
    h = topo + pad + len(todas) * lh + pad + rodape
    img = Image.new("RGB", (w, max(h, 160)), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, topo], fill=BAR)
    titulo = f"{a.caso}  |  {a.start}  |  cap"
    d.text((pad, 7), titulo, font=f, fill=DIM)
    for i, cor in enumerate([(224, 108, 117), (229, 192, 123), (152, 195, 121)]):
        d.ellipse([w - 70 + i * 18, 9, w - 70 + i * 18 + 11, 20], fill=cor)
    y = topo + pad
    for ln in todas:
        x = pad
        for texto, cor, bold in ln:
            d.text((x, y), texto, font=fb if bold else f, fill=cor)
            x += cw * len(texto)
        y += lh
    ok = (66, 160, 90) if a.exit == 0 else (224, 108, 117)
    d.line([0, h - rodape, w, h - rodape], fill=BAR)
    d.text((pad, h - rodape + 6),
           f"exit={a.exit}  duracao={a.dur}s  sha256(saida)={sha[:16]}...  inicio={a.start}", font=f, fill=ok)
    img.save(a.out, "PNG", optimize=True)


if __name__ == "__main__":
    sys.exit(main())

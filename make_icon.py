from PIL import Image, ImageDraw
S = 4  # суперсэмплинг поверх 512px
im = Image.new("RGBA", (512*S, 512*S))
d = ImageDraw.Draw(im)
def P(c, *p): d.polygon([(x*S, y*S) for x, y in zip(p[::2], p[1::2])], fill=c)
def box(x0, y0, x1, y1): return [x0*S, y0*S, x1*S, y1*S]
BG, BLUE, DARK, STEEL, RED = "#13161b", "#3b82f6", "#2563c9", "#cbd5e1", "#ef4444"
d.rounded_rectangle(box(8, 8, 504, 504), 100*S, BG)
# череп в профиль, мордой вправо
P(BLUE, 70,205, 110,105, 205,58, 305,68, 372,130, 378,205, 420,268, 398,305, 280,312, 240,345, 180,330, 165,285, 100,268)
P(DARK, 70,205, 100,268, 165,285, 180,330, 190,250, 120,215)
P(STEEL, 110,105, 205,58, 305,68, 250,100, 160,120)
# нижняя челюсть
P(BLUE, 165,300, 225,375, 300,420, 385,412, 405,375, 300,375, 230,335, 195,290)
# зубы
for x in (290, 325, 360): P(STEEL, x,310, x+28,308, x+13,345)
for x in (305, 345): P(STEEL, x,377, x+28,377, x+14,343)
P(BG, 372,232, 398,268, 365,268)
P(BG, 205,75, 232,118, 212,132, 240,165, 224,162, 196,132, 215,115)
# линза-прицел
d.ellipse(box(232,150,352,270), fill=BG)
for r, c, w in ((66, "#3b82f655", 14), (56, STEEL, 9), (30, BLUE, 8)):
    d.ellipse(box(292-r,210-r,292+r,210+r), outline=c, width=w*S)
for a in ((289,132,295,172), (289,248,295,288), (214,207,254,213), (330,207,370,213)):
    d.rectangle(box(*a), fill=STEEL)
d.ellipse(box(282,200,302,220), fill="#e0f2fe")
# пиксельный жук в зубах
bug = ["#.....#", ".#...#.", "..###..", "#######", "..###..", "#######", "..###..", ".#...#."]
for j, row in enumerate(bug):
    for i, ch in enumerate(row):
        if ch == "#": d.rectangle(box(385+i*13, 307+j*9, 397+i*13, 315+j*9), fill=RED)
im = im.resize((512, 512), Image.LANCZOS)
im.save("icon.png")
im.save("icon.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])

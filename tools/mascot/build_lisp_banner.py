#!/usr/bin/env python3
"""Add a reusable procedural Lisp-carrying little-o layer to the original banner."""
from pathlib import Path
import runpy
from PIL import Image,ImageDraw
ROOT=Path(__file__).resolve().parents[2]
def main():
    im=Image.open(ROOT/'assets/little-o-workers.webp').convert('RGBA')
    atlas=Image.open(ROOT/'Olang_Mascot_little-o/little-o/final/spritesheet.webp').convert('RGBA')
    m=runpy.run_path(str(ROOT/'tools/mascot/build_readme_walk.py'))
    f=m['clean'](atlas.crop((0,208,192,416)))
    f=m['visor'](f,1,0,'O')
    f.thumbnail((159,172),Image.Resampling.NEAREST)
    x,y=47,0
    im.alpha_composite(f,(x,y))
    d=ImageDraw.Draw(im)
    bx=x+126;by=y+83;W,H,dep=138,78,17
    outline=(10,12,24,255);frame=(105,82,157,255);edge=(177,151,213,255);side=(58,48,90,255);face=(31,29,52,255)
    d.polygon([(bx,by),(bx+dep,by-dep),(bx+W+dep,by-dep),(bx+W,by)],fill=edge,outline=outline,width=4)
    d.polygon([(bx+W,by),(bx+W+dep,by-dep),(bx+W+dep,by+H-dep),(bx+W,by+H)],fill=side,outline=outline,width=4)
    d.rectangle((bx,by,bx+W,by+H),fill=frame,outline=outline,width=5)
    d.rectangle((bx+10,by+10,bx+W-10,by+H-15),fill=face,outline=edge,width=4)
    font={'L':['10000','10000','10000','10000','10000','10000','11111'],'I':['11111','00100','00100','00100','00100','00100','11111'],'S':['01111','10000','10000','01110','00001','00001','11110'],'P':['11110','10001','10001','11110','10000','10000','10000']}
    sc=4;tx=bx+(W-(4*6-1)*sc)//2;ty=by+17
    for k,ch in enumerate('LISP'):
        for yy,row in enumerate(font[ch]):
            for xx,v in enumerate(row):
                if v=='1':d.rectangle((tx+(k*6+xx)*sc,ty+yy*sc,tx+(k*6+xx+1)*sc-1,ty+(yy+1)*sc-1),fill=(247,227,191,255))
    for xx in range(bx+14,bx+W-12,14):d.rectangle((xx,by+H-9,xx+7,by+H-5),fill=(250,196,86,255))
    im.convert('RGB').save(ROOT/'assets/little-o-workers-lisp.webp',format='WEBP',lossless=True,method=4)
if __name__=='__main__':main()

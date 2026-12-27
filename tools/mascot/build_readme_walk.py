#!/usr/bin/env python3
"""Generate a transparent, README-width little-o walk loop from the original atlas.

Uses binary alpha and exterior-only cyan despill. The original atlas is never
changed. All motion and frame timing are procedural and editable.
Requires Pillow. Run from the repository root.
"""
from pathlib import Path
from PIL import Image, ImageDraw
import math

ROOT=Path(__file__).resolve().parents[2]
ATLAS=ROOT/'Olang_Mascot_little-o/little-o/final/spritesheet.webp'
OUT=ROOT/'assets/little-o-walk.gif'
WIDTH,HEIGHT=840,88
CELL_W,CELL_H=192,208
SPRITE_H=84
SPRITE_W=round(CELL_W*SPRITE_H/CELL_H)
MARGIN=3
STEP=12
DURATION_MS=95

def clean(frame):
    """Remove subpixel chroma fringe only at the exposed silhouette."""
    out=frame.copy(); p=out.load(); w,h=out.size
    for y in range(h):
        for x in range(w):
            r,g,b,a=p[x,y]
            p[x,y]=(0,0,0,0) if a<128 else (r,g,b,255)
    for _ in range(2):
        erase=[]
        for y in range(h):
            for x in range(w):
                r,g,b,a=p[x,y]
                if not a or not(g>125 and b>125 and r<0.5*min(g,b) and abs(g-b)<0.38*max(g,b)):
                    continue
                if any(p[xx,yy][3]==0 for xx,yy in ((x-1,y),(x+1,y),(x,y-1),(x,y+1)) if 0<=xx<w and 0<=yy<h):
                    erase.append((x,y))
        for x,y in erase:p[x,y]=(0,0,0,0)
    return out


# Calibrated per-pose eye coordinates in the original 192x208 atlas cells.
# Mirrored walk-left uses the same two anchors mirrored, glyphs stay upright.
EYES_RIGHT=[(108,121,59),(105,118,56),(107,120,61),(106,118,59),
            (107,120,61),(104,118,63),(105,118,62),(109,123,62)]
EYES_WAVE=[(80,93,61),(88,101,61),(90,103,62),(93,106,61)]
VISOR_GLYPHS={
    "C":["01110","10000","10000","10000","10000","10000","01110"],
    "?":["01110","10001","00001","00110","00100","00000","00100"],
    "!":["00100","00100","00100","00100","00100","00000","00100"],
    "O":["01110","10001","10001","10001","10001","10001","01110"],
    ">":["10000","01000","00100","00010","00100","01000","10000"],
    "+":["00000","00100","00100","11111","00100","00100","00000"],
}
def visor(frame,row,index,symbol):
    out=frame.copy()
    if row==3: l,r,eye_y=EYES_WAVE[index]
    else:
        l,r,eye_y=EYES_RIGHT[index]
        if row==2:l,r=CELL_W-1-r,CELL_W-1-l
    cx=(l+r)//2
    # Keep the helmet, face rim and everything outside the screen fixed.
    # Sample the dark glass surrounding the glyph instead of replacing the rim.
    colors=[]
    for y in range(eye_y-32,eye_y+2):
        for x in range(l-4,r+5):
            rr,gg,bb,aa=out.getpixel((x,y))
            if aa==255 and max(rr,gg,bb)<75:colors.append((rr,gg,bb))
    bg=tuple(sorted(v[i] for v in colors)[len(colors)//2] for i in range(3)) if colors else (24,31,35)
    d=ImageDraw.Draw(out)
    d.rectangle((l-4,eye_y-33,r+4,eye_y+2),fill=bg+(255,))
    glyph=VISOR_GLYPHS[symbol];scale=3
    x0=cx-(5*scale)//2;y0=eye_y-30
    for yy,rs in enumerate(glyph):
        for xx,val in enumerate(rs):
            if val=="1":d.rectangle((x0+xx*scale,y0+yy*scale,x0+(xx+1)*scale-1,y0+(yy+1)*scale-1),fill=(232,221,187,255))
    # Two fixed yellow eyes, deliberately low on the forehead; ALWAYS visible.
    for x in (l,r):
        d.rectangle((x-1,eye_y-1,x+1,eye_y+1),fill=(247,208,96,255))
        d.point((x,eye_y-1),fill=(255,240,166,255))
    return out


def gif_frame(frame):
    """Reserve palette index 255 for exact transparency."""
    rgb=frame.convert('RGB').quantize(colors=255,method=Image.Quantize.MEDIANCUT)
    palette=rgb.getpalette()
    rgb.putpalette((palette+[0]*768)[:768])
    invisible=frame.getchannel('A').point(lambda a:255 if a==0 else 0)
    rgb.paste(255,mask=invisible)
    rgb.info['transparency']=255
    return rgb

def main():
    atlas=Image.open(ATLAS).convert('RGBA')
    assert atlas.size==(1536,1872)
    poses={}
    for row,count in ((1,8),(2,8),(3,4)):
        poses[row]=[clean(atlas.crop((i*CELL_W,row*CELL_H,(i+1)*CELL_W,(row+1)*CELL_H))) for i in range(count)]
    left,right=MARGIN,WIDTH-SPRITE_W-MARGIN
    positions=list(range(left,right,STEP))+[right]
    timeline=[(1,i%8,x) for i,x in enumerate(positions)]
    timeline += [(3,i%4,right) for i in range(8)]
    timeline += [(2,i%8,x) for i,x in enumerate(reversed(positions))]
    timeline += [(3,i%4,left) for i in range(8)]
    rgba=[]
    for tick,(row,index,x) in enumerate(timeline):
        canvas=Image.new('RGBA',(WIDTH,HEIGHT),(0,0,0,0))
        symbol=('?','!','+','O')[(tick//12)%4] if row==3 else ('C','>','O','+','?')[(tick//12)%5]
        character=visor(poses[row][index],row,index,symbol).resize((SPRITE_W,SPRITE_H),Image.Resampling.NEAREST)
        canvas.alpha_composite(character,(x,HEIGHT-SPRITE_H))
        rgba.append(canvas)
    frames=[gif_frame(frame) for frame in rgba]
    OUT.parent.mkdir(exist_ok=True)
    frames[0].save(OUT,save_all=True,append_images=frames[1:],duration=DURATION_MS,loop=0,transparency=255,disposal=2,optimize=False)
    decoded=Image.open(OUT); assert decoded.size==(WIDTH,HEIGHT) and decoded.n_frames==len(frames)
    max_foreground=0
    boxes=[]
    for i,expected in enumerate(rgba):
        decoded.seek(i)
        alpha=decoded.convert('RGBA').getchannel('A')
        assert alpha.tobytes()==expected.getchannel('A').tobytes(), f'frame {i}: transparency/disposal changed'
        box=alpha.getbbox(); assert box is not None
        boxes.append(box)
        max_foreground=max(max_foreground,sum(1 for a in alpha.getdata() if a))
    assert max(b[0] for b in boxes)-min(b[0] for b in boxes)>WIDTH*0.7
    print(f'{decoded.n_frames} frames, {WIDTH}x{HEIGHT}, maximum foreground {max_foreground/(WIDTH*HEIGHT):.1%}; exact binary alpha/disposal verified')
    print(OUT.stat().st_size,'bytes')
if __name__=='__main__': main()

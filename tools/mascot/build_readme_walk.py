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

EYES_IDLE=[(81,94,61),(82,96,61),(84,98,61),(84,98,61),(82,95,61),(81,95,61)]
EYES_WORK=[(79,92,60),(88,101,60),(79,91,60),(81,93,60),(83,96,60),(85,98,61)]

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
    elif row==0:l,r,eye_y=EYES_IDLE[index]
    elif row==7:l,r,eye_y=EYES_WORK[index]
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


def draw_parcel(d,x,y):
    """A small reusable processing module in the courier's hand."""
    x,y=round(x),round(y)
    d.polygon([(x-7,y-5),(x+2,y-9),(x+9,y-5),(x,y-1)],fill=(244,194,95,255),outline=(77,55,43,255))
    d.polygon([(x-7,y-5),(x,y-1),(x,y+7),(x-7,y+3)],fill=(172,111,64,255),outline=(77,55,43,255))
    d.polygon([(x,y-1),(x+9,y-5),(x+9,y+3),(x,y+7)],fill=(126,79,49,255),outline=(77,55,43,255))
    d.point((x+4,y+1),fill=(255,236,145,255))

def station(d, active):
    """Pixel-art retro beige work console; faces the receiving worker."""
    x,y=WIDTH-56,HEIGHT-65
    dark=(47,39,42,255);beige=(204,180,140,255);light=(244,224,184,255)
    d.polygon([(x,y),(x+7,y-5),(x+50,y-5),(x+43,y)],fill=light,outline=dark)
    d.rectangle((x,y,x+43,y+59),fill=beige,outline=dark,width=2)
    d.polygon([(x+43,y),(x+50,y-5),(x+50,y+54),(x+43,y+59)],fill=(146,124,96,255),outline=dark)
    d.rectangle((x+5,y+6,x+37,y+27),fill=(22,29,31,255),outline=dark)
    for q in range(3):
        c=(244,208,97,255) if active and q%2==0 else (97,142,123,255)
        d.rectangle((x+9+q*8,y+13,x+12+q*8,y+17),fill=c)
    d.rectangle((x+4,y+30,x+34,y+44),fill=(42,38,39,255),outline=dark)
    d.rectangle((x+7,y+33,x+31,y+40),fill=(96,79,62,255))
    d.rectangle((x+7,y+49,x+37,y+53),fill=(157,137,109,255))
    d.rectangle((x+5,y+59,x+13,y+62),fill=dark)
    d.rectangle((x+31,y+59,x+39,y+62),fill=dark)

def source_pad(d):
    x,y=8,HEIGHT-16
    dark=(56,45,42,255)
    d.polygon([(x,y),(x+8,y-6),(x+42,y-6),(x+36,y)],fill=(230,206,166,255),outline=dark)
    d.rectangle((x,y,x+36,y+5),fill=(163,138,107,255),outline=dark)
    d.polygon([(x+36,y),(x+42,y-6),(x+42,y-1),(x+36,y+5)],fill=(131,112,93,255),outline=dark)
    d.rectangle((x+6,y+1,x+9,y+2),fill=(108,224,163,255))

def lerp(a,b,t):
    return tuple(round(x+(y-x)*t) for x,y in zip(a,b))

def main():
    atlas=Image.open(ATLAS).convert('RGBA')
    assert atlas.size==(1536,1872)
    poses={}
    for row,count in ((0,6),(1,8),(2,8),(7,6)):
        poses[row]=[clean(atlas.crop((i*CELL_W,row*CELL_H,(i+1)*CELL_W,(row+1)*CELL_H))) for i in range(count)]
    worker_x=WIDTH-135
    left,right=28,worker_x-SPRITE_W-12
    positions=list(range(left,right,STEP))+[right]
    source_box=(39,HEIGHT-27)
    hand=lambda x:(x+SPRITE_W-13,HEIGHT-34)
    receiving=(worker_x+18,HEIGHT-36)
    slot=(WIDTH-34,HEIGHT-28)
    timeline=[]
    # A single parcel exists in each phase; it is consumed before a new one appears.
    for i in range(8):timeline.append(('pickup',0,i%6,left,lerp(source_box,hand(left),i/7)))
    for i,x in enumerate(positions):timeline.append(('carry',1,i%8,x,hand(x)))
    for i in range(8):timeline.append(('handoff',0,i%6,right,lerp(hand(right),receiving,i/7)))
    for i in range(8):timeline.append(('insert',0,i%6,right,lerp(receiving,slot,i/7)))
    for i in range(8):timeline.append(('process',0,i%6,right,None))
    for i,x in enumerate(reversed(positions)):timeline.append(('return',2,i%8,x,source_box))
    assert timeline[0][4]==timeline[-1][4]==source_box
    assert timeline[-1][3]==timeline[0][3]==left
    assert all(t[4] is None for t in timeline if t[0]=='process')
    assert all(t[4]==source_box for t in timeline if t[0]=='return')
    rgba=[]
    for tick,(phase,row,index,x,cargo) in enumerate(timeline):
        canvas=Image.new('RGBA',(WIDTH,HEIGHT),(0,0,0,0))
        d=ImageDraw.Draw(canvas);source_pad(d);station(d,phase in ('insert','process'))
        symbol={'pickup':'?','carry':'C','handoff':'+','insert':'+','process':'O','return':'>'}[phase]
        character=visor(poses[row][index],row,index,symbol).resize((SPRITE_W,SPRITE_H),Image.Resampling.NEAREST)
        working=phase in ('return','pickup','carry','insert','process')
        srow=7 if working else 0;sindex=(tick//2)%6
        other=visor(poses[srow][sindex],srow,sindex,'+' if phase in ('handoff','insert','process') else '?').resize((SPRITE_W,SPRITE_H),Image.Resampling.NEAREST)
        canvas.alpha_composite(character,(x,HEIGHT-SPRITE_H))
        canvas.alpha_composite(other,(worker_x,HEIGHT-SPRITE_H))
        if cargo is not None:draw_parcel(ImageDraw.Draw(canvas),*cargo)
        rgba.append(canvas)
    frames=[gif_frame(frame) for frame in rgba]
    OUT.parent.mkdir(exist_ok=True)
    frames[0].save(OUT,save_all=True,append_images=frames[1:],duration=DURATION_MS,loop=0,transparency=255,disposal=2,optimize=False)
    decoded=Image.open(OUT); assert decoded.size==(WIDTH,HEIGHT) and decoded.n_frames==len(frames)
    max_foreground=0
    for i,expected in enumerate(rgba):
        decoded.seek(i)
        alpha=decoded.convert('RGBA').getchannel('A')
        assert alpha.tobytes()==expected.getchannel('A').tobytes(), f'frame {i}: transparency/disposal changed'
        max_foreground=max(max_foreground,sum(1 for a in alpha.getdata() if a))
    print(f'{decoded.n_frames} frames, {WIDTH}x{HEIGHT}, maximum foreground {max_foreground/(WIDTH*HEIGHT):.1%}; binary alpha/disposal and single parcel lifecycle verified')
    print('Timeline: pickup, carry, handoff, insert, process, return')
    print(OUT.stat().st_size,'bytes')

if __name__=='__main__': main()

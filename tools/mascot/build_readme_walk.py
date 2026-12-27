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



BOX=28
def module(d,cx,cy,front_only=False):
    """Front face has exactly BOX by BOX pixels, matching the receiving bay."""
    x,y=round(cx)-BOX//2,round(cy)-BOX//2
    dep=4
    dark=(65,45,41,255); gold=(241,197,103,255)
    if not front_only:
        d.polygon([(x,y),(x+dep,y-dep),(x+BOX+dep-1,y-dep),(x+BOX-1,y)],fill=(246,221,160,255),outline=dark)
        d.polygon([(x+BOX-1,y),(x+BOX+dep-1,y-dep),(x+BOX+dep-1,y+BOX-dep-1),(x+BOX-1,y+BOX-1)],fill=(125,82,53,255),outline=dark)
    d.rectangle((x,y,x+BOX-1,y+BOX-1),fill=(171,127,75,255),outline=dark,width=2)
    d.rectangle((x+4,y+4,x+BOX-5,y+BOX-5),fill=(54,61,66,255),outline=gold)
    for i in range(3):d.rectangle((x+7+i*5,y+10,x+9+i*5,y+13),fill=gold)
    d.line((x+6,y+BOX-7,x+BOX-7,y+BOX-7),fill=(231,187,90,255),width=2)

def machine(d,active):
    """A server with a square, bay-sized opening and an upper control panel."""
    x,y=WIDTH-57,HEIGHT-77
    dark=(47,39,42,255);beige=(204,180,140,255);light=(244,224,184,255)
    d.polygon([(x,y),(x+7,y-5),(x+49,y-5),(x+42,y)],fill=light,outline=dark)
    d.rectangle((x,y,x+42,y+73),fill=beige,outline=dark,width=2)
    d.polygon([(x+42,y),(x+49,y-5),(x+49,y+68),(x+42,y+73)],fill=(146,124,96,255),outline=dark)
    d.rectangle((x+5,y+7,x+36,y+28),fill=(22,29,31,255),outline=dark)
    for q in range(3):
        c=(244,208,97,255) if active and q%2==0 else (97,142,123,255)
        d.rectangle((x+8+q*9,y+13,x+12+q*9,y+17),fill=c)
    d.rectangle((x+7,y+34,x+7+BOX-1,y+34+BOX-1),fill=(30,32,35,255),outline=dark)
    d.rectangle((x+8,y+35,x+7+BOX-2,y+34+BOX-2),outline=(100,88,73,255))
    d.rectangle((x+4,y+73,x+13,y+76),fill=dark);d.rectangle((x+31,y+73,x+39,y+76),fill=dark)
    return (x+7+BOX//2,y+34+BOX//2)

def source_pad(d):
    x,y=6,HEIGHT-13;dark=(56,45,42,255)
    d.polygon([(x,y),(x+8,y-6),(x+42,y-6),(x+36,y)],fill=(230,206,166,255),outline=dark)
    d.rectangle((x,y,x+36,y+5),fill=(163,138,107,255),outline=dark)
    d.polygon([(x+36,y),(x+42,y-6),(x+42,y-1),(x+36,y+5)],fill=(131,112,93,255),outline=dark)

def lerp(a,b,t):return tuple(round(x+(y-x)*t) for x,y in zip(a,b))

def held_body(frame):
    """Editable forearm separation: remove hanging forearms, retain suit and upper arms."""
    out=frame.copy();d=ImageDraw.Draw(out)
    d.polygon([(28,103),(57,105),(58,137),(54,166),(25,166),(25,131)],fill=(0,0,0,0))
    d.polygon([(124,103),(160,104),(164,136),(161,165),(126,165),(124,137)],fill=(0,0,0,0))
    # Removed arm pixels sometimes leave tiny disconnected fragments; retain only
    # the main connected suit silhouette. The procedural hands are drawn later.
    px=out.load();remaining={(x,y) for y in range(out.height) for x in range(out.width) if px[x,y][3]}
    components=[]
    while remaining:
        seed=remaining.pop();stack=[seed];component=[seed]
        while stack:
            x,y=stack.pop()
            for q in ((x-1,y),(x+1,y),(x,y-1),(x,y+1)):
                if q in remaining:remaining.remove(q);component.append(q);stack.append(q)
        components.append(component)
    if components:
        main=max(components,key=len)
        for component in components:
            if component is not main:
                for x,y in component:px[x,y]=(0,0,0,0)
    return out

def arms(d,x,y,target,side=False):
    """Two articulated pixel-arm paths reach the module; all paths remain exterior."""
    bx,by=target
    dark=(46,36,38,255);base=(203,176,136,255);shine=(246,226,188,255)
    for sx,sign in [(x+22,-1),(x+SPRITE_W-23,1)]:
        shoulder=(sx,y+36)
        elbow=(sx+sign*4,y+49)
        grip=(bx+sign*(BOX//2-1),by+4)
        if side:elbow=(max(sx,x+42),y+46)
        pts=[shoulder,elbow,grip]
        d.line(pts,fill=dark,width=9,joint='curve')
        d.line(pts,fill=base,width=6,joint='curve')
        d.line([(elbow[0],elbow[1]-1),(grip[0],grip[1]-1)],fill=shine,width=2)
    return [(bx-BOX//2+1,by+4),(bx+BOX//2-1,by+4)]

def gloves(d,points):
    for x,y in points:
        d.rectangle((x-3,y-3,x+3,y+3),fill=(47,36,37,255))
        d.rectangle((x-2,y-2,x+2,y+2),fill=(235,213,173,255))
        d.point((x-1,y-2),fill=(255,244,215,255))

def main():
    atlas=Image.open(ATLAS).convert('RGBA');assert atlas.size==(1536,1872)
    poses={}
    for row,count in ((0,6),(1,8),(2,8),(7,6)):
        poses[row]=[clean(atlas.crop((i*CELL_W,row*CELL_H,(i+1)*CELL_W,(row+1)*CELL_H))) for i in range(count)]
    worker_x=WIDTH-122
    left,right=32,worker_x-SPRITE_W+6
    positions=list(range(left,right,STEP))+[right]
    source_box=(37,HEIGHT-29)
    hand=lambda x:(x+SPRITE_W//2,HEIGHT-37)
    receiving=hand(worker_x)
    slot=(WIDTH-57+7+BOX//2,HEIGHT-77+34+BOX//2)
    timeline=[]
    for i in range(8):timeline.append(('pickup',left,lerp(source_box,hand(left),i/7),i))
    for i,x in enumerate(positions):timeline.append(('carry',x,hand(x),i))
    for i in range(12):timeline.append(('handoff',right,lerp(hand(right),receiving,i/11),i))
    for i in range(14):timeline.append(('insert',right,lerp(receiving,slot,i/13),i))
    for i in range(8):timeline.append(('process',right,None,i))
    for i,x in enumerate(reversed(positions)):timeline.append(('return',x,source_box,i))
    assert timeline[0][2]==timeline[-1][2]==source_box
    assert timeline[-1][1]==timeline[0][1]==left
    assert all(t[2] is None for t in timeline if t[0]=='process')
    assert slot[0]-BOX//2==WIDTH-57+7 and slot[1]-BOX//2==HEIGHT-77+34
    held={ch:held_body(visor(poses[0][0],0,0,ch)) for ch in ('C','+','?')}
    rgba=[];top=HEIGHT-SPRITE_H
    for tick,(phase,x,cargo,j) in enumerate(timeline):
        canvas=Image.new('RGBA',(WIDTH,HEIGHT),(0,0,0,0));d=ImageDraw.Draw(canvas)
        source_pad(d);assert machine(d,phase in ('insert','process'))==slot
        carrier=(phase in ('pickup','carry') or (phase=='handoff' and j<6))
        receiver=(phase=='insert' or (phase=='handoff' and j>=6))
        # Carrying with both arms is a front-facing procedural pose, with bob and
        # articulated forearms from source geometry. Return uses the original run cycle.
        if carrier:
            raw=held['C' if phase=='carry' else '+']
            char=raw.resize((SPRITE_W,SPRITE_H),Image.Resampling.NEAREST)
            bob=int(j%4==0 and phase=='carry');canvas.alpha_composite(char,(x,top-bob))
        else:
            row=2 if phase=='return' else 0;idx=j%len(poses[row])
            char=visor(poses[row][idx],row,idx,'>' if row==2 else 'O').resize((SPRITE_W,SPRITE_H),Image.Resampling.NEAREST)
            canvas.alpha_composite(char,(x,top));bob=0
        # Receiver turns toward the square bay for insertion, then works the controls.
        if receiver:
            raw=held['+']
        else:
            raw=held['+' if phase=='process' else '?']
        work=raw.resize((SPRITE_W,SPRITE_H),Image.Resampling.NEAREST)
        canvas.alpha_composite(work,(worker_x,top))
        d=ImageDraw.Draw(canvas);grips=[]
        if carrier and cargo:grips.extend(arms(d,x,top-bob,cargo))
        if receiver and cargo:grips.extend(arms(d,worker_x,top,cargo,side=phase=='insert'))
        if not receiver:
            # Keep left arm folded in toward the torso, right arm reaches the live control.
            sx=worker_x+SPRITE_W-23;sy=top+36;control=(WIDTH-44,HEIGHT-58+(j%2))
            d.line([(sx,sy),(worker_x+SPRITE_W-10,top+46),control],fill=(46,36,38,255),width=9)
            d.line([(sx,sy),(worker_x+SPRITE_W-10,top+46),control],fill=(203,176,136,255),width=6)
            d.line([(worker_x+22,sy),(worker_x+24,top+52),(worker_x+36,top+54)],fill=(46,36,38,255),width=9)
            d.line([(worker_x+22,sy),(worker_x+24,top+52),(worker_x+36,top+54)],fill=(203,176,136,255),width=6)
            gloves(d,[control,(worker_x+36,top+54)])
        if cargo is not None:
            aligned=phase=='insert' and j>=11
            module(d,*cargo,front_only=aligned)
        gloves(d,grips)
        rgba.append(canvas)
    frames=[gif_frame(frame) for frame in rgba];OUT.parent.mkdir(exist_ok=True)
    frames[0].save(OUT,save_all=True,append_images=frames[1:],duration=DURATION_MS,loop=0,transparency=255,disposal=2,optimize=False)
    decoded=Image.open(OUT);assert decoded.size==(WIDTH,HEIGHT) and decoded.n_frames==len(frames)
    max_foreground=0
    for i,expected in enumerate(rgba):
        decoded.seek(i);alpha=decoded.convert('RGBA').getchannel('A')
        assert alpha.tobytes()==expected.getchannel('A').tobytes(),f'frame {i}: transparency/disposal changed'
        max_foreground=max(max_foreground,sum(1 for a in alpha.getdata() if a))
    print(f'{decoded.n_frames} frames, {WIDTH}x{HEIGHT}, foreground {max_foreground/(WIDTH*HEIGHT):.1%}; alpha disposal, single parcel lifecycle and {BOX}px square bay verified')
    print(OUT.stat().st_size,'bytes')

if __name__=='__main__': main()

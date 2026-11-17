from pathlib import Path
import re, math
from PIL import Image, ImageDraw, ImageOps

ROOT = Path(__file__).resolve().parents[1]
SCALE = 80

def render(path):
    x=y=0.; width=.1; mode='G01'; widths={}; primitives=[]
    for raw in path.read_text().splitlines():
        line=raw.strip().rstrip('*')
        m=re.match(r'%ADD(\d+)C,([\d.]+)',line)
        if m: widths[int(m[1])]=float(m[2]);continue
        if line in ('G01','G02','G03'):mode=line;continue
        m=re.fullmatch(r'D(\d+)',line)
        if m:width=widths.get(int(m[1]),.1);continue
        if not line.startswith(('X','Y')):continue
        vals={k:int(v)/1e6 for k,v in re.findall(r'([XYIJ])(-?\d+)',line)}
        nx,ny=vals.get('X',x),vals.get('Y',y)
        d=int(re.search(r'D(\d+)',line).group(1))
        if d==1:
            if mode in ('G02','G03') and ('I' in vals or 'J' in vals):
                cx,cy=x+vals.get('I',0),y+vals.get('J',0)
                r=math.hypot(x-cx,y-cy)
                primitives.append(('circle',cx-r,cy-r,cx+r,cy+r,width))
            else:primitives.append(('line',x,y,nx,ny,width))
        elif d==3:primitives.append(('circle',nx-width/2,ny-width/2,nx+width/2,ny+width/2,width))
        x,y=nx,ny
    if not primitives:
        print(f'{path.name}: no drawn primitives')
        return
    xs=[p[i] for p in primitives for i in (1,3)];ys=[p[i] for p in primitives for i in (2,4)]
    x0,x1,y0,y1=min(xs)-1,max(xs)+1,min(ys)-1,max(ys)+1
    im=Image.new('RGB',(round((x1-x0)*SCALE),round((y1-y0)*SCALE)),'white');dr=ImageDraw.Draw(im)
    for kind,a,b,c,d,w in primitives:
        bbox=((a-x0)*SCALE,(y1-d)*SCALE,(c-x0)*SCALE,(y1-b)*SCALE)
        if kind=='circle':dr.ellipse(bbox,outline='black',width=max(1,round(w*SCALE)))
        else:dr.line(((a-x0)*SCALE,(y1-b)*SCALE,(c-x0)*SCALE,(y1-d)*SCALE),fill='black',width=max(1,round(w*SCALE)))
    output=Path(__file__).parent/(path.stem+'.png');im.save(output)
    ImageOps.mirror(im).save(output.with_stem(output.stem+'-mirrored'))
    print(output)

for name in ('F_Silkscreen','B_Silkscreen','F_Fab','B_Fab'):
    p=ROOT/'flight_control_board'/f'HadesMicro-{name}.gbr'
    if p.exists():render(p)

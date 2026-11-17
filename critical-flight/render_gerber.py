#!/usr/bin/env python3
"""Small offline renderer for the linear Gerber data used in this puzzle.

Supports C/R/O flashes, stroked paths, arcs and filled region contours.
This is for visual inspection, not manufacturing validation.
"""
from pathlib import Path
import math
import re
import sys

from PIL import Image, ImageDraw

ROOT = Path(__file__).parent
SCALE = 55
PAD = 40


def render(path: Path) -> Path:
    lines = [line.strip().strip("%").rstrip("*") for line in path.read_text().splitlines()]
    xs = [int(v) / 1e6 for line in lines if not line.startswith(("G04", "AD")) for v in re.findall(r"X(-?\d+)", line)]
    ys = [int(v) / 1e6 for line in lines if not line.startswith(("G04", "AD")) for v in re.findall(r"Y(-?\d+)", line)]
    xmin, xmax, ymin, ymax = min(xs), max(xs), min(ys), max(ys)
    image = Image.new("RGB", (round((xmax-xmin)*SCALE)+2*PAD, round((ymax-ymin)*SCALE)+2*PAD), "black")
    draw = ImageDraw.Draw(image)
    def px(point):
        return (round((point[0]-xmin)*SCALE)+PAD, round((ymax-point[1])*SCALE)+PAD)
    apertures = {}
    x = y = 0.0
    aperture = 10
    mode = 1
    color = "white"
    regions = None
    for line in lines:
        if not line or line.startswith("G04"):
            continue
        match = re.match(r"ADD(\d+)([CRO]),([0-9.X]+)", line)
        if match:
            values = [float(v) for v in match[3].split("X")]
            apertures[int(match[1])] = (match[2], values)
            continue
        if line == "LPD": color = "white"; continue
        if line == "LPC": color = "black"; continue
        if line == "G36": regions = []; continue
        if line == "G37":
            if regions:
                for polygon in regions:
                    if len(polygon) > 2: draw.polygon([px(p) for p in polygon], fill=color)
            regions = None
            continue
        if line in {"G01", "G02", "G03"}:
            mode = int(line[-1]); continue
        match = re.fullmatch(r"D(\d+)", line)
        if match and int(match[1]) >= 10: aperture = int(match[1]); continue
        op = re.search(r"D0?([123])$", line)
        if not op or not re.search(r"[XY]-?\d", line): continue
        fields = {k: int(v)/1e6 for k,v in re.findall(r"([XYIJ])(-?\d+)", line)}
        end = (fields.get("X",x), fields.get("Y",y))
        kind, sizes = apertures.get(aperture, ("C",[0.1]))
        if op[1] == "1":
            points = [(x,y),end]
            if mode in {2,3} and ("I" in fields or "J" in fields):
                center=(x+fields.get("I",0),y+fields.get("J",0))
                radius=math.hypot(x-center[0],y-center[1])
                start=math.atan2(y-center[1],x-center[0])
                stop=math.atan2(end[1]-center[1],end[0]-center[0])
                if mode == 2:
                    while stop >= start-1e-10: stop -= 2*math.pi
                else:
                    while stop <= start+1e-10: stop += 2*math.pi
                steps=max(8,round(abs(stop-start)*radius*SCALE/3))
                points=[(center[0]+radius*math.cos(start+(stop-start)*i/steps),center[1]+radius*math.sin(start+(stop-start)*i/steps)) for i in range(steps+1)]
            if regions is not None:
                if not regions:regions.append([(x,y)])
                regions[-1].extend(points[1:])
            else:
                draw.line([px(p) for p in points],fill=color,width=max(1,round(sizes[0]*SCALE)))
        elif op[1] == "2" and regions is not None:
            regions.append([end])
        elif op[1] == "3":
            cx,cy=px(end)
            w,h=round(sizes[0]*SCALE),round((sizes[1] if len(sizes)>1 else sizes[0])*SCALE)
            box=(cx-w//2,cy-h//2,cx+(w+1)//2,cy+(h+1)//2)
            if kind=="C":draw.ellipse(box,fill=color)
            elif kind=="O":draw.rounded_rectangle(box,radius=min(w,h)//2,fill=color)
            else:draw.rectangle(box,fill=color)
        x,y=end
    target=ROOT/(path.stem+".png")
    image.save(target)
    print(target)
    return target


if __name__ == "__main__":
    for argument in sys.argv[1:]:render(Path(argument))

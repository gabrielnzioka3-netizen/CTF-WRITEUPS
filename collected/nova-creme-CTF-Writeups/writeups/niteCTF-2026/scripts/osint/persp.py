import numpy as np
from PIL import Image
import sys

def perspective(im, yaw_deg, pitch_deg=0, hfov_deg=75, w=1200, h=800):
    W, H = im.size
    arr = np.asarray(im)
    yaw = np.deg2rad(yaw_deg)
    pitch = np.deg2rad(pitch_deg)
    hfov = np.deg2rad(hfov_deg)
    vfov = hfov * h / w
    x = (np.arange(w) - w / 2 + 0.5) / (w / 2) * np.tan(hfov / 2)
    y = (h / 2 - np.arange(h) - 0.5) / (h / 2) * np.tan(vfov / 2)
    xx, yy = np.meshgrid(x, y)
    # camera-space direction: (right, up, forward)
    zz = np.ones_like(xx)
    # rotate pitch (around x axis)
    cp, sp = np.cos(pitch), np.sin(pitch)
    y1 = yy * cp + zz * sp
    z1 = -yy * sp + zz * cp
    # rotate yaw around up axis: forward direction yaw from pano center
    cy, sy = np.cos(yaw), np.sin(yaw)
    dx = xx * cy + z1 * sy
    dz = -xx * sy + z1 * cy
    lon = np.arctan2(dx, dz)
    lat = np.arctan2(y1, np.sqrt(xx**2 + z1**2))
    u = ((lon / (2 * np.pi) + 0.5) * W) % W
    v = np.clip((0.5 - lat / np.pi) * H, 0, H - 1).astype(int)
    u0 = u.astype(int) % W
    u1 = (u0 + 1) % W
    fu = u - u0
    a = arr[v, u0].astype(float)
    b = arr[v, u1].astype(float)
    out = (a * (1 - fu[..., None]) + b * fu[..., None]).astype(np.uint8)
    return Image.fromarray(out)

if __name__ == "__main__":
    src = sys.argv[1]
    prefix = sys.argv[2]
    im = Image.open(src).convert("RGB")
    for yaw in range(0, 360, 45):
        perspective(im, yaw).save(f"{prefix}_y{yaw:03d}.jpg", quality=90)

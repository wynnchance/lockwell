import { deflateSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const outDir = join(__dirname, "..", "public", "icons");
mkdirSync(outDir, { recursive: true });

function crc32(buffer) {
  let crc = 0xffffffff;
  for (const byte of buffer) {
    crc ^= byte;
    for (let i = 0; i < 8; i += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const typeBuf = Buffer.from(type);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])));
  return Buffer.concat([length, typeBuf, data, crc]);
}

function encodePng(width, height, rgba) {
  const raw = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (width * 4 + 1);
    raw[rowStart] = 0;
    rgba.copy(raw, rowStart + 1, y * width * 4, (y + 1) * width * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

function setPixel(rgba, size, x, y, color) {
  if (x < 0 || y < 0 || x >= size || y >= size) return;
  const i = (y * size + x) * 4;
  rgba[i] = color[0];
  rgba[i + 1] = color[1];
  rgba[i + 2] = color[2];
  rgba[i + 3] = color[3];
}

function fillRoundedRect(rgba, size, x, y, w, h, r, color) {
  for (let py = y; py < y + h; py += 1) {
    for (let px = x; px < x + w; px += 1) {
      const dx = px < x + r ? x + r - px : px > x + w - r ? px - (x + w - r) : 0;
      const dy = py < y + r ? y + r - py : py > y + h - r ? py - (y + h - r) : 0;
      if (dx * dx + dy * dy <= r * r) {
        setPixel(rgba, size, px, py, color);
      }
    }
  }
}

function fillCircle(rgba, size, cx, cy, radius, color) {
  const r2 = radius * radius;
  for (let y = cy - radius; y <= cy + radius; y += 1) {
    for (let x = cx - radius; x <= cx + radius; x += 1) {
      const dx = x - cx;
      const dy = y - cy;
      if (dx * dx + dy * dy <= r2) {
        setPixel(rgba, size, x, y, color);
      }
    }
  }
}

function drawIcon(size, maskable) {
  const rgba = Buffer.alloc(size * size * 4);
  const bg = [15, 110, 86, 255];
  const inner = [18, 130, 102, 255];
  const cream = [244, 239, 228, 255];
  const gold = [196, 163, 90, 255];
  const pad = maskable ? Math.round(size * 0.08) : 0;
  const radius = maskable ? Math.round(size * 0.18) : Math.round(size * 0.22);

  for (let i = 0; i < rgba.length; i += 4) {
    rgba[i] = bg[0];
    rgba[i + 1] = bg[1];
    rgba[i + 2] = bg[2];
    rgba[i + 3] = 255;
  }
  fillRoundedRect(rgba, size, pad, pad, size - pad * 2, size - pad * 2, radius, bg);
  fillRoundedRect(
    rgba,
    size,
    pad + Math.round(size * 0.05),
    pad + Math.round(size * 0.05),
    size - pad * 2 - Math.round(size * 0.1),
    size - pad * 2 - Math.round(size * 0.1),
    Math.round(radius * 0.85),
    inner,
  );

  const cx = Math.round(size / 2);
  const bodyW = Math.round(size * 0.42);
  const bodyH = Math.round(size * 0.32);
  const bodyX = Math.round(cx - bodyW / 2);
  const bodyY = Math.round(size * 0.46);
  const shackleR = Math.round(size * 0.13);
  const shackleCy = bodyY;
  fillCircle(rgba, size, cx, shackleCy, shackleR, cream);
  fillCircle(rgba, size, cx, shackleCy, Math.round(shackleR * 0.55), inner);
  fillRoundedRect(rgba, size, bodyX, bodyY, bodyW, bodyH, Math.round(size * 0.04), cream);
  fillCircle(rgba, size, cx, Math.round(size * 0.60), Math.round(size * 0.035), gold);
  fillRoundedRect(
    rgba,
    size,
    cx - Math.round(size * 0.016),
    Math.round(size * 0.60),
    Math.round(size * 0.032),
    Math.round(size * 0.08),
    Math.round(size * 0.016),
    gold,
  );
  return encodePng(size, size, rgba);
}

writeFileSync(join(outDir, "icon-192.png"), drawIcon(192, false));
writeFileSync(join(outDir, "icon-512.png"), drawIcon(512, false));
writeFileSync(join(outDir, "icon-maskable-512.png"), drawIcon(512, true));
writeFileSync(join(outDir, "apple-touch-icon.png"), drawIcon(180, false));
console.log("Wrote Lockwell icons");

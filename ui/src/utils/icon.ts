const prefix = 'data:image/png;base64,';

// Bound both the encoded input and the bitmap before handing it to WebView2.
export function pngSource(value: string | null) {
  if (typeof value !== 'string' || value.length > 1_398_104 + prefix.length) return;
  const payload = value.startsWith(prefix) ? value.slice(prefix.length) : value;
  if (!payload.startsWith('iVBORw0KGgo') || payload.length % 4 !== 0) return;
  let bytes: string;
  try {
    bytes = atob(payload);
  } catch {
    return;
  }
  // atob accepts whitespace and non-canonical padding.
  if (btoa(bytes) !== payload || bytes.length > 1024 * 1024) return;
  const uint32 = (i: number) =>
    bytes.charCodeAt(i) * 0x1000000 +
    bytes.charCodeAt(i + 1) * 0x10000 +
    bytes.charCodeAt(i + 2) * 256 +
    bytes.charCodeAt(i + 3);
  if (!bytes.startsWith('\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR') || bytes.length < 58) return;
  const width = uint32(16),
    height = uint32(20);
  if (!width || !height || width > 1024 || height > 1024) return;

  // Require a complete, static PNG container with image data and no trailing bytes.
  let hasPixels = false;
  for (let i = 33; i + 12 <= bytes.length;) {
    const length = uint32(i);
    const type = bytes.slice(i + 4, i + 8);
    if (type === 'IHDR' || type === 'acTL' || !/^[a-z]{4}$/i.test(type)) return;
    if (type === 'IDAT' && length > 0) hasPixels = true;
    if (type === 'IEND') {
      if (hasPixels && length === 0 && i + 12 === bytes.length && uint32(i + 8) === 0xae426082)
        return prefix + payload;
      return;
    }
    i += 12 + length;
  }
}

export const BLOB = 4 * 1024 * 1024;
export const FIELD = 64 * 1024;
export const VECTOR = 38 + 256 * 12;
export const HISTORY = 256 * 32;
export const encoded = (bytes: number) => Math.ceil(bytes / 3) * 4;

export function fits(text: string, cap: number) {
  if (text.length > cap) return false;
  let total = 0;
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit < 128) total++;
    else if (unit < 2048) total += 2;
    else if (unit >= 0xd800 && unit <= 0xdfff) {
      if (unit > 0xdbff || ++i === text.length) return false;
      const low = text.charCodeAt(i);
      if (low < 0xdc00 || low > 0xdfff) return false;
      total += 4;
    } else total += 3;
    if (total > cap) return false;
  }
  return true;
}

export function parsePoints(text: string, editing = false) {
  if (!fits(text, HISTORY)) throw Error("History limit");
  const points = [];
  let count = 0;
  for (const [token] of text.matchAll(/\S+/g)) {
    if (++count > 256 || token.length > 31) throw Error("History limit");
    if (editing) continue;
    const match = /^(\d{1,20}):(\d{1,10})$/.exec(token);
    if (
      !match ||
      Number(match[2]) > 2147483647 ||
      BigInt(match[1]) >= 18446744073709551615n
    )
      throw Error("Invalid history");
    points.push({ peer: match[1], counter: Number(match[2]) });
  }
  return points;
}

// Only the clipboard representation is textual. IPC always carries bytes.
export function packetFits(text: string, cap: number) {
  if (text.length > encoded(cap) || /[^A-Za-z0-9+/=]/.test(text)) return false;
  const padding = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
  return (
    !text.slice(0, text.length - padding).includes("=") &&
    Math.floor(((text.length - padding) * 3) / 4) <= cap
  );
}

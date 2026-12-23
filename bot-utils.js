export function parseAllowedIds(value) {
  return new Set(String(value || "").split(",").map((entry) => entry.trim()).filter(Boolean));
}

export function normalizePublicUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error("Please send a valid HTTP or HTTPS website URL."); }
  if (!["http:", "https:"].includes(url.protocol) || !url.hostname || url.username || url.password) throw new Error("Please send a valid HTTP or HTTPS website URL.");
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host === "::1" || host === "::" || /^fe[89a-f][0-9a-f]:/.test(host) || host.startsWith("fc") || host.startsWith("fd") || host.startsWith("::ffff:")) throw new Error("Private and localhost URLs cannot be audited.");
  const octets = host.split(".").map(Number);
  if (octets.length === 4 && octets.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
    if (octets[0] === 10 || octets[0] === 127 || octets[0] === 0 || octets[0] === 169 && octets[1] === 254 || octets[0] === 192 && octets[1] === 168 || octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) throw new Error("Private and localhost URLs cannot be audited.");
  }
  url.hash = "";
  return url.toString();
}

export function makeCallbackData(mode, token) {
  if (!["quick", "full", "full_fix"].includes(mode) || !/^[a-f0-9]{12}$/.test(token)) throw new Error("Invalid audit callback data.");
  const value = `audit:${mode}:${token}`;
  if (Buffer.byteLength(value, "utf8") >= 64) throw new Error("Audit callback data exceeds Telegram's limit.");
  return value;
}

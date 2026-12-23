import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

const REDIS_URL = String(process.env.UPSTASH_REDIS_REST_URL || "").replace(/\/$/, "");
const REDIS_TOKEN = String(process.env.UPSTASH_REDIS_REST_TOKEN || "");
const REDIS_KEY = "nexaura:free_audit_usage";
const STORE_PATH = process.env.FREE_AUDIT_STORE_PATH || path.join(tmpdir(), "nexaura-free-users.json");
const REDIS_ENABLED = Boolean(REDIS_URL && REDIS_TOKEN);
let localStore = {};
let localLoadPromise;
let localSaveQueue = Promise.resolve();
let localSaveSequence = 0;

console.log(REDIS_ENABLED
  ? "[NEXAURA] Free-audit persistence: Upstash Redis."
  : `[NEXAURA] Free-audit persistence: local temp file at ${STORE_PATH}. Counts reset on Render restarts/redeploys.`);

function normalizeUsage(value) {
  const quick = Number.isFinite(Number(value?.quick)) ? Math.max(0, Math.floor(Number(value.quick))) : 0;
  const full = Number.isFinite(Number(value?.full)) ? Math.max(0, Math.floor(Number(value.full))) : 0;
  return { quick, full };
}

export function summarizeFreeAuditUsage(value) {
  const { quick, full } = normalizeUsage(value);
  const creditsUsed = quick + full * 2;
  const remainingCredits = Math.max(0, 2 - creditsUsed);
  return { quick, full, creditsUsed, remainingCredits, canQuick: remainingCredits >= 1, canFull: remainingCredits >= 2, exhausted: remainingCredits === 0 };
}

async function ensureLocalLoaded() {
  if (!localLoadPromise) {
    localLoadPromise = readFile(STORE_PATH, "utf8").then((raw) => {
      const parsed = JSON.parse(raw);
      localStore = parsed && typeof parsed === "object" ? parsed : {};
    }).catch((error) => {
      if (error?.code !== "ENOENT") console.error("[NEXAURA] Could not load the local free-audit store:", error.message);
      localStore = {};
    });
  }
  await localLoadPromise;
}

if (!REDIS_ENABLED) await ensureLocalLoaded();

async function saveLocalStore() {
  localSaveQueue = localSaveQueue.catch(() => {}).then(async () => {
    await mkdir(path.dirname(STORE_PATH), { recursive: true });
    const temporaryPath = `${STORE_PATH}.${process.pid}.${Date.now()}.${++localSaveSequence}.tmp`;
    await writeFile(temporaryPath, JSON.stringify(localStore, null, 2), "utf8");
    await rename(temporaryPath, STORE_PATH);
  });
  return localSaveQueue;
}

async function redisCommand(command, ...args) {
  const response = await fetch(REDIS_URL, { method: "POST", headers: { authorization: `Bearer ${REDIS_TOKEN}`, "content-type": "application/json" }, body: JSON.stringify([command, ...args]), signal: AbortSignal.timeout(5000) });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || payload.error) throw new Error(payload.error || `Redis HTTP ${response.status}`);
  return payload.result;
}

function safeUserId(userId) { return String(userId ?? "").trim(); }

async function readRawUsage(userId) {
  const key = safeUserId(userId);
  if (!key) return { quick: 0, full: 0 };
  if (REDIS_ENABLED) {
    try {
      const raw = await redisCommand("HGET", REDIS_KEY, key);
      return normalizeUsage(raw ? JSON.parse(raw) : {});
    } catch (error) {
      console.error("[NEXAURA] Redis read failed, using in-memory fallback:", error.message);
      return normalizeUsage(localStore[key]);
    }
  }
  await ensureLocalLoaded();
  return normalizeUsage(localStore[key]);
}

async function writeRawUsage(userId, usage) {
  const key = safeUserId(userId);
  if (!key) return;
  const normalized = normalizeUsage(usage);
  if (REDIS_ENABLED) {
    try { await redisCommand("HSET", REDIS_KEY, key, JSON.stringify(normalized)); return; }
    catch (error) { console.error("[NEXAURA] Redis write failed, retaining an in-memory fallback:", error.message); localStore[key] = normalized; return; }
  }
  await ensureLocalLoaded();
  localStore[key] = normalized;
  await saveLocalStore();
}

export async function getFreeAuditUsage(userId) { return summarizeFreeAuditUsage(await readRawUsage(userId)); }

export async function recordFreeAuditUsage(userId, mode) {
  if (mode !== "quick" && mode !== "full") throw new Error("Free-audit usage mode must be quick or full.");
  const current = await readRawUsage(userId);
  const next = { ...current, [mode]: current[mode] + 1 };
  await writeRawUsage(userId, next);
  return summarizeFreeAuditUsage(next);
}

export async function resetFreeAudit(userId) {
  const key = safeUserId(userId);
  if (!key) return false;
  if (REDIS_ENABLED) {
    try { await redisCommand("HDEL", REDIS_KEY, key); return true; }
    catch (error) { console.error("[NEXAURA] Redis reset failed, clearing local fallback:", error.message); }
  }
  await ensureLocalLoaded();
  const existed = Object.prototype.hasOwnProperty.call(localStore, key);
  delete localStore[key];
  if (!REDIS_ENABLED) await saveLocalStore();
  return existed;
}

export async function getFreeAuditStats() {
  let entries = [];
  if (REDIS_ENABLED) {
    try {
      const result = await redisCommand("HGETALL", REDIS_KEY);
      if (Array.isArray(result)) for (let index = 0; index + 1 < result.length; index += 2) entries.push(result[index + 1]);
      else if (result && typeof result === "object") entries = Object.values(result);
    } catch (error) { console.error("[NEXAURA] Redis stats failed, using in-memory fallback:", error.message); entries = Object.values(localStore); }
  } else { await ensureLocalLoaded(); entries = Object.values(localStore); }
  const usages = entries.map((entry) => {
    try { return summarizeFreeAuditUsage(typeof entry === "string" ? JSON.parse(entry) : entry); }
    catch { return summarizeFreeAuditUsage({}); }
  });
  return { totalUsers: usages.filter((usage) => usage.creditsUsed > 0).length, exhaustedUsers: usages.filter((usage) => usage.exhausted).length, totalQuick: usages.reduce((sum, usage) => sum + usage.quick, 0), totalFull: usages.reduce((sum, usage) => sum + usage.full, 0) };
}

export function getPersistenceMode() { return REDIS_ENABLED ? "redis" : "local-temp"; }

export function parseAllowedIds(value) {
  return new Set(String(value || "").split(",").map((entry) => entry.trim()).filter((entry) => /^-?\d+$/.test(entry)));
}

export function resolveRole(userId, allowedIds) { return allowedIds?.has(String(userId)) ? "admin" : "free"; }

export function parseBotCommand(text) {
  const match = String(text || "").trim().match(/^\/(start|help|stats|reset)(?:@[A-Za-z0-9_]+)?(?:\s+([^\s]+))?\s*$/i);
  return match ? { name: match[1].toLowerCase(), argument: match[2] || "" } : null;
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

export function isNexauraShowcaseHost(value) {
  try { const hostname = new URL(String(value)).hostname.toLowerCase().replace(/\.$/, ""); return hostname === "nexaura.online" || hostname === "www.nexaura.online"; }
  catch { return false; }
}

export function makeCallbackData(mode, token) {
  if (!["quick", "full", "full_fix"].includes(mode) || !/^[a-f0-9]{12}$/.test(token)) throw new Error("Invalid audit callback data.");
  const value = `audit:${mode}:${token}`;
  if (Buffer.byteLength(value, "utf8") >= 64) throw new Error("Audit callback data exceeds Telegram's limit.");
  return value;
}

export function buildAuditKeyboard(role, usage, token) {
  const button = (text, mode) => ({ text, callback_data: makeCallbackData(mode, token) });
  if (role === "admin") return [[button("⚡ Quick Audit (1–3 min)", "quick")], [button("🔎 Full Site Audit", "full")], [button("🛠️ Full Audit + Fix Prompt", "full_fix")]];
  const current = summarizeFreeAuditUsage(usage);
  const rows = [];
  if (current.canQuick) rows.push([button(`⚡ Quick Audit (1–3 min) — ${current.quick === 0 ? 2 : 1} left`, "quick")]);
  if (current.canFull) rows.push([button("🔎 Full Site Audit — 1 left", "full")]);
  return rows;
}

export function authorizeAuditSelection({ role, mode, usage, entryUserId, callbackUserId, pending }) {
  if (String(entryUserId) !== String(callbackUserId)) return { ok: false, callbackText: "That button belongs to another user." };
  if (role === "admin") return { ok: true };
  if (pending) return { ok: false, message: "Your current audit is already running. Please wait for the report." };
  const current = summarizeFreeAuditUsage(usage);
  if (mode === "full_fix") return { ok: false, callbackText: "Full Audit + Fix Prompt is available to admins only." };
  if (mode === "full" && !current.canFull) {
    if (current.quick === 1 && current.full === 0) return { ok: false, callbackText: "You have 1 Quick Audit left — Full Site Audit requires an unused allowance." };
    return { ok: false, message: "Your free allowance is already used. Visit https://nexaura.online/ to upgrade or get help reaching 100/100." };
  }
  if (mode === "quick" && !current.canQuick) return { ok: false, message: "Your free allowance is already used. Visit https://nexaura.online/ to upgrade or get help reaching 100/100." };
  return { ok: true };
}

export function freeAllowanceNote(usage) {
  const current = summarizeFreeAuditUsage(usage);
  if (current.quick === 1 && current.full === 0) return "Free allowance: 1 Quick Audit left.";
  if (current.exhausted) return "Free allowance used — visit https://nexaura.online/ to upgrade or get help reaching 100/100.";
  return `Free allowance: ${current.remainingCredits} credits left.`;
}

export function welcomeText(role, usage) {
  if (role === "admin") return "Welcome to NEXAURA SEO Auditor, Admin.\n\nPaste any public https:// website URL to receive a downloadable HTML report with real category scores, exact deductions, and prioritized fixes. You have unlimited access to Quick Audit, Full Site Audit, and Full Audit + Fix Prompt.\n\nAdmin commands: /stats and /reset <telegram_id>.";
  const current = summarizeFreeAuditUsage(usage);
  let allowance;
  if (current.quick === 0 && current.full === 0) allowance = "Your free allowance: either 2 Quick Audits OR 1 Full Site Audit.";
  else if (current.quick === 1 && current.full === 0) allowance = "You have used 1 of 2 free Quick Audits — 1 Quick Audit remaining. Visit https://nexaura.online/ anytime to unlock Full Site Audits or get help reaching 100/100.";
  else if (current.full >= 1) allowance = "You have already used your 1 free Full Site Audit. Visit https://nexaura.online/ to upgrade or get help reaching 100/100.";
  else allowance = "You have already used both of your 2 free Quick Audits. Visit https://nexaura.online/ to upgrade or get help reaching 100/100.";
  return `Welcome to NEXAURA SEO Auditor.\n\nPaste any public https:// website URL, then choose Quick Audit for a ~1–3 min scan or Full Site Audit for a deeper ~2–5 min crawl. You will receive a downloadable HTML SEO report with real category scores, exact deductions, and prioritized fixes.\n\n${allowance}`;
}

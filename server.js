import { randomBytes } from "node:crypto";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import express from "express";
import { authorizeAuditSelection, buildAuditKeyboard, freeAllowanceNote, getFreeAuditStats, getFreeAuditUsage, getPersistenceMode, isNexauraShowcaseHost, makeCallbackData, normalizePublicUrl, parseAllowedIds, parseBotCommand, recordFreeAuditUsage, resetFreeAudit, resolveRole, welcomeText } from "./bot-utils.js";

const execFileAsync = promisify(execFile);
const app = express();
const port = Number(process.env.PORT || 3000);
const token = process.env.TELEGRAM_BOT_TOKEN;
const allowedIds = parseAllowedIds(process.env.ALLOWED_TELEGRAM_ID);
const publicFreeTier = process.env.ALLOW_PUBLIC_FREE_TIER !== "false";
const telegramApi = token ? `https://api.telegram.org/bot${token}` : "";
const urlPattern = /https?:\/\/[^\s<>"'`]+/i;
const ansiPattern = /\x1B(?:\[[0-?]*[ -\/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\))/g;
const pending = new Map();
const activeChats = new Set();
const pendingFreeUsers = new Set();
let activeCount = 0;
const PENDING_TTL = 30 * 60 * 1000;

app.disable("x-powered-by");
app.use(express.json({ limit: "256kb", type: "application/json" }));

async function telegramCall(method, fields, file) {
  if (!telegramApi) throw new Error("Telegram bot token is not configured.");
  const form = new FormData();
  for (const [key, value] of Object.entries(fields)) form.append(key, value && typeof value === "object" ? JSON.stringify(value) : String(value));
  if (file) {
    const bytes = await readFile(file.path);
    form.append("document", new Blob([bytes], { type: file.mime || "text/plain" }), file.name);
  }
  const response = await fetch(`${telegramApi}/${method}`, { method: "POST", body: form });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.ok) throw new Error(payload.description || `Telegram ${method} failed with HTTP ${response.status}.`);
  return payload;
}

async function sendMessage(chatId, text, extra = {}) {
  return telegramCall("sendMessage", { chat_id: chatId, text, link_preview_options: { is_disabled: true }, ...extra });
}

function cleanCaption(value, limit = 1000) {
  const plain = String(value || "").replace(ansiPattern, "")
    .replace(/\[([^\]]+)\]\((?:[^()]|\([^)]*\))*\)/g, "$1")
    .split(/\r?\n/).filter((line) => !line.includes("/tmp/"))
    .map((line) => line.replace(/^\s{0,3}#{1,6}\s+/, "").replace(/^\s*>\s?/, "").replace(/^\s*(?:[-+*]|\d+[.)])\s+/, "").replace(/\*\*|__|~~|[*_~`#]/g, "").trim())
    .filter(Boolean).join("\n").trim();
  return Array.from(plain).slice(0, limit).join("").trim();
}

function extractTextOutput(stdout) {
  let last = "";
  for (const line of String(stdout || "").split(/\r?\n/)) {
    try { const event = JSON.parse(line); if (event?.type === "text" && typeof event.part?.text === "string") last = event.part.text; }
    catch { /* Ignore non-JSON output. */ }
  }
  return last || String(stdout || "").trim();
}

function conciseError(error, stdout = "", stderr = "") {
  const all = [error?.message, stderr, stdout].filter(Boolean).join("\n");
  for (const line of all.split(/\r?\n/).reverse()) {
    try {
      const event = JSON.parse(line);
      const status = event.status || event.error?.status || event.response?.status;
      const detail = event.error?.message || event.message || event.error || "";
      if (status) return `HTTP ${status}: ${String(detail || "Service temporarily unavailable").slice(0, 220)}`;
      if (event.type === "error" || event.error) return String(detail || "Audit failed.").slice(0, 280);
    } catch { /* Ignore non-JSON output. */ }
  }
  const status = all.match(/\b(4\d\d|5\d\d)\b/);
  if (status) return `HTTP ${status[1]}: ${status[1] === "503" ? "Service temporarily unavailable" : "Audit request failed"}`;
  if (/usage limit/i.test(all)) return "Audit service usage limit reached. Please try again later.";
  return "The audit could not be completed. Please try again later.";
}

async function exists(file) {
  try { const info = await stat(file); return info.isFile() && info.size > 0; } catch { return false; }
}

function roleFor(userId) { return resolveRole(userId, allowedIds); }
function mayUseBot(userId) { return roleFor(userId) === "admin" || publicFreeTier; }

function cleanupPending() {
  const now = Date.now();
  for (const [key, job] of pending) if (now - job.createdAt > PENDING_TTL) pending.delete(key);
}

async function runAudit(job, mode, role) {
  const { chatId, url, userId } = job;
  const userKey = String(userId);
  if (activeChats.has(String(chatId)) || activeCount >= 2) {
    await sendMessage(chatId, "An audit is already running for this chat or the service is at capacity. Please wait and try again.");
    pendingFreeUsers.delete(userKey);
    return;
  }
  activeChats.add(String(chatId)); activeCount += 1;
  let tempDirectory;
  try {
    tempDirectory = await mkdtemp(path.join(tmpdir(), "audit-"));
    const outFile = path.join(tempDirectory, "report.html");
    const fixFile = path.join(tempDirectory, "seo-fix-prompt.txt");
    const args = [".opencode/skills/seo/scripts/audit.py", url, "--mode", mode, "--output", outFile];
    if (mode === "full_fix") args.push("--fix-prompt-out", fixFile);
    let stdout = "";
    try {
      ({ stdout } = await execFileAsync("python3", args, { cwd: process.cwd(), env: process.env, timeout: mode === "quick" ? 120000 : 260000, maxBuffer: 8 * 1024 * 1024, windowsHide: true }));
    } catch (error) { throw new Error(conciseError(error, error.stdout || "", error.stderr || "")); }
    if (!(await exists(outFile))) throw new Error("The auditor did not produce an HTML report.");

    let summary = cleanCaption(stdout) || "NEXAURA SEO audit report is ready.";
    const showcaseRun = isNexauraShowcaseHost(url) || /100\/100[\s\S]*no issues found[\s\S]*no fixes needed/i.test(summary);
    if (mode === "quick" && !showcaseRun) {
      try {
        const prompt = `Write a plain-text executive summary in 2 to 4 sentences using only the verified findings below. Preserve the exact score, grade, mode, page count, and issue facts. Do not add findings or change numbers. Do not use Markdown, links, file paths, or narration.\n\n${summary}`;
        const result = await execFileAsync("opencode", ["run", "--standalone", "--model", "openai/gpt-6.1-sol#medium", "--format", "json", prompt], { cwd: process.cwd(), env: process.env, timeout: 60000, maxBuffer: 2 * 1024 * 1024, windowsHide: true });
        const polished = cleanCaption(extractTextOutput(result.stdout));
        if (polished) summary = `${summary}. ${polished}`;
        else summary = `${summary} (Direct audit mode — AI summary unavailable.)`;
      } catch { summary = `${summary} (Direct audit mode — AI summary unavailable.)`; }
    }
    summary = cleanCaption(summary) || "NEXAURA SEO audit report is ready.";
    const host = new URL(url).hostname.replace(/[^a-z0-9.-]/gi, "-");
    await telegramCall("sendDocument", { chat_id: chatId, caption: summary }, { path: outFile, name: `nexaura-seo-audit-${host}-${mode}.html`, mime: "text/html" });
    if (role === "free") {
      const afterDelivery = await recordFreeAuditUsage(userId, mode);
      await sendMessage(chatId, freeAllowanceNote(afterDelivery)).catch((error) => console.error("Free allowance footer delivery failed:", error));
    }
    if (mode === "full_fix" && !showcaseRun && await exists(fixFile)) {
      const fixText = await readFile(fixFile, "utf8").catch(() => "");
      if (!/no fixes needed/i.test(fixText)) await telegramCall("sendDocument", { chat_id: chatId, caption: `One-prompt SEO fix for ${host} — paste into your coding agent. Also available inside the HTML report with a Copy button.` }, { path: fixFile, name: `nexaura-seo-fix-prompt-${host}.txt`, mime: "text/plain" });
    }
  } catch (error) {
    await sendMessage(chatId, conciseError(error)).catch((sendError) => console.error("Error message delivery failed:", sendError));
  } finally {
    if (tempDirectory) await rm(tempDirectory, { recursive: true, force: true }).catch((error) => console.error("Temporary report cleanup failed:", error));
    activeChats.delete(String(chatId)); activeCount = Math.max(0, activeCount - 1);
    pendingFreeUsers.delete(userKey);
  }
}

async function handleMessage(message) {
  const chatId = message.chat?.id;
  const userId = message.from?.id;
  if (!chatId || !userId || !mayUseBot(userId)) return;
  const text = message.text.trim();
  const role = roleFor(userId);
  const command = parseBotCommand(text);
  if (command) {
    const name = command.name;
    if (name === "start" || name === "help") {
      const usage = role === "admin" ? { quick: 0, full: 0 } : await getFreeAuditUsage(userId);
      await sendMessage(chatId, welcomeText(role, usage));
      return;
    }
    if (name === "stats") {
      if (role !== "admin") { await sendMessage(chatId, "The /stats command is available to admins only."); return; }
      const stats = await getFreeAuditStats();
      await sendMessage(chatId, `Free users with audits: ${stats.totalUsers}\nExhausted free users: ${stats.exhaustedUsers}\nCompleted Quick Audits: ${stats.totalQuick}\nCompleted Full Site Audits: ${stats.totalFull}\nActive jobs: ${activeCount}\nPersistence: ${getPersistenceMode()}\nAdmins: ${allowedIds.size}`);
      return;
    }
    if (name === "reset") {
      if (role !== "admin") { await sendMessage(chatId, "The /reset command is available to admins only."); return; }
      const target = command.argument;
      if (!/^\d+$/.test(target)) { await sendMessage(chatId, "Usage: /reset <numeric_telegram_id>"); return; }
      await resetFreeAudit(target);
      await sendMessage(chatId, `Free audit allowance reset for Telegram ID ${target}.`);
      return;
    }
  }
  const match = text.match(urlPattern);
  if (!match) { await sendMessage(chatId, "Please send a valid HTTP or HTTPS website URL."); return; }
  let url;
  try { url = normalizePublicUrl(match[0].replace(/[),.;!?]+$/, "")); }
  catch (error) { await sendMessage(chatId, error.message); return; }
  const usage = role === "admin" ? { quick: 0, full: 0 } : await getFreeAuditUsage(userId);
  if (role === "free" && usage.exhausted) {
    const usedAs = usage.full > 0 ? "You have already used your 1 free Full Site Audit." : "You have already used both of your 2 free Quick Audits.";
    await sendMessage(chatId, `${usedAs} Visit https://nexaura.online/ to upgrade or get help reaching 100/100.`);
    return;
  }
  cleanupPending();
  const key = randomBytes(6).toString("hex");
  pending.set(key, { url, chatId, userId, createdAt: Date.now() });
  const rows = buildAuditKeyboard(role, usage, key);
  const note = role === "free" ? (usage.quick === 1 && usage.full === 0 ? "1 Quick Audit remaining (Full Site Audit requires a full free allowance)." : "Free allowance: choose 2 Quick Audits OR 1 Full Site Audit.") : "";
  await sendMessage(chatId, `${role === "admin" ? "Choose an audit mode" : note}\n${url}`, { reply_markup: { inline_keyboard: rows } });
}

async function handleCallback(query) {
  const callbackUserId = query.from?.id;
  if (!callbackUserId || !mayUseBot(callbackUserId)) {
    await telegramCall("answerCallbackQuery", { callback_query_id: query.id, text: "This audit option is unavailable." }).catch(() => {});
    return;
  }
  const [, mode, key] = String(query.data || "").match(/^audit:(quick|full|full_fix):([a-f0-9]{12})$/) || [];
  if (!mode || !key) { await telegramCall("answerCallbackQuery", { callback_query_id: query.id, text: "Invalid selection." }).catch(() => {}); return; }
  const job = pending.get(key);
  const chatId = query.message?.chat?.id || job?.chatId;
  if (!job || Date.now() - job.createdAt > PENDING_TTL) {
    pending.delete(key);
    await telegramCall("answerCallbackQuery", { callback_query_id: query.id, text: "That selection expired. Please resend the website URL." }).catch(() => {});
    if (chatId && query.message?.message_id) await telegramCall("editMessageText", { chat_id: chatId, message_id: query.message.message_id, text: "That selection expired. Please resend the website URL.", reply_markup: { inline_keyboard: [] }, link_preview_options: { is_disabled: true } }).catch(() => {});
    return;
  }
  const role = roleFor(callbackUserId);
  const usage = role === "admin" ? { quick: 0, full: 0 } : await getFreeAuditUsage(callbackUserId);
  const authorization = authorizeAuditSelection({ role, mode, usage, entryUserId: job.userId, callbackUserId, pending: pendingFreeUsers.has(String(callbackUserId)) });
  if (!authorization.ok) {
    await telegramCall("answerCallbackQuery", { callback_query_id: query.id, text: authorization.callbackText || "Please wait for your current audit to finish." }).catch(() => {});
    if (authorization.message && chatId) await sendMessage(chatId, authorization.message);
    return;
  }
  if (String(job.chatId) !== String(chatId)) {
    await telegramCall("answerCallbackQuery", { callback_query_id: query.id, text: "That button belongs to another chat." }).catch(() => {});
    return;
  }
  if (role === "free") pendingFreeUsers.add(String(callbackUserId));
  pending.delete(key);
  await telegramCall("answerCallbackQuery", { callback_query_id: query.id }).catch(() => {});
  if (activeChats.has(String(chatId)) || activeCount >= 2) {
    pendingFreeUsers.delete(String(callbackUserId));
    await telegramCall("editMessageText", { chat_id: chatId, message_id: query.message.message_id, text: "An audit is already running for this chat or the service is at capacity. Please wait and resend your URL when ready.", reply_markup: { inline_keyboard: [] }, link_preview_options: { is_disabled: true } }).catch(() => {});
    return;
  }
  const timing = mode === "quick" ? "about 1–3 minutes" : "about 2–5 minutes";
  await telegramCall("editMessageText", { chat_id: chatId, message_id: query.message.message_id, text: `Starting ${mode.replace("_", " + ")} audit for ${job.url}. Expected time: ${timing}.`, reply_markup: { inline_keyboard: [] }, link_preview_options: { is_disabled: true } }).catch(() => {});
  void runAudit(job, mode, role).catch((error) => console.error("Audit job failed:", error));
}

app.get("/health", (_request, response) => response.status(200).type("text/plain").send("ok"));
app.post("/webhook", (request, response) => {
  response.sendStatus(200);
  const query = request.body?.callback_query;
  if (query) { void handleCallback(query).catch((error) => console.error("Callback handler failed:", error)); return; }
  const message = request.body?.message;
  if (!message || typeof message.text !== "string") return;
  if (!message.from?.id || !mayUseBot(message.from.id)) return;
  void handleMessage(message).catch((error) => console.error("Message handler failed:", error));
});

app.listen(port, "0.0.0.0", () => {
  console.log(`NEXAURA SEO Telegram webhook listening on port ${port}`);
  if (!token) console.error("TELEGRAM_BOT_TOKEN is not configured.");
  if (!allowedIds.size) console.warn(`ALLOWED_TELEGRAM_ID is empty. All users are free users${publicFreeTier ? " because public free tier is enabled." : ", but free-tier access is disabled."}`);
});

const pendingCleanupTimer = setInterval(cleanupPending, 5 * 60 * 1000);
pendingCleanupTimer.unref();

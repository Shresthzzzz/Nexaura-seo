import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import express from "express";

const execFileAsync = promisify(execFile);
const app = express();
const port = Number(process.env.PORT || 3000);
const token = process.env.TELEGRAM_BOT_TOKEN;
const allowedIds = new Set(
  (process.env.ALLOWED_TELEGRAM_ID || "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean),
);
const telegramApi = token ? `https://api.telegram.org/bot${token}` : "";
const urlPattern = /https?:\/\/[^\s<>"'`]+/i;
const ansiPattern = /\x1B(?:\[[0-?]*[ -\/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\))/g;

app.disable("x-powered-by");
app.use(express.json({ limit: "256kb", type: "application/json" }));

async function telegramCall(method, fields, file) {
  if (!telegramApi) throw new Error("TELEGRAM_BOT_TOKEN is not configured.");
  const form = new FormData();
  for (const [key, value] of Object.entries(fields)) {
    form.append(key, value && typeof value === "object" ? JSON.stringify(value) : String(value));
  }
  if (file) {
    const bytes = await readFile(file.path);
    form.append("document", new Blob([bytes], { type: "text/html" }), file.name);
  }
  const response = await fetch(`${telegramApi}/${method}`, { method: "POST", body: form });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.ok) {
    throw new Error(payload.description || `Telegram ${method} failed with HTTP ${response.status}.`);
  }
  return payload;
}

async function sendMessage(chatId, text) {
  return telegramCall("sendMessage", {
    chat_id: chatId,
    text,
    link_preview_options: { is_disabled: true },
  });
}

function extractTextOutput(stdout) {
  let lastText = "";
  for (const line of String(stdout || "").split(/\r?\n/)) {
    try {
      const event = JSON.parse(line);
      if (event?.type === "text" && typeof event.part?.text === "string") lastText = event.part.text;
    } catch {
      // OpenCode may include non-JSON lines. Keep parsing the remaining JSONL events.
    }
  }
  return lastText || String(stdout || "").trim();
}

function cleanTelegramCaption(value, limit = 1000) {
  const cleaned = String(value || "")
    .replace(ansiPattern, "")
    .replace(/\[([^\]]+)\]\((?:[^()]|\([^)]*\))*\)/g, "$1")
    .replace(/\*\*/g, "")
    .split(/\r?\n/)
    .filter((line) => !line.includes("/tmp/"))
    .join("\n")
    .trim();
  return cleaned.slice(0, limit).trim();
}

function messageOutput(stdout, stderr, error) {
  const parts = [error?.message, stderr, stdout].filter(Boolean);
  return (parts.join("\n\n").trim() || "Audit failed without additional output.").slice(0, 4000);
}

async function auditMessage(message) {
  const chatId = message.chat?.id;
  const match = message.text.match(urlPattern);
  if (!match) {
    await sendMessage(chatId, "Please send a valid HTTP or HTTPS website URL to audit.");
    return;
  }

  const url = match[0].replace(/[),.;!?]+$/, "");
  const tempDirectory = await mkdtemp(path.join(tmpdir(), "audit-"));
  const outFile = path.join(tempDirectory, "report.html");
  try {
    await sendMessage(chatId, `🔍 NEXAURA is auditing ${url}... This usually takes 1–3 minutes.`);
    const prompt = `Use the NEXAURA SEO Auditor skill to audit ${url} and save the self-contained HTML report to ${outFile}. Run the bundled script silently and reply ONLY with the plain-text summary (no Markdown, no progress narration, no file paths or links).`;
    let stdout = "";
    let stderr = "";
    let commandError;
    try {
      ({ stdout, stderr } = await execFileAsync("opencode", ["run", "--standalone", "--model", "openai/gpt-6.1-sol#medium", "--format", "json", prompt], {
        cwd: process.cwd(),
        env: process.env,
        timeout: 300000,
        maxBuffer: 2 * 1024 * 1024,
        windowsHide: true,
      }));
    } catch (error) {
      commandError = error;
      stdout = typeof error.stdout === "string" ? error.stdout : "";
      stderr = typeof error.stderr === "string" ? error.stderr : "";
    }

    try {
      const reportStat = await stat(outFile);
      if (reportStat.isFile() && reportStat.size > 0) {
        const caption = cleanTelegramCaption(extractTextOutput(stdout)) || "NEXAURA SEO Audit report is ready.";
        await telegramCall("sendDocument", { chat_id: chatId, caption }, {
          path: outFile,
          name: "nexaura-seo-audit.html",
        });
        return;
      }
    } catch (fileError) {
      if (fileError.code !== "ENOENT") {
        stderr += `\nReport file check failed: ${fileError.message}`;
      }
    }

    await sendMessage(chatId, messageOutput(stdout, stderr, commandError));
  } catch (error) {
    console.error("Audit delivery failed:", error);
    try {
      await sendMessage(chatId, `NEXAURA could not complete the audit: ${error.message}`.slice(0, 4000));
    } catch (telegramError) {
      console.error("Telegram error delivery failed:", telegramError);
    }
  } finally {
    await rm(tempDirectory, { recursive: true, force: true }).catch((error) => {
      console.error("Temporary report cleanup failed:", error);
    });
  }
}

app.get("/health", (_request, response) => {
  response.status(200).type("text/plain").send("ok");
});

app.post("/webhook", (request, response) => {
  response.sendStatus(200);

  const message = request.body?.message;
  if (!message || typeof message.text !== "string") return;
  if (!message.from?.id || allowedIds.size === 0 || !allowedIds.has(String(message.from.id))) return;
  void auditMessage(message).catch((error) => console.error("Webhook handler failed:", error));
});

app.listen(port, "0.0.0.0", () => {
  console.log(`NEXAURA SEO Telegram webhook listening on port ${port}`);
  if (!token) console.error("TELEGRAM_BOT_TOKEN is not configured.");
  if (allowedIds.size === 0) console.error("ALLOWED_TELEGRAM_ID is empty. All Telegram messages will be rejected.");
});

# NEXAURA SEO Auditor

A small OpenCode skill for bounded, static HTML SEO audits. The auditor crawls at most eight same-site pages, writes a self-contained HTML report, and prints a short Telegram-ready summary.

## Run locally

```sh
python -m pip install -r requirements.txt
python .opencode/skills/seo/scripts/audit.py https://example.com --output ./output/audit-report.html
```

OpenCode discovers the skill at `.opencode/skills/seo/SKILL.md`. The Skill uses static HTTP requests and does not install or launch Playwright, Chromium, or another browser. PDF output is unsupported in this lightweight runtime.

For Render, install the three packages in `requirements.txt` during build and use the command above in the Telegram bot's audit handler. Pass the requested output path through `--output`. The script prints one concise summary after writing the report.

The included URL checks reject non-public destination addresses. Only use this tool to audit sites you are authorized to access. Static HTML means content added only after client-side JavaScript runs is not analyzed.

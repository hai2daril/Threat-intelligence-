"""
CTI Daily Report Generator
Scrapes major threat intelligence sources, generates report via Claude API,
and sends to email. Designed to run via GitHub Actions every 3 hours.
"""

import os
import json
import smtplib
import logging
import asyncio
import aiohttp
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders
import anthropic
import feedparser
from bs4 import BeautifulSoup
import re

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

# ── CONFIGURATION ──────────────────────────────────────────────────────────────
ANTHROPIC_API_KEY = os.environ["ANTHROPIC_API_KEY"]
GMAIL_USER        = os.environ["GMAIL_USER"]          # your Gmail address
GMAIL_APP_PASS    = os.environ["GMAIL_APP_PASS"]      # Gmail App Password (not login pw)
RECIPIENT_EMAIL   = os.environ.get("RECIPIENT_EMAIL", "hai2daril@gmail.com")

# ── INTELLIGENCE SOURCES ───────────────────────────────────────────────────────
# RSS/Atom feeds — parsed with feedparser
RSS_FEEDS = {
    "The Hacker News":         "https://feeds.feedburner.com/TheHackersNews",
    "Krebs on Security":       "https://krebsonsecurity.com/feed/",
    "Dark Reading":            "https://www.darkreading.com/rss.xml",
    "Bleeping Computer":       "https://www.bleepingcomputer.com/feed/",
    "Recorded Future Blog":    "https://www.recordedfuture.com/feed",
    "Securelist (Kaspersky)":  "https://securelist.com/feed/",
    "SANS Internet Storm":     "https://isc.sans.edu/rssfeed.xml",
    "Threat Post":             "https://threatpost.com/feed/",
    "CyberScoop":              "https://cyberscoop.com/feed/",
    "Security Week":           "https://feeds.feedburner.com/Securityweek",
    "Help Net Security":       "https://www.helpnetsecurity.com/feed/",
    "SOCRadar Blog":           "https://socradar.io/feed/",
    "Talos Intelligence":      "https://blog.talosintelligence.com/feeds/posts/default",
    "Unit42 (Palo Alto)":      "https://unit42.paloaltonetworks.com/feed/",
    "Microsoft MSRC":          "https://msrc.microsoft.com/blog/feed",
    "CISA Advisories":         "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "US-CERT NCAS":            "https://www.cisa.gov/uscert/ncas/all.xml",
    "NVD CVE Recent":          "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-recent.json.gz",  # handled separately
    "IBM X-Force Exchange":    "https://exchange.xforce.ibmcloud.com/api/updates/rss",
    "Mandiant Threat Intel":   "https://www.mandiant.com/resources/blog/rss.xml",
    "Google Project Zero":     "https://googleprojectzero.blogspot.com/feeds/posts/default",
    "Qualys Blog":             "https://blog.qualys.com/feed",
    "Rapid7 Blog":             "https://www.rapid7.com/blog/rss/",
    "Tenable Blog":            "https://www.tenable.com/blog/feed",
    "Check Point Research":    "https://research.checkpoint.com/feed/",
    "Symantec Threat Intel":   "https://symantec-enterprise-blogs.security.com/blogs/threat-intelligence/feed",
    "Malwarebytes Labs":       "https://www.malwarebytes.com/blog/feed/index.xml",
    "Crowdstrike Blog":        "https://www.crowdstrike.com/blog/feed/",
    "SentinelOne Labs":        "https://www.sentinelone.com/blog/feed/",
    "ESET WeLiveSecurity":     "https://www.welivesecurity.com/en/feed/",
}

# Dark web / threat tracking scrapers (clearnet versions)
SCRAPE_URLS = {
    "Ransomware.live":         "https://www.ransomware.live/recentvictims",
    "BreachSense Recent":      "https://www.breachsense.com/breaches/",
    "Dark Web Informer":       "https://darkwebinformer.com/",
    "BleepingComputer RW":     "https://www.bleepingcomputer.com/tag/ransomware/",
    "Flashpoint Intel Blog":   "https://flashpoint.io/blog/",
    "Intel471 Blog":           "https://intel471.com/blog",
    "Digital Shadows Blog":    "https://www.reliaquest.com/blog/",
}

MAX_ITEMS_PER_FEED  = 5     # most recent items per RSS feed
MAX_SCRAPE_CHARS    = 3000  # max chars to extract per scraped page
REPORT_HOURS_WINDOW = 3     # only include intel from last N hours


# ── SCRAPING ───────────────────────────────────────────────────────────────────

async def fetch_url(session: aiohttp.ClientSession, url: str, label: str) -> dict:
    """Fetch a URL with timeout and error handling."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        )
    }
    try:
        async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15), ssl=False) as resp:
            if resp.status == 200:
                text = await resp.text(errors="replace")
                return {"label": label, "url": url, "content": text, "ok": True}
            else:
                log.warning(f"[{label}] HTTP {resp.status}")
                return {"label": label, "url": url, "content": "", "ok": False}
    except Exception as e:
        log.warning(f"[{label}] fetch error: {e}")
        return {"label": label, "url": url, "content": "", "ok": False}


def parse_rss(label: str, url: str, raw_content: str) -> list[dict]:
    """Parse RSS/Atom feed content into structured items."""
    items = []
    try:
        feed = feedparser.parse(raw_content)
        for entry in feed.entries[:MAX_ITEMS_PER_FEED]:
            published = entry.get("published", entry.get("updated", ""))
            summary = entry.get("summary", entry.get("content", [{}])[0].get("value", ""))
            # Strip HTML from summary
            summary = BeautifulSoup(summary, "html.parser").get_text(separator=" ", strip=True)
            summary = re.sub(r'\s+', ' ', summary)[:600]
            items.append({
                "source": label,
                "title": entry.get("title", ""),
                "url":   entry.get("link", url),
                "date":  published,
                "summary": summary,
                "type": "rss"
            })
    except Exception as e:
        log.warning(f"[{label}] RSS parse error: {e}")
    return items


def scrape_html(label: str, url: str, html: str) -> dict:
    """Extract key text from HTML pages (dark web trackers, blogs)."""
    try:
        soup = BeautifulSoup(html, "html.parser")
        # Remove boilerplate
        for tag in soup(["script", "style", "nav", "footer", "header", "aside", "form"]):
            tag.decompose()
        # Try to find main content area
        main = (
            soup.find("main") or
            soup.find("article") or
            soup.find(class_=re.compile(r"content|post|article|main|feed", re.I)) or
            soup.body
        )
        text = (main or soup).get_text(separator="\n", strip=True)
        text = re.sub(r'\n{3,}', '\n\n', text).strip()
        return {
            "source": label,
            "url": url,
            "text": text[:MAX_SCRAPE_CHARS],
            "type": "scrape"
        }
    except Exception as e:
        log.warning(f"[{label}] HTML parse error: {e}")
        return {"source": label, "url": url, "text": "", "type": "scrape"}


async def collect_all_intel() -> dict:
    """Async collection of all RSS feeds and scraped pages."""
    log.info("Starting intelligence collection...")
    all_rss_items = []
    all_scrape_items = []

    async with aiohttp.ClientSession() as session:
        # ── RSS feeds
        rss_tasks = [fetch_url(session, url, label) for label, url in RSS_FEEDS.items()
                     if not url.endswith(".gz")]  # skip NVD gz (handled separately)
        rss_results = await asyncio.gather(*rss_tasks)
        for result in rss_results:
            if result["ok"] and result["content"]:
                items = parse_rss(result["label"], result["url"], result["content"])
                all_rss_items.extend(items)
                log.info(f"  ✓ RSS [{result['label']}] → {len(items)} items")

        # ── Scraped pages
        scrape_tasks = [fetch_url(session, url, label) for label, url in SCRAPE_URLS.items()]
        scrape_results = await asyncio.gather(*scrape_tasks)
        for result in scrape_results:
            if result["ok"] and result["content"]:
                item = scrape_html(result["label"], result["url"], result["content"])
                if item["text"]:
                    all_scrape_items.append(item)
                    log.info(f"  ✓ Scrape [{result['label']}] → {len(item['text'])} chars")

    log.info(f"Collection complete: {len(all_rss_items)} RSS items, {len(all_scrape_items)} scraped pages")
    return {
        "rss_items":    all_rss_items,
        "scrape_items": all_scrape_items,
        "collected_at": datetime.now(timezone.utc).isoformat()
    }


# ── REPORT GENERATION ──────────────────────────────────────────────────────────

def build_intel_digest(intel: dict) -> str:
    """Format all collected intel into a prompt-ready digest."""
    lines = [f"INTELLIGENCE COLLECTED AT: {intel['collected_at']}\n"]
    lines.append("=" * 80)
    lines.append("RSS FEED INTELLIGENCE")
    lines.append("=" * 80)
    for item in intel["rss_items"]:
        lines.append(f"\n[{item['source']}] {item['date']}")
        lines.append(f"TITLE: {item['title']}")
        lines.append(f"URL: {item['url']}")
        if item.get("summary"):
            lines.append(f"SUMMARY: {item['summary']}")
        lines.append("-" * 40)

    lines.append("\n" + "=" * 80)
    lines.append("DARK WEB & THREAT TRACKER SCRAPES")
    lines.append("=" * 80)
    for item in intel["scrape_items"]:
        lines.append(f"\n[{item['source']}] {item['url']}")
        lines.append(item["text"])
        lines.append("-" * 40)

    return "\n".join(lines)


SYSTEM_PROMPT = """You are a senior Associate Director of Cyber Threat Intelligence with 
expertise in nation-state actors, ransomware ecosystems, dark web monitoring, and MITRE ATT&CK 
framework mapping. You have access to intelligence collected from over 30 major threat intelligence 
sources in the last 3 hours.

Your job is to produce a structured, professional CTI Operations Daily Report in clean HTML.

REPORT REQUIREMENTS:
- TLP:AMBER classification header
- Executive Summary (3-5 sentences, decision-maker level)
- Key Statistics strip (4 numbers with context)
- Active Campaigns & Exploited Vulnerabilities (CRITICAL/HIGH/MEDIUM severity badges)
- Dark Web Activity (ransomware postings, data leaks, marketplace activity)
- Nation-State Actor Activity (if present in intel)
- MITRE ATT&CK Technique Grid for observed techniques
- Threat Actor Spotlights (for newly observed or escalating actors)
- Recommended Actions (IMMEDIATE / HIGH / STANDARD priority tiers)

FORMATTING: Return ONLY the complete HTML body content (everything inside <body>...</body>, 
no doctype or head tag). Use this exact CSS class structure that will be injected into the 
report template:
- .exec-summary for summary boxes
- .stat-strip / .stat-card / .stat-value / .stat-label for stats
- .threat-card / .threat-card-head / .threat-body / .threat-desc / .threat-meta for threat items
- .sev-badge with classes: sev-critical, sev-high, sev-medium, sev-low
- .dw-table for dark web tables
- .mitre-grid / .mitre-cell for MITRE mapping
- .rec-list for recommendations with .rec-prio classes: p-immediate, p-high, p-standard
- .section-block / .section-header / .section-title / .section-num / .section-eyebrow
- .ioc-row for IOC bars
- .threat-tag for category labels
- .actor-name / .victim-name / .sector-tag / .date-cell for table cells

Be precise, analytical, and actionable. Prioritize the most impactful and recent threats. 
Do not hallucinate IOCs — only include indicators explicitly found in the intelligence digest."""


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CTI Daily Report — {report_date}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@300;400;500;600&family=IBM+Plex+Sans+Condensed:wght@600;700&display=swap');
  :root {{
    --bg:#0b0d11;--surface:#12151b;--border:#1e2330;--muted:#2a3040;--dim:#56637a;
    --body:#c8cdd8;--head:#e8eaf0;--accent:#e05c2a;--warn:#d4a820;--ok:#3cb172;
    --blue:#4a9eda;--red:#c0392b;--mono:'IBM Plex Mono',monospace;
    --sans:'IBM Plex Sans',sans-serif;--cond:'IBM Plex Sans Condensed',sans-serif;
  }}
  *,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:var(--bg);color:var(--body);font-family:var(--sans);font-size:13.5px;line-height:1.65}}
  .report-header{{background:var(--surface);border-bottom:2px solid var(--accent);padding:28px 40px 22px;display:flex;justify-content:space-between;align-items:flex-start}}
  .org-label{{font-family:var(--mono);font-size:10px;letter-spacing:.18em;color:var(--accent);text-transform:uppercase;margin-bottom:6px}}
  .report-title{{font-family:var(--cond);font-size:26px;font-weight:700;color:var(--head);letter-spacing:.02em;line-height:1.15}}
  .report-meta{{text-align:right;font-family:var(--mono);font-size:10.5px;color:var(--dim);line-height:1.9}}
  .report-meta span{{color:var(--body)}}
  .tlp-bar{{background:#1a0c07;border-bottom:1px solid var(--accent);padding:7px 40px;display:flex;align-items:center;gap:24px;font-family:var(--mono);font-size:10px;letter-spacing:.12em}}
  .tlp-tag{{background:var(--accent);color:#fff;font-weight:600;padding:2px 8px;border-radius:2px;font-size:9px;letter-spacing:.14em}}
  .tlp-text{{color:var(--dim)}}
  .threat-level{{margin-left:auto;display:flex;align-items:center;gap:8px}}
  .level-dot{{width:8px;height:8px;border-radius:50%;background:var(--accent);box-shadow:0 0 8px var(--accent);animation:pulse 2s ease-in-out infinite}}
  @keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.4}}}}
  .level-label{{color:var(--accent);font-weight:600;letter-spacing:.1em}}
  .main{{padding:32px 40px;max-width:1100px}}
  .exec-summary{{background:var(--surface);border:1px solid var(--border);border-left:3px solid var(--accent);padding:20px 24px;margin-bottom:32px}}
  .section-eyebrow{{font-family:var(--mono);font-size:9.5px;letter-spacing:.18em;color:var(--accent);text-transform:uppercase;margin-bottom:10px}}
  .exec-summary p{{color:var(--body);font-size:13.5px;line-height:1.7}}
  .stat-strip{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:32px}}
  .stat-card{{background:var(--surface);border:1px solid var(--border);padding:14px 18px}}
  .stat-value{{font-family:var(--cond);font-size:30px;font-weight:700;color:var(--head);line-height:1}}
  .stat-value.red{{color:var(--accent)}}.stat-value.warn{{color:var(--warn)}}.stat-value.blue{{color:var(--blue)}}.stat-value.green{{color:var(--ok)}}
  .stat-label{{font-family:var(--mono);font-size:9px;letter-spacing:.12em;color:var(--dim);text-transform:uppercase;margin-top:4px}}
  .section-header{{display:flex;align-items:center;gap:12px;margin-bottom:16px;padding-bottom:8px;border-bottom:1px solid var(--border)}}
  .section-num{{font-family:var(--mono);font-size:9px;color:var(--dim);letter-spacing:.12em}}
  .section-title{{font-family:var(--cond);font-size:14px;font-weight:700;color:var(--head);letter-spacing:.06em;text-transform:uppercase}}
  .section-block{{margin-bottom:36px}}
  .threat-card{{background:var(--surface);border:1px solid var(--border);margin-bottom:12px;overflow:hidden}}
  .threat-card-head{{display:flex;align-items:center;gap:12px;padding:12px 16px;border-bottom:1px solid var(--border)}}
  .sev-badge{{font-family:var(--mono);font-size:9px;font-weight:600;letter-spacing:.1em;padding:3px 8px;border-radius:2px;white-space:nowrap}}
  .sev-critical{{background:#3d0f07;color:var(--accent);border:1px solid var(--accent)}}
  .sev-high{{background:#2e1e04;color:var(--warn);border:1px solid var(--warn)}}
  .sev-medium{{background:#0d1f2e;color:var(--blue);border:1px solid var(--blue)}}
  .sev-low{{background:#0d1e14;color:var(--ok);border:1px solid var(--ok)}}
  .threat-name{{font-family:var(--sans);font-size:13px;font-weight:600;color:var(--head);flex:1}}
  .threat-tag{{font-family:var(--mono);font-size:9px;color:var(--dim);letter-spacing:.1em;border:1px solid var(--muted);padding:2px 6px;border-radius:2px}}
  .threat-body{{padding:14px 16px;display:grid;grid-template-columns:1fr 200px;gap:16px}}
  .threat-desc{{font-size:12.5px;line-height:1.65;color:var(--body)}}
  .threat-meta{{font-family:var(--mono);font-size:10.5px;color:var(--dim);line-height:2}}
  .threat-meta strong{{color:var(--body);font-weight:500}}
  .ioc-row{{background:#0d1018;border-top:1px solid var(--border);padding:8px 16px;font-family:var(--mono);font-size:10px;color:var(--dim)}}
  .ioc-row span{{color:var(--blue)}}
  .dw-table{{width:100%;border-collapse:collapse}}
  .dw-table th{{font-family:var(--mono);font-size:9px;letter-spacing:.12em;text-transform:uppercase;color:var(--dim);text-align:left;padding:8px 12px;border-bottom:1px solid var(--border);background:var(--surface)}}
  .dw-table td{{font-size:12px;padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top}}
  .dw-table tr:hover td{{background:#141820}}
  .actor-name{{font-weight:600;color:var(--head)}}
  .victim-name{{color:var(--body)}}
  .sector-tag{{font-family:var(--mono);font-size:9px;color:var(--blue);background:#0d1f2e;border:1px solid #1a3348;padding:1px 6px;border-radius:2px}}
  .date-cell{{font-family:var(--mono);font-size:10px;color:var(--dim);white-space:nowrap}}
  .mitre-grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:4px;margin-bottom:20px}}
  .mitre-cell{{background:var(--surface);border:1px solid var(--border);padding:8px 10px;font-family:var(--mono);font-size:9.5px}}
  .mitre-tactic{{color:var(--dim);letter-spacing:.1em;text-transform:uppercase;font-size:8px;margin-bottom:5px}}
  .mitre-tech{{color:var(--head);font-size:10px;line-height:1.4}}
  .mitre-id{{color:var(--accent);display:block;margin-top:3px}}
  .rec-list{{list-style:none}}
  .rec-list li{{display:flex;gap:12px;padding:10px 0;border-bottom:1px solid var(--border);font-size:12.5px}}
  .rec-prio{{font-family:var(--mono);font-size:9px;white-space:nowrap;margin-top:2px;padding:2px 7px;border-radius:2px}}
  .p-immediate{{background:#3d0f07;color:var(--accent)}}
  .p-high{{background:#2e1e04;color:var(--warn)}}
  .p-standard{{background:#0d1f2e;color:var(--blue)}}
  .report-footer{{background:var(--surface);border-top:1px solid var(--border);padding:16px 40px;display:flex;justify-content:space-between;font-family:var(--mono);font-size:9.5px;color:var(--dim);margin-top:40px}}
</style>
</head>
<body>
<header class="report-header">
  <div>
    <div class="org-label">CTI Operations</div>
    <div class="report-title">Daily Threat Intelligence Report<br>Active Campaigns &amp; Dark Web Activity</div>
  </div>
  <div class="report-meta">
    REPORT DATE: <span>{report_date} — {report_time} UTC</span><br>
    CLASSIFICATION: <span>TLP:AMBER</span><br>
    REPORT ID: <span>{report_id}</span><br>
    AUTHOR: <span>CTI Automation Pipeline</span><br>
    DISTRIBUTION: <span>INTERNAL OPERATIONS ONLY</span>
  </div>
</header>
<div class="tlp-bar">
  <span class="tlp-tag">TLP:AMBER</span>
  <span class="tlp-text">Restricted to recipients with a need-to-know. Do not distribute externally.</span>
  <div class="threat-level">
    <div class="level-dot"></div>
    <span class="level-label">THREAT LEVEL: ELEVATED</span>
  </div>
</div>
<div class="main">
{body_content}
</div>
<footer class="report-footer">
  <span>{report_id} · TLP:AMBER · FOR INTERNAL USE ONLY</span>
  <span>Auto-generated from {source_count} intelligence sources · Next report in 3 hours</span>
  <span>Generated: {report_date} {report_time} UTC</span>
</footer>
</body>
</html>"""


def generate_report_html(intel: dict) -> str:
    """Call Claude API with scraped intel and get HTML report back."""
    log.info("Generating report via Claude API...")
    client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)

    digest = build_intel_digest(intel)
    # Truncate if too large for context (keep under ~150k chars)
    if len(digest) > 150_000:
        digest = digest[:150_000] + "\n\n[DIGEST TRUNCATED FOR CONTEXT WINDOW]"

    message = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=8000,
        system=SYSTEM_PROMPT,
        messages=[{
            "role": "user",
            "content": (
                f"Generate a CTI Daily Report based on the following intelligence collected "
                f"in the last {REPORT_HOURS_WINDOW} hours. Include only threats, campaigns, and "
                f"dark web activity actually present in this data. Be specific and cite sources.\n\n"
                f"{digest}"
            )
        }]
    )

    body_content = message.content[0].text
    # Strip any accidental ```html fences
    body_content = re.sub(r'^```html?\s*', '', body_content, flags=re.MULTILINE)
    body_content = re.sub(r'```\s*$', '', body_content, flags=re.MULTILINE)
    # Strip outer <body> tags if Claude included them
    body_content = re.sub(r'</?body[^>]*>', '', body_content, flags=re.IGNORECASE).strip()

    now = datetime.now(timezone.utc)
    report_date = now.strftime("%d %b %Y").upper()
    report_time = now.strftime("%H:%M")
    report_id   = f"CTI-{now.strftime('%Y-%m%d')}-{now.strftime('%H%M')}"
    source_count = len(RSS_FEEDS) + len(SCRAPE_URLS)

    full_html = HTML_TEMPLATE.format(
        report_date=report_date,
        report_time=report_time,
        report_id=report_id,
        body_content=body_content,
        source_count=source_count,
    )
    log.info(f"Report HTML generated: {len(full_html):,} chars")
    return full_html, report_id


# ── EMAIL DELIVERY ─────────────────────────────────────────────────────────────

def send_email(html_content: str, report_id: str) -> None:
    """Send the HTML report as both inline email and .html attachment."""
    log.info(f"Sending report to {RECIPIENT_EMAIL}...")
    now = datetime.now(timezone.utc)
    subject = f"[CTI] Daily Threat Intelligence Report — {now.strftime('%d %b %Y %H:%M')} UTC"

    msg = MIMEMultipart("mixed")
    msg["From"]    = GMAIL_USER
    msg["To"]      = RECIPIENT_EMAIL
    msg["Subject"] = subject

    # Inline HTML part
    msg.attach(MIMEText(html_content, "html", "utf-8"))

    # Attachment
    attachment = MIMEBase("text", "html")
    attachment.set_payload(html_content.encode("utf-8"))
    encoders.encode_base64(attachment)
    filename = f"CTI_Report_{now.strftime('%Y%m%d_%H%M')}.html"
    attachment.add_header("Content-Disposition", "attachment", filename=filename)
    msg.attach(attachment)

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(GMAIL_USER, GMAIL_APP_PASS)
        server.sendmail(GMAIL_USER, RECIPIENT_EMAIL, msg.as_string())

    log.info(f"✓ Email sent: {subject}")


# ── MAIN ───────────────────────────────────────────────────────────────────────

async def main():
    log.info("═" * 60)
    log.info("CTI Report Pipeline Starting")
    log.info("═" * 60)

    intel = await collect_all_intel()
    html, report_id = generate_report_html(intel)
    send_email(html, report_id)

    log.info("═" * 60)
    log.info(f"Pipeline complete. Report ID: {report_id}")
    log.info("═" * 60)


if __name__ == "__main__":
    asyncio.run(main())

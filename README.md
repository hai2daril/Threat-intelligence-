# CTI Automated Report Pipeline

Generates a dark-themed HTML threat intelligence report from 30+ sources
and emails it to your inbox every 3 hours via GitHub Actions.

---

## Files

```
├── generate_report.py          # Main pipeline script
├── requirements.txt            # Python dependencies
├── .github/
│   └── workflows/
│       └── cti_report.yml      # GitHub Actions schedule
└── README.md
```

---

## Step-by-Step Setup

### STEP 1 — Create a GitHub Repository

1. Go to https://github.com/new
2. Name it something like `cti-report-pipeline`
3. Set it to **Private** (your API keys will be stored as secrets here)
4. Click **Create repository**

---

### STEP 2 — Upload the Files

Option A — GitHub Web UI (simplest):
1. In your new repo, click **Add file → Upload files**
2. Upload `generate_report.py` and `requirements.txt`
3. Create the folder `.github/workflows/` and upload `cti_report.yml` inside it

Option B — Git CLI:
```bash
git clone https://github.com/YOUR_USERNAME/cti-report-pipeline.git
cd cti-report-pipeline

# Copy the three files into this folder, then:
mkdir -p .github/workflows
# (move cti_report.yml into .github/workflows/)

git add .
git commit -m "Initial CTI pipeline setup"
git push origin main
```

---

### STEP 3 — Get Your API Keys

**A) Anthropic API Key**
1. Go to https://console.anthropic.com/settings/keys
2. Click **Create Key**
3. Copy the key — starts with `sk-ant-...`
4. Add billing credits if you haven't already (https://console.anthropic.com/settings/billing)
   - Each report costs roughly $0.05–$0.15 in API credits
   - 8 reports/day × $0.10 avg = ~$0.80/day

**B) Gmail App Password** (NOT your regular Gmail password)
1. Go to your Google Account → https://myaccount.google.com/security
2. Enable **2-Step Verification** if not already on
3. Go to https://myaccount.google.com/apppasswords
4. App name: `CTI Pipeline`, Device: `Other`
5. Click **Generate** — copy the 16-character password (e.g. `abcd efgh ijkl mnop`)
6. Remove spaces when storing: `abcdefghijklmnop`

---

### STEP 4 — Add GitHub Secrets

1. In your GitHub repo, go to **Settings → Secrets and variables → Actions**
2. Click **New repository secret** for each of these:

| Secret Name       | Value                              |
|-------------------|------------------------------------|
| `ANTHROPIC_API_KEY` | `sk-ant-api03-...` (your key)    |
| `GMAIL_USER`       | `youraddress@gmail.com`           |
| `GMAIL_APP_PASS`   | `abcdefghijklmnop` (app password) |
| `RECIPIENT_EMAIL`  | `hai2daril@gmail.com`             |

---

### STEP 5 — Enable GitHub Actions

1. In your repo, click the **Actions** tab
2. If prompted, click **I understand my workflows, go ahead and enable them**
3. You should see **CTI Daily Report — Every 3 Hours** in the left sidebar

---

### STEP 6 — Test It Manually

Before waiting 3 hours, run it now:
1. Go to **Actions → CTI Daily Report — Every 3 Hours**
2. Click **Run workflow → Run workflow** (green button)
3. Watch the run live — takes ~3–5 minutes
4. Check your inbox at hai2daril@gmail.com

---

### STEP 7 — Verify the Schedule

The cron `0 */3 * * *` fires at these UTC times daily:
- 00:00, 03:00, 06:00, 09:00, 12:00, 15:00, 18:00, 21:00

GitHub Actions may delay by up to 15 minutes during peak load — this is normal.

---

## Intelligence Sources Scraped

### RSS Feeds (30 sources)
- The Hacker News, Krebs on Security, Dark Reading, Bleeping Computer
- Recorded Future, Kaspersky Securelist, SANS Internet Storm Center
- Talos Intelligence, Unit42 (Palo Alto), Microsoft MSRC
- CISA Advisories + US-CERT NCAS
- IBM X-Force Exchange, Mandiant Threat Intel, Google Project Zero
- Check Point Research, Symantec Threat Intel, Malwarebytes Labs
- CrowdStrike, SentinelOne, ESET WeLiveSecurity, SOCRadar
- Security Week, CyberScoop, Help Net Security, Threat Post
- Rapid7, Tenable, Qualys

### Scraped Pages (7 sources)
- Ransomware.live (victim tracker)
- BreachSense (breach database)
- Dark Web Informer
- BleepingComputer Ransomware tag
- Flashpoint Intel Blog
- Intel471 Blog
- Digital Shadows / ReliaQuest Blog

---

## Cost Estimate (GitHub Actions)

GitHub Actions free tier: **2,000 minutes/month**
Each run takes ~3–5 minutes.
8 runs/day × 30 days = 240 runs × 4 min avg = **960 minutes/month**

You'll stay well within the free tier on a private repo.

---

## Troubleshooting

**Email not arriving?**
- Check Gmail Spam folder
- Verify App Password has no spaces
- Confirm 2FA is enabled on your Google account

**Run failing on API call?**
- Check ANTHROPIC_API_KEY secret is set correctly
- Verify billing is active at console.anthropic.com

**Some feeds returning empty?**
- Normal — some sites block automated requests intermittently
- The pipeline is resilient and will continue with available sources

**Want to add a source?**
- Add an RSS URL to `RSS_FEEDS` dict in `generate_report.py`
- Or add a clearnet URL to `SCRAPE_URLS`
- Commit and push — next run picks it up automatically

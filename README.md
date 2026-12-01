# CyberIntel

CyberIntel scans the cybersecurity sources listed in the Google Sheet's `Links`
tab for articles that explicitly report zero-day vulnerabilities affecting apps
in the sheet's `App List` tab. It records matched CVEs in the `CVEs` tab and
tracks confirmed findings without a CVE in `FollowUps`. It can send email
alerts and reports through Gmail SMTP. Malware-only articles are not recorded.

## Google Sheets layout

- `App List`: application names in column A; row 1 is a heading and is skipped.
- `Emails`: recipient email addresses in column B; row 1 is a heading and is
  skipped. Other columns are ignored.
- `Links`: HTTPS news and vulnerability-source URLs.
- `CVEs`: existing columns `Number`, `CVE`, `Affected Software/Hardware`,
  `Date/Time Found`, and `Link`. The scanner adds `Severity` and `Zero Day`
  columns F and G, plus `Critical Email Sent` in H, to support critical alerts
  and daily reports.
- `ScanState`: created by the scanner to avoid reprocessing unchanged articles.
- `FollowUps`: created automatically for confirmed zero-day findings that match
  an app but do not yet have a CVE. Those entries are reported with
  `CVE: CVE Unavailable`; the scanner rechecks their original article links on
  later runs. If that same article is updated with a CVE or a meaningful
  remediation/update, the follow-up row is updated and the connection is
  included in the next applicable critical alert or daily report. Follow-ups
  are automatically linked only to the same article URL and an overlapping app
  match; unrelated articles are not assumed to describe the same vulnerability.

Add specific product names and variants to `App List` as they appear in vendor
advisories. A CVE is recorded only when the AI identifies an explicit zero-day
claim with a matching quote in the source article and the CVE record matches an
application in the list. Critical alerts are sent once per new matching CVE
identified as Critical, including CVE-unavailable findings. The daily email
includes all matching zero-day findings from the previous calendar day in
Pacific time, including noncritical and CVE-unavailable findings.

## GitHub Actions setup

The repository contains two workflows:

- **Hourly zero-day vulnerability scan** analyzes up to five recent articles
  from each supported source, sends only articles whose text mentions a
  zero-day to AI analysis (at most five candidate articles per run), appends
  new matching zero-day CVEs, tracks findings without an assigned CVE, and
  emails each Critical finding to the addresses in `Emails!B2:B`. Other
  articles do not consume AI requests.
- **Daily zero-day vulnerability report** emails the previous Pacific day's
  matching zero-day findings at 8:00 A.M. Pacific time. It checks at both
  corresponding UTC hours so the send time remains 8:00 A.M. across daylight
  saving changes. You can also run it manually from the Actions tab.

In the repository's **Settings → Secrets and variables → Actions**, create:

| Secret | Value |
| --- | --- |
| `CYBERINTEL_SPREADSHEET_ID` | ID from the Google Sheet URL |
| `GOOGLE_SERVICE_ACCOUNT_JSON` | Full service-account JSON key contents |
| `GOOGLE_AI_STUDIO_API_KEY` | Google AI Studio API key |
| `GROQ_API_KEY` | Optional backup-provider key |
| `EMAIL_SMTP_USERNAME` | Gmail account used to send the email |
| `EMAIL_SMTP_PASSWORD` | Gmail App Password for that account |

The service-account email needs **Editor** access to the spreadsheet. Gmail
SMTP uses `smtp.gmail.com:587`; create a Google App Password for the sending
account and do not use its regular account password. Email addresses are read
from the sheet, not from repository secrets. Keep all credentials in Actions
secrets; do not commit them.

After pushing the workflows to the default branch and adding the secrets, open
**Actions** and run **Hourly zero-day vulnerability scan** to test the setup.
Review the run logs and the `CVEs` tab. The hourly workflow is also available
from **Actions → Hourly zero-day vulnerability scan → Run workflow**.

If an AI provider returns HTTP 429, its quota or rate limit is exhausted; the
scanner now analyzes only zero-day candidates and caps AI analysis at five
articles per run. Check the provider's quota if 429s continue. HTTP 403 from
Groq means its key or selected model is not authorized; check the Groq console
and key, then inspect the provider's returned error detail in the next run.
Some publishers block GitHub-hosted runners or return invalid feed data, which
can also appear as source-specific 403 or feed parsing errors.

The workflows use the URLs in `Links`. Armis' supplied CVE page is
JavaScript-loaded and Shodan's homepage is a search/API platform, so those links
are currently skipped rather than treated as news feeds.

## Local use

The Windows local runner uses the installed Ollama model only; it does not call
Google AI Studio, Groq, or Ollama Cloud. It scans for new zero-day findings
affecting `App List`, emails each newly found Critical finding (using
`CVE Unavailable` when no CVE has been assigned), and sends the previous
Pacific day's report once per local calendar day. Running it again on the same
day repeats the scan but skips a second daily report. The sent-day marker is
stored in the ignored `output/local-run-state.json` file.

Install dependencies and make sure Ollama is running with `qwen3:8b` available:

```powershell
python -m pip install -r requirements.txt
ollama list
```

The existing `.env` must include the spreadsheet ID, service-account JSON path,
and Gmail SMTP username/App Password:

```powershell
CYBERINTEL_SPREADSHEET_ID=your_sheet_id
GOOGLE_APPLICATION_CREDENTIALS=C:\path\to\service-account.json
EMAIL_SMTP_USERNAME=cyberintel.sender@gmail.com
EMAIL_SMTP_PASSWORD=your_16_character_google_app_password
```

Run both jobs now from PowerShell:

```powershell
.\run_cyberintel.bat
```

Or run `python local_runner.py`. Logs are written to `output\local-run.log`.
The runner checks that the local Ollama server and configured model are
available before it contacts the feeds. Set `OLLAMA_MODEL` in `.env` only if
you want to use another model already installed locally.

To run it on a schedule, create a task in Windows Task Scheduler with
`run_cyberintel.bat` as the action. Set the task's **Start in** directory to
the CyberIntel project folder. Use a daily trigger for one daily run, or a
daily trigger with **Repeat task every** set to your preferred interval (for
example, 1 hour) to run scans more often. Each scheduled run sends at most one
daily report for that Pacific date. Keep the computer awake and Ollama running
for scheduled scans to execute. In the task's Settings, select **Do not start a
new instance** if the task is already running, so slow scans cannot overlap.

Example email formats (fictional data):

**Critical alert — one separate email per new Critical CVE**

```text
Subject: Critical Zero Day Vulnerability Found (11/22/26 3:22 P.M)

Critical vulnerabilities found that affect apps from the app list.

Vulnerability discovered affecting Windows 10
CVE: CVE-2026-12345
Affected Software/Hardware: Windows 10
Link: https://example.com/security-advisory
```

**Daily report — all matching zero-day findings from yesterday, including noncritical**

```text
Subject: Report for 11/21/26

Vulnerability discovered affecting CoolGPT
CVE: CVE-2026-12345
Affected Software/Hardware: CoolGPT
Severity: Medium
Link: https://example.com/coolgpt-advisory

Vulnerability discovered affecting EpicGPT
CVE: CVE-2026-12346
Affected Software/Hardware: EpicGPT
Severity: Critical
Link: https://example.com/epicgpt-advisory
```

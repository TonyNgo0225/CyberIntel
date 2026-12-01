"""Run CyberIntel locally with Ollama and send due vulnerability emails."""

import argparse
import json
import logging
import os
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

import cyberintel
import inventory_monitor

ROOT = Path(__file__).resolve().parent
LOG = logging.getLogger("cyberintel.local")


def _local_state_path():
    configured = os.getenv("CYBERINTEL_LOCAL_STATE_FILE", "output/local-run-state.json")
    path = Path(configured)
    return path if path.is_absolute() else ROOT / path


def _load_state(path):
    if not path.exists():
        return {}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Unable to read local run state {path}: {error}") from error
    if not isinstance(state, dict):
        raise RuntimeError(f"Local run state {path} must contain a JSON object")
    return state


def _save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    try:
        temporary_path.write_text(
            json.dumps(state, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(temporary_path, path)
    except OSError:
        temporary_path.unlink(missing_ok=True)
        raise


def _verify_local_model(model):
    request = urllib.request.Request("http://localhost:11434/api/tags")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read(1024 * 1024))
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as error:
        raise RuntimeError(
            "Cannot reach the local Ollama API at http://localhost:11434. "
            "Start Ollama and try again."
        ) from error
    if not isinstance(payload, dict) or not isinstance(payload.get("models"), list):
        raise RuntimeError("The local Ollama API returned an invalid model list")
    available = {
        item.get("name")
        for item in payload.get("models", [])
        if isinstance(item, dict)
    }
    if model not in available:
        raise RuntimeError(
            f"Local Ollama model {model!r} is not installed. "
            f"Install it with: ollama pull {model}"
        )


def run():
    os.chdir(ROOT)
    cyberintel.load_dotenv(ROOT / ".env")

    # The local runner must never fall back to a hosted AI provider.
    os.environ["CYBERINTEL_AI_PROVIDER"] = "ollama"
    model = os.getenv("OLLAMA_MODEL", "qwen3:8b").strip()
    if not model:
        raise ValueError("OLLAMA_MODEL cannot be empty")
    os.environ["OLLAMA_MODEL"] = model
    _verify_local_model(model)

    spreadsheet_id = os.getenv("CYBERINTEL_SPREADSHEET_ID", "").strip()
    credentials_path = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if not spreadsheet_id:
        raise ValueError("Set CYBERINTEL_SPREADSHEET_ID in .env")
    if not credentials_path:
        raise ValueError("Set GOOGLE_APPLICATION_CREDENTIALS in .env")

    state_path = _local_state_path()
    state = _load_state(state_path)
    today = datetime.now(inventory_monitor.PACIFIC).date().isoformat()

    scan_failures = None
    report_sent = False
    report_skipped = False
    report_failed = False
    try:
        scan_failures = inventory_monitor.run_monitor(
            spreadsheet_id,
            credentials_path,
            links_tab=os.getenv("CYBERINTEL_LINKS_TAB", "Links"),
            cve_tab=os.getenv("CYBERINTEL_VULNERABILITIES_TAB", "CVEs"),
            state_tab=os.getenv("CYBERINTEL_SCAN_STATE_TAB", "ScanState"),
            followup_tab=os.getenv("CYBERINTEL_FOLLOWUPS_TAB", "FollowUps"),
            app_list_tab=os.getenv("CYBERINTEL_APP_LIST_TAB", "App List"),
            emails_tab=os.getenv("CYBERINTEL_EMAILS_TAB", "Emails"),
            max_articles=int(os.getenv("CYBERINTEL_MAX_ARTICLES", "20")),
            max_ai_articles=int(os.getenv("CYBERINTEL_MAX_AI_ARTICLES", "5")),
        )
    except Exception:
        LOG.exception("Critical vulnerability scan failed")

    if state.get("daily_report_sent_on") == today:
        LOG.info("Daily report already sent today for the previous Pacific day; skipping")
        report_skipped = True
    else:
        try:
            finding_count = inventory_monitor.run_daily_report(
                spreadsheet_id, credentials_path
            )
            state["daily_report_sent_on"] = today
            _save_state(state_path, state)
            LOG.info("Daily report sent with %d finding(s)", finding_count)
            report_sent = True
        except Exception:
            LOG.exception("Daily report failed; it can be retried by running again")
            report_failed = True

    LOG.info(
        "Local run finished (scan_failures=%s, report_sent=%s, report_skipped=%s, "
        "report_failed=%s)",
        scan_failures,
        report_sent,
        report_skipped,
        report_failed,
    )
    return 1 if scan_failures is None or scan_failures or report_failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Run a critical zero-day scan with the local Ollama model, then send "
            "yesterday's report once per Pacific calendar day."
        )
    )
    parser.parse_args(argv)
    log_path = ROOT / "output" / "local-run.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(log_path, encoding="utf-8"),
        ],
    )
    try:
        return run()
    except (OSError, ValueError, RuntimeError) as error:
        LOG.error("%s", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

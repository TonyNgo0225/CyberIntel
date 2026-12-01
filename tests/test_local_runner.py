import json
import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

import local_runner


class LocalRunnerTests(unittest.TestCase):
    @patch("local_runner._verify_local_model")
    @patch("local_runner.cyberintel.load_dotenv")
    @patch("local_runner.inventory_monitor.run_monitor", return_value=0)
    @patch("local_runner.inventory_monitor.run_daily_report")
    def test_scan_runs_each_time_but_daily_report_is_skipped_after_first_send(
        self, daily_report, run_monitor, load_dotenv, verify_model
    ):
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "local-run-state.json"
            state_path.write_text(
                json.dumps({"daily_report_sent_on": "2026-11-22"}),
                encoding="utf-8",
            )
            now = datetime(
                2026, 11, 22, 15, 0, tzinfo=ZoneInfo("America/Los_Angeles")
            )
            with patch.dict(
                os.environ,
                {
                    "CYBERINTEL_LOCAL_STATE_FILE": str(state_path),
                    "CYBERINTEL_SPREADSHEET_ID": "sheet-id",
                    "GOOGLE_APPLICATION_CREDENTIALS": "service-account.json",
                },
                clear=False,
            ), patch("local_runner.datetime") as clock:
                clock.now.return_value = now
                result = local_runner.run()
                self.assertEqual(os.environ["CYBERINTEL_AI_PROVIDER"], "ollama")

            self.assertEqual(result, 0)
            run_monitor.assert_called_once()
            daily_report.assert_not_called()
            verify_model.assert_called_once_with("qwen3:8b")

    @patch("local_runner._verify_local_model")
    @patch("local_runner.cyberintel.load_dotenv")
    @patch("local_runner.inventory_monitor.run_monitor", return_value=0)
    @patch("local_runner.inventory_monitor.run_daily_report", return_value=2)
    def test_successful_report_date_is_persisted(
        self, daily_report, run_monitor, load_dotenv, verify_model
    ):
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "local-run-state.json"
            with patch.dict(
                os.environ,
                {
                    "CYBERINTEL_LOCAL_STATE_FILE": str(state_path),
                    "CYBERINTEL_SPREADSHEET_ID": "sheet-id",
                    "GOOGLE_APPLICATION_CREDENTIALS": "service-account.json",
                },
                clear=False,
            ), patch("local_runner.datetime") as clock:
                clock.now.return_value = datetime(
                    2026, 11, 22, 15, 0, tzinfo=ZoneInfo("America/Los_Angeles")
                )
                result = local_runner.run()

            self.assertEqual(result, 0)
            daily_report.assert_called_once_with("sheet-id", "service-account.json")
            self.assertEqual(
                json.loads(state_path.read_text(encoding="utf-8")),
                {"daily_report_sent_on": "2026-11-22"},
            )

    @patch("local_runner._verify_local_model")
    @patch("local_runner.cyberintel.load_dotenv")
    @patch("local_runner.inventory_monitor.run_monitor", return_value=0)
    @patch(
        "local_runner.inventory_monitor.run_daily_report",
        side_effect=RuntimeError("SMTP unavailable"),
    )
    def test_failed_report_is_not_marked_as_sent(
        self, daily_report, run_monitor, load_dotenv, verify_model
    ):
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "local-run-state.json"
            with patch.dict(
                os.environ,
                {
                    "CYBERINTEL_LOCAL_STATE_FILE": str(state_path),
                    "CYBERINTEL_SPREADSHEET_ID": "sheet-id",
                    "GOOGLE_APPLICATION_CREDENTIALS": "service-account.json",
                },
                clear=False,
            ), patch("local_runner.datetime") as clock:
                clock.now.return_value = datetime(
                    2026, 11, 22, 15, 0, tzinfo=ZoneInfo("America/Los_Angeles")
                )
                result = local_runner.run()

            self.assertEqual(result, 1)
            self.assertFalse(state_path.exists())


if __name__ == "__main__":
    unittest.main()

import io
import json
import os
import sys
import tempfile
import types
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

import cyberintel as app


RSS = b"""
<rss>
  <channel>
    <item>
      <link>https://example.org/post</link>
      <description>
        CVE-2025-12345 and CVE-2025-12345
      </description>
    </item>
  </channel>
</rss>
"""

RECORD = {
    "cveMetadata": {
        "datePublished": "2025-01-02T00:00:00Z"
    },
    "containers": {
        "cna": {
            "affected": [
                {
                    "vendor": "Acme",
                    "product": "Widget"
                }
            ]
        }
    }
}


class CollectorTests(unittest.TestCase):
    @patch("cyberintel.time.sleep")
    @patch("cyberintel.urllib.request.urlopen")
    def test_ai_post_retries_transient_server_errors(self, urlopen, sleep):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"ok": true}'
        urlopen.side_effect = [
            urllib.error.HTTPError(
                "https://provider.invalid",
                503,
                "Service Unavailable",
                {},
                io.BytesIO(b'{"error":{"message":"temporarily unavailable"}}'),
            ),
            response,
        ]

        result = app._post_json("https://provider.invalid", {}, {})

        self.assertEqual(result, {"ok": True})
        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once_with(1)

    @patch("cyberintel.urllib.request.urlopen")
    def test_ai_http_errors_include_provider_reason_without_response_dump(self, urlopen):
        body = json.dumps(
            {"error": {"message": "API key is not authorized", "status": "PERMISSION_DENIED"}}
        ).encode()
        urlopen.side_effect = urllib.error.HTTPError(
            "https://provider.invalid", 403, "Forbidden", {}, io.BytesIO(body)
        )

        with self.assertRaisesRegex(
            RuntimeError, "HTTP 403: API key is not authorized PERMISSION_DENIED"
        ):
            app._post_json("https://provider.invalid", {}, {})

    @patch("cyberintel.time.sleep")
    @patch("cyberintel.urllib.request.urlopen")
    def test_quota_errors_without_retry_after_fail_without_repeating(
        self, urlopen, sleep
    ):
        urlopen.side_effect = urllib.error.HTTPError(
            "https://provider.invalid",
            429,
            "Too Many Requests",
            {},
            io.BytesIO(
                b'{"error":{"message":"Daily request quota exhausted","status":"RESOURCE_EXHAUSTED"}}'
            ),
        )

        with self.assertRaisesRegex(
            RuntimeError, "HTTP 429: Daily request quota exhausted"
        ):
            app._post_json("https://provider.invalid", {}, {})

        urlopen.assert_called_once()
        sleep.assert_not_called()

    def test_atom(self):
        data = b"""
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <link rel="self" href="https://example.org/api"/>
            <link href="https://example.org/article"/>
            <summary>CVE-2025-12345</summary>
          </entry>
        </feed>
        """

        articles = app.parse_feed(data)

        self.assertEqual(
            articles[0][0],
            "https://example.org/article"
        )

    @patch("cyberintel.fetch")
    def test_collect_enriches_and_deduplicates(self, fetch):
        fetch.side_effect = [
            RSS,
            json.dumps(RECORD).encode(),
            RSS
        ]

        rows, failures = app.collect(
            [{"url": "https://example.org/feed"}] * 2
        )

        self.assertEqual(failures, 0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            rows[0][1:4],
            [
                "CVE-2025-12345",
                "Acme Widget",
                "2025-01-02T00:00:00Z"
            ]
        )

    @patch("cyberintel.fetch")
    def test_lookup_failure_is_retryable_next_run(self, fetch):
        fetch.side_effect = [
            RSS,
            ValueError("unavailable")
        ]

        rows, failures = app.collect(
            [{"url": "https://example.org/feed"}]
        )

        self.assertEqual(rows, [])
        self.assertEqual(failures, 1)

    def test_sheet_dedup(self):
        rows = [
            [
                "https://a",
                "CVE-2025-12345",
                "Acme",
                "date",
                "now"
            ],
            [
                "https://b",
                "CVE-2025-12345",
                "Acme",
                "date",
                "now"
            ]
        ]

        self.assertEqual(
            app.new_rows(rows + rows, rows[:1]),
            rows[1:]
        )

    def test_unknown_and_rejected(self):
        self.assertEqual(
            app.cve_details({}),
            ("Unknown", "Unknown")
        )

        rejected = {
            "cveMetadata": {
                "state": "REJECTED"
            }
        }

        self.assertEqual(
            app.cve_details(rejected)[0],
            "Rejected CVE"
        )

    def test_csv_formula_protection(self):
        self.assertEqual(
            app.csv_safe("=1+1"),
            "'=1+1"
        )

    def test_load_dotenv_reads_json_values_without_overriding_shell(self):
        with tempfile.TemporaryDirectory() as directory:
            env_path = Path(directory) / ".env"
            env_path.write_text(
                'TEST_CYBERINTEL_KEY="key with = and #"\n'
                'TEST_CYBERINTEL_ID="sheet-id"\n',
                encoding="utf-8"
            )
            with patch.dict(
                os.environ,
                {"TEST_CYBERINTEL_ID": "shell-value"},
                clear=False
            ):
                app.load_dotenv(env_path)

                self.assertEqual(
                    os.environ["TEST_CYBERINTEL_KEY"],
                    "key with = and #"
                )
                self.assertEqual(
                    os.environ["TEST_CYBERINTEL_ID"],
                    "shell-value"
                )

    def test_load_dotenv_accepts_windows_path_quotes(self):
        with tempfile.TemporaryDirectory() as directory:
            env_path = Path(directory) / ".env"
            env_path.write_text(
                'TEST_CYBERINTEL_PATH="C:\\keys\\service-account.json"\n',
                encoding="utf-8"
            )
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("TEST_CYBERINTEL_PATH", None)
                app.load_dotenv(env_path)
                self.assertEqual(
                    os.environ["TEST_CYBERINTEL_PATH"],
                    "C:\\keys\\service-account.json"
                )

    def test_article_html_removes_script_content(self):
        title, text = app.parse_article_html(
            b"<html><title>Threat update</title><script>secret()</script>"
            b"<p>CVE-2025-12345 details</p></html>"
        )

        self.assertEqual(title, "Threat update")
        self.assertEqual(text, "Threat update CVE-2025-12345 details")

    @patch("cyberintel._groq_analyze", return_value={"summary": "Analyzed"})
    @patch("cyberintel._gemini_analyze", side_effect=RuntimeError("unavailable"))
    def test_google_failure_uses_groq_backup(self, google, groq):
        analysis, provider = app.analyze_article(
            {"article_text": "A cybersecurity article"},
            google_key="google-key",
            groq_key="groq-key"
        )

        self.assertEqual(analysis["summary"], "Analyzed")
        self.assertEqual(provider, "Groq")
        google.assert_called_once()
        groq.assert_called_once()

    @patch(
        "cyberintel._post_json",
        return_value={
            "candidates": [
                {"content": {"parts": [{"text": '{"summary":"Gemini result"}'}]}}
            ]
        },
    )
    def test_gemini_request(self, post_json):
        result = app._gemini_analyze(
            {"article_text": "Article body"},
            "api-key",
            "gemini-test"
        )

        self.assertEqual(result, {"summary": "Gemini result"})
        args, kwargs = post_json.call_args
        self.assertIn("/models/gemini-test:generateContent", args[0])
        self.assertIn("key=api-key", args[0])
        self.assertEqual(
            args[1]["generationConfig"]["responseMimeType"],
            "application/json"
        )

    @patch(
        "cyberintel._post_json",
        return_value={
            "choices": [{"message": {"content": '{"summary":"Groq result"}'}}]
        },
    )
    def test_groq_request(self, post_json):
        result = app._groq_analyze(
            {"article_text": "Article body"},
            "api-key",
            "groq-test"
        )

        self.assertEqual(result, {"summary": "Groq result"})
        args, kwargs = post_json.call_args
        self.assertEqual(
            args[0],
            "https://api.groq.com/openai/v1/chat/completions"
        )
        self.assertEqual(args[2]["Authorization"], "Bearer api-key")
        self.assertEqual(
            args[1]["response_format"],
            {"type": "json_object"}
        )

    @patch(
        "cyberintel._post_json",
        return_value={"message": {"content": '{"summary":"Local result"}'}},
    )
    def test_ollama_request_uses_local_json_chat_api(self, post_json):
        result = app._ollama_analyze({"article_text": "Article body"}, "qwen3:8b")

        self.assertEqual(result, {"summary": "Local result"})
        args, kwargs = post_json.call_args
        self.assertEqual(args[0], "http://localhost:11434/api/chat")
        self.assertEqual(args[1]["model"], "qwen3:8b")
        self.assertEqual(args[1]["format"], "json")
        self.assertFalse(args[1]["stream"])
        self.assertEqual(kwargs["timeout"], 300)

    @patch("cyberintel._gemini_analyze")
    @patch("cyberintel._groq_analyze")
    @patch("cyberintel._ollama_analyze", return_value={"summary": "Local result"})
    def test_ollama_provider_never_uses_hosted_ai(
        self, ollama, groq, gemini
    ):
        with patch.dict(
            os.environ,
            {
                "CYBERINTEL_AI_PROVIDER": "ollama",
                "OLLAMA_MODEL": "qwen3:8b",
                "GOOGLE_AI_STUDIO_API_KEY": "unused",
                "GROQ_API_KEY": "unused",
            },
        ):
            result, provider = app.analyze_article({"article_text": "Article body"})

        self.assertEqual(result, {"summary": "Local result"})
        self.assertEqual(provider, "Ollama")
        ollama.assert_called_once_with({"article_text": "Article body"}, "qwen3:8b")
        groq.assert_not_called()
        gemini.assert_not_called()

    @patch(
        "cyberintel.analyze_article",
        return_value=(
            {
                "headline": "Model headline",
                "published_date": "2025-01-02",
                "summary": "A concise summary",
                "topics": ["ransomware", "healthcare"],
                "threats": ["data theft"],
                "cves": [],
                "severity": "high",
                "recommended_action": "Apply the vendor patch",
            },
            "Google AI Studio",
        )
    )
    @patch("cyberintel.fetch")
    def test_collect_articles_scrapes_and_shapes_analysis(self, fetch, analyze):
        feed = b"""
        <rss><channel><item>
          <title>Feed headline</title>
          <link>https://example.org/article</link>
          <pubDate>2025-01-01</pubDate>
          <description>Article excerpt CVE-2025-12345</description>
        </item></channel></rss>
        """
        fetch.side_effect = [
            feed,
            b"<html><title>Page headline</title><p>Page content</p></html>",
        ]

        rows, failures = app.collect_articles(
            [{"name": "Example", "url": "https://example.org/feed"}]
        )

        self.assertEqual(failures, 0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0:4], [
            "https://example.org/article",
            "Example",
            "Model headline",
            "2025-01-02",
        ])
        self.assertEqual(rows[0][5:11], [
            "ransomware; healthcare",
            "data theft",
            "CVE-2025-12345",
            "High",
            "Apply the vendor patch",
            "Google AI Studio",
        ])
        analyze.assert_called_once()

    @patch(
        "cyberintel.collect",
        return_value=(
            [
                [
                    "https://example.org",
                    "CVE-2025-12345",
                    "Acme",
                    "date",
                    "now"
                ]
            ],
            0
        )
    )
    @patch("cyberintel.append_to_sheet")
    def test_default_cli_writes_csv_without_sheet_access(
        self,
        append,
        collect
    ):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "rows.csv"

            result = app.main(["--output", str(output)])

            self.assertEqual(result, 0)
            self.assertIn(
                "CVE-2025-12345",
                output.read_text()
            )
            append.assert_not_called()

    def test_sheet_append_and_header_guard(self):
        api = MagicMock()
        api.get.return_value.execute.return_value = {
            "values": [app.HEADERS]
        }

        build = MagicMock()
        build.return_value.spreadsheets.return_value.values.return_value = api

        account = types.ModuleType(
            "google.oauth2.service_account"
        )
        account.Credentials = MagicMock()

        modules = {
            "google": types.ModuleType("google"),
            "google.oauth2": types.ModuleType("google.oauth2"),
            "google.oauth2.service_account": account,
            "googleapiclient": types.ModuleType("googleapiclient"),
            "googleapiclient.discovery": types.ModuleType(
                "googleapiclient.discovery"
            )
        }
        modules["googleapiclient.discovery"].build = build

        row = [
            "https://a",
            "CVE-2025-12345",
            "Acme",
            "date",
            "now"
        ]

        with patch.dict(sys.modules, modules):
            count = app.append_to_sheet(
                [row],
                "spreadsheet-id",
                "Vulnerabilities",
                "key.json"
            )

            self.assertEqual(count, 1)
            self.assertEqual(
                api.append.call_args.kwargs["valueInputOption"],
                "RAW"
            )
            self.assertEqual(
                api.append.call_args.kwargs["body"],
                {"values": [row]}
            )

            api.get.return_value.execute.return_value = {
                "values": [["Other columns"]]
            }

            with self.assertRaises(ValueError):
                app.append_to_sheet(
                    [row],
                    "spreadsheet-id",
                    "Vulnerabilities",
                    "key.json"
                )

    def test_article_sheet_append_and_header_guard(self):
        api = MagicMock()
        api.get.return_value.execute.side_effect = [
            {"values": [app.ARTICLE_HEADERS]},
            {"values": [["https://old.example/article"]]},
        ]

        build = MagicMock()
        build.return_value.spreadsheets.return_value.values.return_value = api

        account = types.ModuleType("google.oauth2.service_account")
        account.Credentials = MagicMock()
        modules = {
            "google": types.ModuleType("google"),
            "google.oauth2": types.ModuleType("google.oauth2"),
            "google.oauth2.service_account": account,
            "googleapiclient": types.ModuleType("googleapiclient"),
            "googleapiclient.discovery": types.ModuleType(
            "googleapiclient.discovery"
            ),
        }
        modules["googleapiclient.discovery"].build = build
        row = ["https://new.example/article"] + ["value"] * (
            len(app.ARTICLE_HEADERS) - 1
        )

        with patch.dict(sys.modules, modules):
            count = app.append_articles_to_sheet(
                [row],
                "spreadsheet-id",
                "Articles",
                "key.json"
            )

        self.assertEqual(count, 1)
        self.assertEqual(
            api.append.call_args.kwargs["body"],
            {"values": [row]}
        )


if __name__ == "__main__":
    unittest.main()

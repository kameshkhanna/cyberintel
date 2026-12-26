"""Regression tests for bounded RSS downloads and fallback behaviour."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest.mock import patch

from scripts import fetch_world


CISA_URL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
OTHER_URL = "https://example.org/feed.xml"


def rss_feed(source_url, size=None):
    published = format_datetime(datetime.now(timezone.utc))
    xml = (
        "<rss><channel><item>"
        "<title>Security advisory update</title>"
        f"<link>{source_url}/article</link>"
        f"<pubDate>{published}</pubDate>"
        "</item></channel></rss>"
    ).encode()

    if size is not None:
        assert size >= len(xml)
        xml += b" " * (size - len(xml))

    return xml


class FakeResponse(io.BytesIO):
    def __init__(self, content, content_length=None):
        super().__init__(content)
        self.headers = {}
        if content_length is not None:
            self.headers["Content-Length"] = str(content_length)


class FetchWorldTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.dest = Path(self.temp.name) / "world.json"

        dest_patch = patch.object(fetch_world, "DEST", self.dest)
        dest_patch.start()
        self.addCleanup(dest_patch.stop)

    def run_collector(self, feeds, responses):
        def open_mock(request, timeout):
            return FakeResponse(*responses[request.full_url])

        with (
            patch.object(fetch_world, "FEEDS", feeds),
            patch.object(fetch_world, "urlopen", side_effect=open_mock),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = fetch_world.main()

        return result, json.loads(self.dest.read_text()), errors.getvalue()

    def test_cisa_feed_above_two_mb_is_accepted(self):
        result, snapshot, errors = self.run_collector(
            {"CISA Advisories": CISA_URL},
            {CISA_URL: (rss_feed("https://www.cisa.gov", 3_007_272), None)},
        )

        self.assertEqual(result, 0)
        self.assertEqual(snapshot["sources"][0]["status"], "ok")
        self.assertEqual(snapshot["sources"][0]["items"], 1)
        self.assertEqual(len(snapshot["articles"]), 1)
        self.assertEqual(errors, "")

    def test_cisa_above_five_mb_preserves_previous_articles(self):
        previous = {
            "articles": [{
                "title": "Previously collected advisory",
                "url": "https://www.cisa.gov/previous",
                "source": "CISA Advisories",
                "published_at": datetime.now(timezone.utc).isoformat(),
                "category": "Cyber news",
            }],
            "sources": [{
                "source": "CISA Advisories",
                "status": "ok",
                "items": 1,
                "last_success_at": "2026-12-20T00:00:00+00:00",
            }],
        }
        self.dest.write_text(json.dumps(previous))

        result, snapshot, errors = self.run_collector(
            {
                "CISA Advisories": CISA_URL,
                "BleepingComputer": OTHER_URL,
            },
            {
                CISA_URL: (rss_feed("https://www.cisa.gov", 5_000_001), None),
                OTHER_URL: (rss_feed("https://example.org"), None),
            },
        )

        self.assertEqual(result, 0)
        statuses = {s["source"]: s for s in snapshot["sources"]}
        self.assertEqual(statuses["CISA Advisories"]["status"], "failed")
        self.assertEqual(statuses["BleepingComputer"]["status"], "ok")
        self.assertEqual(
            statuses["CISA Advisories"]["last_success_at"],
            "2026-12-20T00:00:00+00:00",
        )
        self.assertTrue(any(
            a["url"] == "https://www.cisa.gov/previous"
            for a in snapshot["articles"]
        ))
        self.assertIn("5000000 byte limit", errors)

    def test_other_feeds_retain_two_mb_limit(self):
        result, snapshot, errors = self.run_collector(
            {
                "BleepingComputer": OTHER_URL,
                "CISA Advisories": CISA_URL,
            },
            {
                OTHER_URL: (rss_feed("https://example.org", 2_000_001), None),
                CISA_URL: (rss_feed("https://www.cisa.gov"), None),
            },
        )

        self.assertEqual(result, 0)
        statuses = {s["source"]: s for s in snapshot["sources"]}
        self.assertEqual(statuses["BleepingComputer"]["status"], "failed")
        self.assertEqual(statuses["CISA Advisories"]["status"], "ok")
        self.assertIn("2000000 byte limit", errors)

    def test_content_length_is_checked_before_download(self):
        result, snapshot, errors = self.run_collector(
            {
                "CISA Advisories": CISA_URL,
                "BleepingComputer": OTHER_URL,
            },
            {
                CISA_URL: (
                    rss_feed("https://www.cisa.gov"),
                    5_000_001,
                ),
                OTHER_URL: (rss_feed("https://example.org"), None),
            },
        )

        self.assertEqual(result, 0)
        statuses = {s["source"]: s for s in snapshot["sources"]}
        self.assertEqual(statuses["CISA Advisories"]["status"], "failed")
        self.assertEqual(statuses["BleepingComputer"]["status"], "ok")
        self.assertIn("5000000 byte limit", errors)


if __name__ == "__main__":
    unittest.main()

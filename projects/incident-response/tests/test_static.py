"""Offline structure checks; not a substitute for Windows runtime tests."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / 'CyberIntel-IR.ps1').read_text()

class PackagingTests(unittest.TestCase):
    def test_basic_profiles(self):
        self.assertIn("[ValidateSet('Standard','Extended')]", SCRIPT)
        self.assertIn('ConfirmSensitiveCollection', SCRIPT)
        self.assertIn('MaxEvents', SCRIPT)

    def test_no_credential_hives(self):
        self.assertNotRegex(SCRIPT, r"reg\.exe\s+save\s+[^\n]*\\(?:SAM|SECURITY)\b")
        self.assertNotIn('Invoke-WebRequest', SCRIPT)
        self.assertNotIn('Invoke-RestMethod', SCRIPT)

    def test_archive_manifest_and_cleanup(self):
        for name in ('SHA256-manifest.csv', 'Collection-status.csv', 'Warnings.txt', 'Collection-summary.json', 'Compress-Archive'):
            self.assertIn(name, SCRIPT)
        self.assertIn('finally {', SCRIPT)

    def test_license_documented(self):
        self.assertIn('Prasanth', (ROOT / 'README.md').read_text())
        self.assertIn('BSD 3-Clause', (ROOT / 'LICENSE').read_text())

if __name__ == '__main__': unittest.main()

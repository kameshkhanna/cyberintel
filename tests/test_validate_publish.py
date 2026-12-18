import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import validate_publish as vp


class TestShodanHistoryValidation(unittest.TestCase):

    def setUp(self):
        self.valid_history = {
            "source": "Shodan /shodan/host/count",
            "snapshots": [
                {
                    "date": (vp.NOW.date() - vp.dt.timedelta(days=1)).isoformat(),
                    "totals": {
                        "Nginx": 120,
                        "Apache HTTP": 80
                    }
                }
            ]
        }

        self.shodan_data = {
            "generated_at": vp.NOW.isoformat(),
            "technologies": {}
        }

    def validate_history(self, history):
        with patch.object(vp, "load", return_value=history):
            return vp.validate(
                "shodan",
                self.shodan_data,
                "shodan.json",
                None,
                None
            )

    def test_valid_history(self):
        self.validate_history(self.valid_history)

    def test_duplicate_dates_rejected(self):
        history = copy.deepcopy(self.valid_history)
        history["snapshots"].append(copy.deepcopy(history["snapshots"][0]))
        with self.assertRaises(ValueError):
            self.validate_history(history)

    def test_negative_counts_rejected(self):
        history = copy.deepcopy(self.valid_history)
        history["snapshots"][0]["totals"]["Nginx"] = -5
        with self.assertRaises(ValueError):
            self.validate_history(history)

    def test_boolean_counts_rejected(self):
        history = copy.deepcopy(self.valid_history)
        history["snapshots"][0]["totals"]["Nginx"] = True
        with self.assertRaises(ValueError):
            self.validate_history(history)

    def test_malformed_dates_rejected(self):
        history = copy.deepcopy(self.valid_history)
        history["snapshots"][0]["date"] = "2026-99-99"
        with self.assertRaises(ValueError):
            self.validate_history(history)

    def test_future_dates_rejected(self):
        history = copy.deepcopy(self.valid_history)
        history["snapshots"][0]["date"] = (
            vp.NOW.date() + vp.dt.timedelta(days=10)
        ).isoformat()
        with self.assertRaises(ValueError):
            self.validate_history(history)

    def test_invalid_record_rejected(self):
        history = copy.deepcopy(self.valid_history)
        history["snapshots"] = ["invalid"]
        with self.assertRaises(ValueError):
            self.validate_history(history)

    def test_invalid_totals_rejected(self):
        history = copy.deepcopy(self.valid_history)
        history["snapshots"][0]["totals"] = []
        with self.assertRaises(ValueError):
            self.validate_history(history)


if __name__ == "__main__":
    unittest.main()

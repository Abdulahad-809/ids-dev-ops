"""Tests for the Flask inference API using the real trained model."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
from ids.samples import SAMPLES  # noqa: E402


class TestInferenceAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = create_app().test_client()

    def test_health(self):
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["n_features"], 77)

    def test_features_exclude_port(self):
        feats = self.client.get("/features").get_json()["features"]
        self.assertNotIn("Destination Port", feats)
        self.assertIn("Flow Duration", feats)

    def test_model_info(self):
        info = self.client.get("/model").get_json()
        self.assertEqual(info["type"], "RandomForestClassifier")
        self.assertEqual(len(info["top_features"]), 10)

    def test_samples_match_expected_label(self):
        flows = [s["features"] for s in SAMPLES.values()]
        r = self.client.post("/predict", json={"flows": flows})
        self.assertEqual(r.status_code, 200)
        got = [x["prediction"] for x in r.get_json()["results"]]
        self.assertEqual(got, [s["expected"] for s in SAMPLES.values()])

    def test_invalid_row_reported(self):
        flow = dict(SAMPLES["benign_dns"]["features"])
        flow["Flow Bytes/s"] = "Infinity"
        r = self.client.post("/predict", json={"flows": [flow]})
        self.assertEqual(r.get_json()["results"][0]["prediction"], "INVALID")

    def test_strict_mode_rejects_missing_features(self):
        r = self.client.post("/predict", json={"flows": [{"Flow Duration": 5}], "strict": True})
        self.assertEqual(r.status_code, 400)

    def test_bad_payloads(self):
        self.assertEqual(self.client.post("/predict", data="x", content_type="text/plain").status_code, 400)
        self.assertEqual(self.client.post("/predict", json={"flows": []}).status_code, 400)
        self.assertEqual(self.client.post("/predict", json={"flows": [1, 2]}).status_code, 400)


if __name__ == "__main__":
    unittest.main()

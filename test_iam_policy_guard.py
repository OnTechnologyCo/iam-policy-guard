import json
import unittest
from pathlib import Path

from cli.iam_policy_guard import audit_iam_policy, main


SAMPLES = Path(__file__).parent / "samples"


class TestIamPolicyGuard(unittest.TestCase):
    def test_hardened_policy_scores_100(self) -> None:
        doc = json.loads((SAMPLES / "hardened_iam_policy.json").read_text(encoding="utf-8"))
        report = audit_iam_policy(doc)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "LEAST_PRIVILEGE")
        self.assertEqual(report["findingCount"], 0)
        self.assertEqual(main([str(SAMPLES / "hardened_iam_policy.json")]), 0)

    def test_vulnerable_policy_catches_all_8_rules(self) -> None:
        doc = json.loads((SAMPLES / "vulnerable_iam_policy.json").read_text(encoding="utf-8"))
        report = audit_iam_policy(doc)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"IAM-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "OVER_PRIVILEGED")
        self.assertEqual(main([str(SAMPLES / "vulnerable_iam_policy.json")]), 1)


if __name__ == "__main__":
    unittest.main()

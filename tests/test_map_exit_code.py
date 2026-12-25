import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from map_exit_code import CLEAN, DID_NOT_RUN, FINDINGS, map_exit_code  # noqa: E402

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "map_exit_code.py"


class MapExitCode(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.log = Path(self.dir.name) / "audit.json"

    def tearDown(self) -> None:
        self.dir.cleanup()

    def write(self, record: object) -> None:
        self.log.write_text(json.dumps(record), encoding="utf-8")

    def test_clean_review(self) -> None:
        self.write({"status": "ok", "critical_high_count": 0})
        self.assertEqual(map_exit_code(0, self.log), CLEAN)

    def test_review_with_blocking_findings(self) -> None:
        self.write({"status": "ok", "critical_high_count": 2})
        self.assertEqual(map_exit_code(1, self.log), FINDINGS)

    def test_crash_with_no_record_is_not_a_finding(self) -> None:
        self.assertEqual(map_exit_code(1, self.log), DID_NOT_RUN)

    def test_crash_with_error_record_is_not_a_finding(self) -> None:
        self.write({"status": "error", "critical_high_count": 0})
        self.assertEqual(map_exit_code(1, self.log), DID_NOT_RUN)

    def test_reviewer_error_exit(self) -> None:
        self.write({"status": "ok", "critical_high_count": 0})
        self.assertEqual(map_exit_code(2, self.log), DID_NOT_RUN)

    def test_exit_one_with_no_blocking_count_is_not_a_finding(self) -> None:
        self.write({"status": "ok", "critical_high_count": 0})
        self.assertEqual(map_exit_code(1, self.log), DID_NOT_RUN)

    def test_exit_zero_contradicting_record_is_not_clean(self) -> None:
        self.write({"status": "ok", "critical_high_count": 3})
        self.assertEqual(map_exit_code(0, self.log), DID_NOT_RUN)

    def test_unparseable_record(self) -> None:
        self.log.write_text("{not json", encoding="utf-8")
        self.assertEqual(map_exit_code(0, self.log), DID_NOT_RUN)

    def test_non_object_record(self) -> None:
        self.write([1, 2])
        self.assertEqual(map_exit_code(0, self.log), DID_NOT_RUN)

    def test_non_integer_count(self) -> None:
        for count in ("1", True, None, 1.5):
            with self.subTest(count=count):
                self.write({"status": "ok", "critical_high_count": count})
                self.assertEqual(map_exit_code(1, self.log), DID_NOT_RUN)

    def test_cli_prints_the_code(self) -> None:
        self.write({"status": "ok", "critical_high_count": 1})
        out = subprocess.run(
            [sys.executable, str(SCRIPT), "1", str(self.log)],
            check=True, capture_output=True, text=True,
        )
        self.assertEqual(out.stdout.strip(), str(FINDINGS))

    def test_cli_rejects_bad_arguments(self) -> None:
        out = subprocess.run(
            [sys.executable, str(SCRIPT), "x", str(self.log)],
            capture_output=True, text=True,
        )
        self.assertEqual(out.returncode, 64)
        self.assertEqual(out.stdout, "")


if __name__ == "__main__":
    unittest.main()

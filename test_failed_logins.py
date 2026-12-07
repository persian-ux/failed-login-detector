import tempfile
import unittest
from pathlib import Path

from failed_logins import find_failed_logins


class FailedLoginsTests(unittest.TestCase):
    def test_counts_failed_logins_by_ip(self):
        sample = (
            "FAILED_LOGIN user=a ip=192.0.2.10\n"
            "SUCCESS_LOGIN user=b ip=192.0.2.20\n"
            "FAILED_LOGIN user=a ip=192.0.2.10\n"
            "FAILED_LOGIN user=c ip=198.51.100.7\n"
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = Path(temp_dir) / "auth.log"
            log_path.write_text(sample, encoding="utf-8")

            counts = find_failed_logins(log_path)

        self.assertEqual(counts["192.0.2.10"], 2)
        self.assertEqual(counts["198.51.100.7"], 1)
        self.assertNotIn("192.0.2.20", counts)


if __name__ == "__main__":
    unittest.main()

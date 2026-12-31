"""Exercise delayed Traffic updates without opening listeners."""
import unittest
from unittest.mock import Mock, call, patch

from loopback import Pilot


class CompletionTests(unittest.TestCase):
    @patch("loopback.time.sleep")
    def test_late_detection_is_included(self, sleep):
        app = Mock(spec=Pilot)
        findings = [{"site": "Pilot", "detections": 1}]
        app.api.side_effect = [
            {"requests": [], "inProgress": 0},
            {"requests": [{"id": 12}], "inProgress": 1},
            {"requests": [{"id": 12}], "inProgress": 0},
            {"entries": findings},
        ]
        self.assertEqual(Pilot.completed_report(app, 12), findings)
        self.assertEqual(app.api.call_args_list, [call("live?after=11")] * 3 + [call("waf/report")])
        self.assertEqual(sleep.call_count, 2)

    def test_extra_visitor_fails_the_run(self):
        app = Mock(spec=Pilot)
        app.api.return_value = {"requests": [{"id": 13}], "inProgress": 0}
        with self.assertRaisesRegex(RuntimeError, "Unexpected visitor request count"):
            Pilot.completed_report(app, 12)

    @patch("loopback.time.sleep")
    def test_pending_request_never_produces_a_report(self, _sleep):
        app = Mock(spec=Pilot)
        app.api.return_value = {"requests": [{"id": 12}], "inProgress": 1}
        with self.assertRaises(TimeoutError):
            Pilot.completed_report(app, 12)
        self.assertNotIn(call("waf/report"), app.api.call_args_list)


if __name__ == "__main__":
    unittest.main()

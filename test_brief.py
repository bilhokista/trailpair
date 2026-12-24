import unittest

from brief import packet, verify


class Handoff(unittest.TestCase):
    def test_minimization(self):
        data = packet([dict(user="PRIVATE", grant_actor="PRIVATE", key_offset_seconds=1)])
        self.assertNotIn("PRIVATE", str(data))

    def test_response_contract(self):
        data = packet([dict(key_offset_seconds=-440)])
        row = dict(case=1, offset_seconds=-440, check="approval")
        self.assertEqual(len(verify(data, [row])), 1)
        for reply in [[], [row, row], [dict(row, offset_seconds=440)],
                      [dict(row, verdict="malicious")], [dict(row, check="disable")]]:
            with self.assertRaises(ValueError):
                verify(data, reply)

import unittest

from pii_scanner.detectors.base import PIIType
from pii_scanner.detectors.regex import RegexDetector


class DateOfBirthDetection(unittest.TestCase):
    def setUp(self):
        self.detector = RegexDetector()

    def dobs(self, text):
        return [e.text for e in self.detector.detect(text) if e.entity_type == PIIType.DATE_OF_BIRTH]

    def test_real_dates_are_found(self):
        self.assertEqual(self.dobs("dob 02/29/2000"), ["02/29/2000"])
        self.assertEqual(self.dobs("dob 1990-12-31"), ["1990-12-31"])

    def test_impossible_dates_are_not_found(self):
        self.assertEqual(self.dobs("dob 02/31/1990"), [])
        self.assertEqual(self.dobs("dob 02/29/1900"), [])
        self.assertEqual(self.dobs("dob 1990-02-31"), [])
        self.assertEqual(self.dobs("dob 04/31/1990"), [])


if __name__ == "__main__":
    unittest.main()

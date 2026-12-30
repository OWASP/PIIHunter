import unittest

from pii_scanner.detectors.base import PIIType
from pii_scanner.detectors.regex import RegexDetector


class ApiKeyDetection(unittest.TestCase):
    def setUp(self):
        self.detector = RegexDetector()

    def api_keys(self, text):
        return [e for e in self.detector.detect(text) if e.entity_type == PIIType.API_KEY]

    def test_labelled_api_key_is_found(self):
        text = "api_key = 'abcd1234efgh5678ijkl9012'"
        found = self.api_keys(text)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].text, "abcd1234efgh5678ijkl9012")
        self.assertEqual(text[found[0].start:found[0].end], found[0].text)

    def test_labelled_secret_key_is_found(self):
        found = self.api_keys("secret_key: abcd1234efgh5678ijkl9012")
        self.assertEqual(len(found), 1)

    def test_plain_long_word_is_not_api_key(self):
        self.assertEqual(self.api_keys("word " + "a" * 40), [])


if __name__ == "__main__":
    unittest.main()

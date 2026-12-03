import unittest
from karos.core import normalize_domain, validate_public_ip, KarosError, summarize

class CoreTests(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(normalize_domain("https://Example.com/path"), "example.com")

    def test_reject_bad_domain(self):
        with self.assertRaises(KarosError):
            normalize_domain("not a domain")

    def test_public_ip(self):
        self.assertEqual(validate_public_ip("8.8.8.8"), "8.8.8.8")

    def test_reject_private_ip(self):
        with self.assertRaises(KarosError):
            validate_public_ip("192.168.1.1")

    def test_summary(self):
        report = {"scope":{"domain":"example.com"},"dns":{"addresses":["1.1.1.1"]},
                  "tls":{"verified":True},"http":{"status":200,"checks":{
                  "content-security-policy":{"present":False}}},
                  "robots_txt":{"available":True},"security_txt":{"available":False}}
        out = summarize(report)
        self.assertEqual(out["domain"], "example.com")
        self.assertEqual(out["missing_security_headers"], ["content-security-policy"])

if __name__ == "__main__":
    unittest.main()

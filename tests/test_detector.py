import unittest
from detector import analyze_url


def reasons_text(result):
    return " ".join(result["reasons"])


class DetectorTests(unittest.TestCase):
    # ---- validation ----
    def test_empty_and_blank_rejected(self):
        self.assertFalse(analyze_url("")["valid"])
        self.assertFalse(analyze_url("   ")["valid"])

    def test_non_web_schemes_rejected(self):
        for u in ("javascript:alert(1)", "data:text/html,hi", "file:///etc/passwd", "mailto:a@b.com"):
            r = analyze_url(u)
            self.assertFalse(r["valid"], u)
            self.assertIn("HTTP", r["error"])

    def test_too_long_rejected(self):
        self.assertFalse(analyze_url("https://example.com/" + "a" * 2100)["valid"])

    def test_spaces_and_bad_port_rejected(self):
        self.assertFalse(analyze_url("https://a b.com")["valid"])
        self.assertFalse(analyze_url("https://example.com:99999")["valid"])

    def test_invalid_tld_rejected(self):
        self.assertFalse(analyze_url("http://example.123")["valid"])

    # ---- legitimate sites must not be flagged ----
    def test_popular_sites_low_risk(self):
        for u in ("https://example.com", "https://google.com", "https://accounts.google.com/signin",
                  "https://www.amazon.com", "https://store.steampowered.com/app/570",
                  "https://www.roblox.com/games/123", "https://www.anker.com", "https://github.com/u/r",
                  "https://www.bbc.co.uk/news", "https://login.microsoftonline.com"):
            r = analyze_url(u)
            self.assertEqual(r["verdict"], "Low Risk", (u, r["reasons"]))
            self.assertEqual(r["risk_score"], 0, (u, r["reasons"]))

    def test_substring_words_not_matched(self):
        self.assertEqual(analyze_url("https://supportive.com")["risk_score"], 0)
        self.assertEqual(analyze_url("https://myupdates.org")["risk_score"], 0)

    def test_scheme_less_not_penalised_for_http(self):
        r = analyze_url("example.com")
        self.assertTrue(r["valid"])
        self.assertEqual(r["risk_score"], 0)
        self.assertEqual(r["scheme"], "https")

    # ---- phishing patterns ----
    def test_http_adds_warning(self):
        self.assertIn("HTTP rather than HTTPS", reasons_text(analyze_url("http://example.com")))

    def test_ip_host_flagged(self):
        self.assertIn("IP address", reasons_text(analyze_url("http://192.0.2.10/login")))

    def test_obfuscated_ip_flagged(self):
        for u in ("http://3232235777/", "http://0xc0.0xa8.1.1/"):
            r = analyze_url(u)
            self.assertTrue(r["valid"], u)
            self.assertIn("obfuscated", reasons_text(r))

    def test_shortener_flagged(self):
        self.assertIn("URL-shortening", reasons_text(analyze_url("https://bit.ly/example")))

    def test_brand_in_subdomain_is_high_risk(self):
        self.assertEqual(analyze_url("https://paypal.com.evil-login.tk/verify")["verdict"], "High Risk")

    def test_lookalike_brand_flagged(self):
        r = analyze_url("http://paypa1-secure.com")
        self.assertEqual(r["verdict"], "High Risk")
        self.assertIn("look-alike", reasons_text(r))

    def test_at_symbol_disguise(self):
        r = analyze_url("http://google.com@evil.com/login")
        self.assertEqual(r["hostname"], "evil.com")
        self.assertEqual(r["verdict"], "High Risk")

    def test_game_scam_flagged(self):
        r = analyze_url("https://free-robux-generator.xyz/claim")
        self.assertIn(r["verdict"], ("Suspicious", "High Risk"))
        self.assertNotEqual(analyze_url("https://roblox-free.com/robux")["verdict"], "Low Risk")

    def test_pirated_game_site_flagged(self):
        for u in ("https://ankergames.net/", "https://www.ankergames.net/games/x", "ankergames.net"):
            r = analyze_url(u)
            self.assertEqual(r["verdict"], "Suspicious", (u, r["reasons"]))
            self.assertIn("game-download", reasons_text(r))

    def test_punycode_flagged(self):
        self.assertIn("punycode", reasons_text(analyze_url("https://xn--pple-43d.com")))

    def test_score_capped_and_verdict_bands(self):
        r = analyze_url("http://user@xn--paypal-secure-login-verify.tk:8080/" + "login/" * 30 + ".exe")
        self.assertLessEqual(r["risk_score"], 100)
        self.assertEqual(r["verdict"], "High Risk")


if __name__ == "__main__":
    unittest.main()

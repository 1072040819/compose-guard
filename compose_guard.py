import unittest
from compose_guard import analyze_compose

SAMPLE_BAD = """\
version: "3.8"
services:
  web:
    image: nginx:latest
    privileged: true
    ports:
      - "8080:80"
    environment:
      - DB_PASSWORD=supersecret
"""

SAMPLE_GOOD = """\
services:
  web:
    image: nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:80"
    environment:
      - DB_PASSWORD=${DB_PASSWORD}
"""


class TestComposeGuard(unittest.TestCase):
    def test_detects_common_issues(self):
        codes = {item[1] for item in analyze_compose(SAMPLE_BAD)}
        self.assertEqual(codes, {"CG001", "CG002", "CG003", "CG004", "CG005", "CG006"})

    def test_clean_config_passes(self):
        self.assertEqual(analyze_compose(SAMPLE_GOOD), [])


if __name__ == "__main__":
    unittest.main()

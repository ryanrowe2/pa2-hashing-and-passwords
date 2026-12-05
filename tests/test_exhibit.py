"""Dependency-free regression checks for the fixed educational SHA-256 exhibit."""
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import unittest
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"
EXPECTED = {"abc": b"abc", "abb": b"abb", "ABC": b"ABC", "empty": b"", "unicode": "é".encode(), "newline": b"abc\n"}


class ExhibitHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.options = []
        self.resources = []
        self.elements = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.elements.append((tag, attrs))
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "option":
            self.options.append(attrs.get("value"))
        if tag in {"script", "link", "img", "iframe"}:
            self.resources.append(attrs.get("src") or attrs.get("href"))


class ExhibitTests(unittest.TestCase):
    def setUp(self):
        raw = (LAB / "examples.js").read_text(encoding="utf-8")
        fixture = re.fullmatch(r"/\*[^\n]*\*/\nconst EXAMPLES = Object\.freeze\((\[.*\])\);\n?", raw, re.S)
        self.assertIsNotNone(fixture)
        self.examples = json.loads(fixture.group(1))
        self.html = (LAB / "index.html").read_text(encoding="utf-8")
        self.parser = ExhibitHTML()
        self.parser.feed(self.html)

    def test_fixed_vectors_match_independent_sha256_and_utf8(self):
        self.assertEqual(len(self.examples), len(EXPECTED))
        self.assertEqual({x["id"] for x in self.examples}, set(EXPECTED))
        for example in self.examples:
            with self.subTest(example=example["id"]):
                expected = EXPECTED[example["id"]]
                self.assertEqual(example["message"].encode("utf-8"), expected)
                self.assertEqual(bytes(example["bytes"]), expected)
                self.assertEqual(example["digest"], hashlib.sha256(expected).hexdigest())
                self.assertRegex(example["digest"], r"^[0-9a-f]{64}$")

    def test_selector_and_accessibility_contract(self):
        self.assertEqual(self.parser.options, list(EXPECTED))
        self.assertEqual(len(self.parser.ids), len(set(self.parser.ids)))
        self.assertIn(("label", {"for": "message"}), self.parser.elements)
        self.assertTrue(any(tag == "p" and attrs.get("role") == "status" for tag, attrs in self.parser.elements))
        self.assertTrue(any(attrs.get("role") == "progressbar" and attrs.get("aria-valuemax") == "256" for _, attrs in self.parser.elements))
        self.assertNotIn("input", [tag for tag, _ in self.parser.elements])
        self.assertNotIn("textarea", [tag for tag, _ in self.parser.elements])

    def test_local_resource_and_scope_contract(self):
        self.assertEqual(self.parser.resources, ["styles.css", "examples.js", "lab.js"])
        for resource in self.parser.resources:
            self.assertTrue((LAB / resource).is_file())
        self.assertIn("default-src 'none'", self.html)
        self.assertIn("form-action 'none'", self.html)
        self.assertIn("SHA-256 digest", self.html)
        self.assertIn('id="matrix"', self.html)
        self.assertIn("Inside SHA-256", self.html)
        self.assertIn("Compare SHA-256 hashes", self.html)
        self.assertNotIn("From message to digest", self.html)
        self.assertNotIn("OFFLINE EXHIBIT", self.html)
        self.assertNotIn("Passing executions", self.html)
        self.assertNotIn("does not execute the native C binary", self.html)
        js = (LAB / "lab.js").read_text(encoding="utf-8")
        self.assertNotRegex(js, r"\b(?:fetch|XMLHttpRequest|WebSocket|eval)\s*\(")
        self.assertNotIn("innerHTML", js)

    def test_architecture_visual_has_text_alternative(self):
        root = ElementTree.parse(ROOT / "docs" / "architecture.svg").getroot()
        ns = {"svg": "http://www.w3.org/2000/svg"}
        self.assertEqual(root.get("role"), "img")
        self.assertEqual(root.get("aria-labelledby"), "title desc")
        self.assertTrue(root.find("svg:title", ns).text)
        self.assertTrue(root.find("svg:desc", ns).text)


if __name__ == "__main__":
    unittest.main()

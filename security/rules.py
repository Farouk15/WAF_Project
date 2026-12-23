"""
Loading and compiling of detection rules from config/rules.json.

Rules live in JSON (not in Python code) so they can be tuned, enabled or
disabled without touching the firewall source.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

VALID_FORMS = ("normalized", "no_comments", "compact")


class RuleError(Exception):
    pass


@dataclass
class Rule:
    id: str
    category: str
    description: str
    score: int
    forms: tuple
    regex: re.Pattern

    def search(self, forms) -> str | None:
        """Return the matched text if the rule matches any of its canonical forms."""
        for form in self.forms:
            m = self.regex.search(forms.get(form))
            if m:
                return m.group(0)
        return None


@dataclass
class Category:
    key: str
    name: str
    threshold: int
    enabled: bool


def compile_rules(rules_doc: dict) -> tuple[dict, list]:
    categories = {}
    for key, cat in rules_doc.get("categories", {}).items():
        categories[key] = Category(key=key, name=cat.get("name", key),
                                   threshold=int(cat.get("threshold", 5)),
                                   enabled=bool(cat.get("enabled", True)))
    rules = []
    for raw in rules_doc.get("rules", []):
        if not raw.get("enabled", True):
            continue
        cat = categories.get(raw["category"])
        if cat is None or not cat.enabled:
            continue
        forms = tuple(raw.get("forms", ["normalized"]))
        bad = [f for f in forms if f not in VALID_FORMS]
        if bad:
            raise RuleError(f"Rule {raw['id']}: unknown form(s) {bad}; use {VALID_FORMS}")
        try:
            regex = re.compile(raw["pattern"], re.IGNORECASE | re.DOTALL)
        except re.error as exc:
            raise RuleError(f"Rule {raw['id']}: invalid regular expression: {exc}")
        rules.append(Rule(id=raw["id"], category=raw["category"],
                          description=raw.get("description", ""),
                          score=int(raw["score"]), forms=forms, regex=regex))
    return categories, rules

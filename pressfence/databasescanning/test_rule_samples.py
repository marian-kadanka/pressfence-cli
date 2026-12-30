import json
import os
import unittest

from . import matching
from ..intel.database_rules import load_database_rules
from .scanner import DEFAULT_RULES_FILE

# Each sample is a spelling of code that a rule looks for, written the way a
# browser, PHP or MySQL reads it the same as the spelling the rule was written
# for; confirmed_in names where it was run and did what the rule's own
# spelling does. The page the browser samples ran on was test.example; the
# attacker's host is evil.example.
SAMPLES = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), 'test_rule_samples.json'
    )
# Package builds hold the package without its test data.
if not os.path.exists(SAMPLES):
    raise unittest.SkipTest(f'{SAMPLES} is not present')


class TestRuleSamples(unittest.TestCase):

    def test_each_sample_is_reported_by_its_rule(self):
        """
        Every sample, matched as db-scan matches a stored value, decodings
        included, is reported by the rule it is a spelling for.
        """
        with open(SAMPLES) as file:
            samples = json.load(file)
        rules = load_database_rules(DEFAULT_RULES_FILE).get_rules()
        matching.initialize(
                [(rule.identifier, rule.match) for rule in rules],
                r'test\.example'
            )
        found = matching.match_rows(
                [(None, [sample['text']]) for sample in samples]
            )
        for sample, matches in zip(samples, found):
            with self.subTest(sample=sample['id']):
                self.assertIn(
                        sample['rule'], [match[0] for match in matches]
                    )

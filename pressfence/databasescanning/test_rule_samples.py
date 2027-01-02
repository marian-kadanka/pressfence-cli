import json
import os
import re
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


# What serialize_block_attributes() in WordPress's wp-includes/blocks.php
# writes for each of these texts in a block's attributes.
BLOCK_ESCAPES = {
        '\\\\': '\\u005c', '--': '\\u002d\\u002d', '<': '\\u003c',
        '>': '\\u003e', '&': '\\u0026', '\\"': '\\u0022'
    }


def as_elementor_stores(text: str) -> str:
    """
    @return The text as Elementor stores an HTML widget's code in the
            _elementor_data post meta: through wp_json_encode() without
            flags, which writes every / as \\/ and every character outside
            ASCII as a \\u escape.
    """
    return json.dumps(
            [{'settings': {'html': text}}], separators=(',', ':')
        ).replace('/', '\\/')


def as_block_attribute(text: str) -> str:
    """
    @return The text as a block attribute in post_content, written by
            serialize_block_attributes(): wp_json_encode() keeps slashes and
            other characters as they are, but for U+2028 and U+2029, then
            \\\\, --, <, >, & and \\" are written as \\u escapes.
    """
    encoded = json.dumps(
            {'content': text}, ensure_ascii=False, separators=(',', ':')
        ).replace('\u2028', '\\u2028').replace('\u2029', '\\u2029')
    encoded = re.sub(
            r'\\\\|--|<|>|&|\\"',
            lambda match: BLOCK_ESCAPES[match.group()], encoded
        )
    return f'<!-- wp:x/y {encoded} /-->'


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

    def test_each_sample_is_reported_as_plugins_store_it(self):
        """
        Every sample is also reported by its rule when stored as Elementor
        stores an HTML widget and as a block attribute in post content.
        """
        with open(SAMPLES) as file:
            samples = json.load(file)
        rules = load_database_rules(DEFAULT_RULES_FILE).get_rules()
        matching.initialize(
                [(rule.identifier, rule.match) for rule in rules],
                r'test\.example'
            )
        for store in (as_elementor_stores, as_block_attribute):
            found = matching.match_rows(
                    [(None, [store(sample['text'])]) for sample in samples]
                )
            for sample, matches in zip(samples, found):
                with self.subTest(sample=sample['id'], stored=store.__name__):
                    self.assertIn(
                            sample['rule'], [match[0] for match in matches]
                        )

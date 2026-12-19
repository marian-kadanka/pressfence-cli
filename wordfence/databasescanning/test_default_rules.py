import json
import re
import unittest

from ..intel.database_rules import load_database_rules, parse_database_rules
from .matching import TABLE_COLUMNS, compile_regex
from .scanner import DEFAULT_RULES_FILE


class TestDefaultRules(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(DEFAULT_RULES_FILE) as file:
            cls.rules = json.load(file)

    def test_rules_load(self):
        """The default rules pass validation and have unique IDs."""
        rule_set = load_database_rules(DEFAULT_RULES_FILE)
        self.assertEqual(len(rule_set.rules), len(self.rules))

    def test_rules_scan_tables_db_scan_reads(self):
        """Each rule scans one table whose columns db-scan knows."""
        for rule in self.rules:
            with self.subTest(rule=rule['id']):
                self.assertEqual(len(rule['tables']), 1)
                self.assertIn(rule['tables'][0], TABLE_COLUMNS)

    def test_patterns_compile(self):
        """Python's re accepts every pattern, exception and option name."""
        for rule in self.rules:
            specs = rule.get('unless', []) + (
                    [rule['option_name']] if 'option_name' in rule else []
                )
            if rule['kind'] == 'regex':
                specs.append(rule)
            else:
                bytes.fromhex(rule['pattern'].replace('*', ''))
            for spec in specs:
                with self.subTest(rule=rule['id']):
                    compile_regex(spec, r'www\.example\.test')

    def test_failures_come_before_warnings(self):
        """
        Every failure has a lower ID than every warning, because db-scan
        reports a row under the first rule in ID order that matches it.
        """
        failures = [
                rule['id'] for rule in self.rules
                if rule['severity'] == 'failure'
            ]
        warnings = [
                rule['id'] for rule in self.rules
                if rule['severity'] == 'warning'
            ]
        self.assertEqual(len(failures) + len(warnings), len(self.rules))
        self.assertLess(max(failures), min(warnings))

    def test_iframe_rules_leave_wordpress_embeds_alone(self):
        """Every rule looking for iframes excludes WordPress's own embeds."""
        iframe_rules = [
                rule for rule in self.rules
                if rule['kind'] == 'regex'
                and re.search(r'<iframe\b', rule['pattern'])
            ]
        self.assertTrue(iframe_rules)
        for rule in iframe_rules:
            with self.subTest(rule=rule['id']):
                self.assertIn('wp-embedded-content', rule['pattern'])

    def test_description_is_optional(self):
        """A rule without a description loads, as the validator allows."""
        rule_set = parse_database_rules([
                {
                    'id': 1, 'tables': ['posts'], 'kind': 'regex',
                    'pattern': 'a', 'severity': 'failure'
                }
            ])
        self.assertIsNone(rule_set.get_rule(1).description)

    def test_rules_of_a_table_come_in_id_order(self):
        """
        A table's rules come back in ID order. A rule set keeps them in a
        set, which iterates these three IDs in descending order.
        """
        rule_set = parse_database_rules([
                {
                    'id': id,
                    'tables': ['posts'],
                    'kind': 'regex',
                    'pattern': 'a',
                    'severity': 'failure',
                    'description': f'Rule {id}'
                }
                for id in (300000001, 100000007, 200000004)
            ])
        self.assertEqual(
                [rule.identifier for rule in rule_set.get_rules('posts')],
                [100000007, 200000004, 300000001]
            )

import unittest
from types import SimpleNamespace
from typing import List, Optional

# pressfence.cli.cli loads the CLI's modules in the order their circular
# imports need: the db-scan subcommand cannot be imported first.
from . import cli  # noqa: F401
from .dbscan.dbscan import DbScanSubcommand
from .exceptions import ConfigurationException
from ..intel.database_rules import DatabaseRule, DatabaseRuleSet


def filtered(
            included: Optional[List[str]] = None,
            excluded: Optional[List[str]] = None
        ) -> List[str]:
    """
    @param included The IDs given to --include-rules, or None.
    @param excluded The IDs given to --exclude-rules, or None.
    @return The IDs of the rules left after filtering two rules, a-rule and
            b-rule.
    """
    rule_set = DatabaseRuleSet()
    for identifier in ('a-rule', 'b-rule'):
        rule_set.add_rule(DatabaseRule(identifier))
    command = SimpleNamespace(config=SimpleNamespace(
            include_rules=included, exclude_rules=excluded
        ))
    DbScanSubcommand._filter_rules(command, rule_set)
    return sorted(rule_set.rules)


class TestFilterRules(unittest.TestCase):

    def test_known_rules_filter(self):
        """Known IDs keep or drop their rules."""
        self.assertEqual(filtered(included=['a-rule']), ['a-rule'])
        self.assertEqual(filtered(excluded=['a-rule']), ['b-rule'])
        self.assertEqual(filtered(), ['a-rule', 'b-rule'])

    def test_unknown_rule_stops_the_scan(self):
        """
        An ID no rule has, such as one with a space after it, is an error
        naming the ID and the option.
        """
        with self.assertRaises(ConfigurationException) as stopped:
            filtered(included=['a-rule', 'b-rule '])
        self.assertEqual(
                str(stopped.exception),
                "Unknown rule ID 'b-rule ' in --include-rules"
            )
        with self.assertRaises(ConfigurationException) as stopped:
            filtered(excluded=['x', 'y'])
        self.assertEqual(
                str(stopped.exception),
                "Unknown rule IDs 'x', 'y' in --exclude-rules"
            )

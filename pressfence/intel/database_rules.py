from pressfence.util.validation import ListValidator, DictionaryValidator, \
    OptionalValueValidator, AllowedValueValidator
from typing import Dict, Optional, Set, List
import json


class DatabaseRule:

    def __init__(
                self,
                identifier: int,
                tables: Optional[Set[str]] = None,
                match: Optional[Dict] = None,
                description: Optional[str] = None,
                severity: str = 'failure',
                source: Optional[str] = None
            ):
        """
        @param identifier  The rule's ID.
        @param tables      Tables the rule scans, without the site's prefix.
        @param match       What the rule looks for: kind ('regex' or 'hex'),
                           pattern, and the optional flags, unless and
                           option_name, as in the rules file.
        @param description What a match means.
        @param severity    'failure' for code that is malicious wherever it
                           is found, 'warning' for code worth a look.
        @param source      The collection the rule's pattern comes from.
        """
        self.identifier = identifier
        self.tables = tables
        self.match = match
        self.description = description
        self.severity = severity
        self.source = source

    def __hash__(self):
        return hash(self.identifier)

    def __eq__(self, other) -> bool:
        return (
                type(other) is type(self)
                and other.identifier == self.identifier
            )


class DatabaseRuleSet:

    def __init__(self):
        self.rules = {}
        self.table_rules = {}
        self.global_rules = set()

    def add_rule(self, rule: DatabaseRule) -> None:
        if rule.identifier in self.rules:
            raise Exception('Duplicate rule ID: {rule.identifier}')
        self.rules[rule.identifier] = rule
        if rule.tables is None:
            self.global_rules.add(rule)
        else:
            for table in rule.tables:
                if table not in self.table_rules:
                    self.table_rules[table] = set()
                self.table_rules[table].add(rule)

    def remove_rule(self, rule_id: int) -> None:
        try:
            rule = self.rules.pop(rule_id)
            if rule.tables is None:
                self.global_rules.discard(rule)
            else:
                for table in rule.tables:
                    if table in list(self.table_rules.keys()):
                        table_rules = self.table_rules[table]
                        table_rules.discard(rule)
                        if len(table_rules) == 0:
                            del self.table_rules[table]
        except KeyError:
            pass  # Rule doesn't exist, no need to remove

    def get_rules(self, table: str) -> List[DatabaseRule]:
        rules = []
        try:
            rules.extend(self.table_rules[table])
        except KeyError:
            pass  # There are no table rules
        rules.extend(self.global_rules)
        # A row is reported under the first rule it matches, so the order
        # has to be fixed: the default rules number failures below warnings.
        return sorted(rules, key=lambda rule: rule.identifier)

    def get_targeted_tables(self) -> List[str]:
        return self.table_rules.keys()

    def get_rule(self, identifier: int) -> DatabaseRule:
        return self.rules[identifier]

    def filter_rules(
                self,
                included: Optional[Set[int]] = None,
                excluded: Optional[Set[int]] = None
            ):
        if included is not None:
            for rule_id in list(self.rules.keys()):
                if rule_id not in included:
                    self.remove_rule(rule_id)
        if excluded is not None:
            for rule_id in excluded:
                self.remove_rule(rule_id)


# A regular expression for Python's re, with flags among i, m, s and x.
REGEX_VALIDATOR = DictionaryValidator({
        'pattern': str,
        'flags': str
    }, optional_keys={'flags'})

JSON_VALIDATOR = ListValidator(
        DictionaryValidator({
                'id': int,
                'tables': ListValidator(str),
                'kind': AllowedValueValidator({'regex', 'hex'}),
                'pattern': str,
                'flags': str,
                'unless': ListValidator(REGEX_VALIDATOR),
                'option_name': REGEX_VALIDATOR,
                'severity': AllowedValueValidator({'failure', 'warning'}),
                'description': OptionalValueValidator(str),
                'source': str
            }, optional_keys={
                'flags', 'unless', 'option_name', 'description', 'source'
            })
    )

# The keys of a rule that say what it looks for.
MATCH_KEYS = ('kind', 'pattern', 'flags', 'unless', 'option_name')


def parse_database_rules(data) -> DatabaseRuleSet:
    JSON_VALIDATOR.validate(data)
    rule_set = DatabaseRuleSet()
    for rule_data in data:
        rule = DatabaseRule(
                identifier=rule_data['id'],
                tables=rule_data['tables'],
                match={
                    key: rule_data[key]
                    for key in MATCH_KEYS if key in rule_data
                },
                description=rule_data.get('description'),
                severity=rule_data['severity'],
                source=rule_data.get('source')
            )
        rule_set.add_rule(rule)
    return rule_set


def load_database_rules(path: bytes) -> DatabaseRuleSet:
    with open(path, 'rb') as file:
        data = json.load(file)
    return parse_database_rules(data)

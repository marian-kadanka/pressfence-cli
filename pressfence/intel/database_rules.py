from pressfence.util.validation import ListValidator, DictionaryValidator, \
    OptionalValueValidator, AllowedValueValidator
from typing import Dict, Optional, Set, List
import json


class DatabaseRule:

    def __init__(
                self,
                identifier: str,
                match: Optional[Dict] = None,
                description: Optional[str] = None,
                severity: str = 'failure',
                source: Optional[str] = None,
                version: int = 1,
                general: bool = False
            ):
        """
        A pattern db-scan looks for in every text column of every table.

        @param identifier  The rule's ID, such as ishacked-inline-script.
        @param match       What the rule looks for: kind ('regex' or 'hex'),
                           pattern, and the optional flags, unless,
                           option_name and shown_text, as in the rules
                           file.
        @param description What a match means.
        @param severity    'failure' for code that is malicious wherever it
                           is found, 'warning' for code worth a look.
        @param source      The collection the rule's pattern comes from.
        @param version     Raised when a change to the rule should bring the
                           rows the baseline accepts it in back into the
                           report.
        @param general     True for a rule finding code or text legitimate
                           content also holds, worth a look only; False for
                           one finding a particular technique or a known
                           piece of malware, which heads a row both match.
        """
        self.identifier = identifier
        self.match = match
        self.description = description
        self.severity = severity
        self.source = source
        self.version = version
        self.general = general

    def __hash__(self):
        return hash(self.identifier)

    def __eq__(self, other) -> bool:
        return (
                type(other) is type(self)
                and other.identifier == self.identifier
            )


class DatabaseRuleSet:

    def __init__(self):
        self.rules: Dict[str, DatabaseRule] = {}

    def add_rule(self, rule: DatabaseRule) -> None:
        if rule.identifier in self.rules:
            raise Exception(f'Duplicate rule ID: {rule.identifier}')
        self.rules[rule.identifier] = rule

    def remove_rule(self, rule_id: str) -> None:
        self.rules.pop(rule_id, None)

    def get_rules(self) -> List[DatabaseRule]:
        # A row is reported under the first rule it matches, so the order
        # has to be fixed: failures first, specific rules before general
        # ones, then by ID.
        return sorted(
                self.rules.values(),
                key=lambda rule: (
                    rule.severity != 'failure', rule.general, rule.identifier
                )
            )

    def get_rule(self, identifier: str) -> DatabaseRule:
        return self.rules[identifier]

    def filter_rules(
                self,
                included: Optional[Set[str]] = None,
                excluded: Optional[Set[str]] = None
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
                'id': str,
                'version': int,
                'general': bool,
                'kind': AllowedValueValidator({'regex', 'hex'}),
                'pattern': str,
                'flags': str,
                'unless': ListValidator(REGEX_VALIDATOR),
                'option_name': REGEX_VALIDATOR,
                'shown_text': bool,
                'severity': AllowedValueValidator({'failure', 'warning'}),
                'description': OptionalValueValidator(str),
                'source': str
            }, optional_keys={
                'version', 'general', 'flags', 'unless', 'option_name',
                'shown_text', 'description', 'source'
            })
    )

# The keys of a rule that say what it looks for. shown_text is true for a
# rule that also reads the text a browser shows, as a rule looking for spam
# a visitor reads does.
MATCH_KEYS = ('kind', 'pattern', 'flags', 'unless', 'option_name',
              'shown_text')


def parse_database_rules(data) -> DatabaseRuleSet:
    JSON_VALIDATOR.validate(data)
    rule_set = DatabaseRuleSet()
    for rule_data in data:
        rule = DatabaseRule(
                identifier=rule_data['id'],
                match={
                    key: rule_data[key]
                    for key in MATCH_KEYS if key in rule_data
                },
                description=rule_data.get('description'),
                severity=rule_data['severity'],
                source=rule_data.get('source'),
                version=rule_data.get('version', 1),
                general=rule_data.get('general', False)
            )
        rule_set.add_rule(rule)
    return rule_set


def load_database_rules(path: bytes) -> DatabaseRuleSet:
    with open(path, 'rb') as file:
        data = json.load(file)
    return parse_database_rules(data)

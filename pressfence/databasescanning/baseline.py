import csv
import os
from typing import Dict, List, Set, Tuple

from ..intel.database_rules import DatabaseRule
from .scanner import DatabaseScanResult, describe_database

# A finding is one rule, in one version, matching one row: the matched text
# is not part of it, so a rule accepted in a row stays accepted when the row
# is edited, and raising the rule's version brings the row back.
COLUMNS = [
        'database', 'table', 'row', 'rule', 'version', 'severity',
        'description'
    ]

Finding = Tuple[str, str, str, str, str]


class DatabaseBaseline:
    """
    The rule matches a user has accepted, kept in a CSV file with one rule
    matching one row per line, so that scans report only rows with a match
    not in it.
    """

    def __init__(self, path: bytes):
        """
        @param path The CSV file; when it does not exist yet, nothing is
                    accepted and save() creates it. A file with other
                    columns, written by an older db-scan whose rule IDs
                    were numbers, accepts nothing either, and save() moves
                    it aside as path.old.
        """
        self.path = path
        self.accepted: Set[Finding] = set()
        self.added: List[Dict[str, str]] = []
        self.outdated = False
        if os.path.exists(path):
            with open(path, newline='', encoding='utf-8-sig') as file:
                reader = csv.DictReader(file)
                if reader.fieldnames != COLUMNS:
                    self.outdated = True
                    return
                for row in reader:
                    self.accepted.add(tuple(row[key] for key in COLUMNS[:5]))

    def _finding(
                self,
                result: DatabaseScanResult,
                rule: DatabaseRule
            ) -> Finding:
        """
        @param result The reported row, with its database and key.
        @param rule   A rule that matches the row.
        @return The database, the table's full name, the row's key, and the
                rule's ID and version.
        """
        return (
                describe_database(result.database),
                result.table,
                result.key,
                str(rule.identifier),
                str(rule.version)
            )

    def is_accepted(
                self,
                result: DatabaseScanResult,
                rule: DatabaseRule
            ) -> bool:
        """
        @param result As for _finding().
        @param rule   As for _finding().
        @return Whether the rule is accepted in the row.
        """
        return self._finding(result, rule) in self.accepted

    def accept(self, result: DatabaseScanResult) -> None:
        """
        Accepts every rule that matches the row, to be written to the file by
        save().

        @param result A reported row, with all its matches.
        """
        for match in result.matches:
            finding = self._finding(result, match.rule)
            if finding in self.accepted:
                continue
            self.accepted.add(finding)
            self.added.append(dict(zip(
                    COLUMNS,
                    finding + (match.rule.severity, match.rule.description)
                )))

    def save(self) -> Tuple[int, int]:
        """
        Appends the findings accepted since the file was read; rows already in
        the file are kept as they are.

        @return The number of rules accepted, and of the rows they are in.
        """
        if not self.added:
            return 0, 0
        if self.outdated and os.path.exists(self.path):
            os.replace(self.path, self.path + b'.old')
            self.outdated = False
        new_file = not os.path.exists(self.path)
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        # utf-8-sig writes a byte order mark only at the start of the file,
        # where it lets spreadsheet programs read the file as UTF-8.
        with open(self.path, 'a', newline='', encoding='utf-8-sig') as file:
            writer = csv.DictWriter(file, fieldnames=COLUMNS)
            if new_file:
                writer.writeheader()
            writer.writerows(self.added)
        rules = len(self.added)
        rows = len({
                tuple(finding[key] for key in COLUMNS[:3])
                for finding in self.added
            })
        self.added = []
        return rules, rows

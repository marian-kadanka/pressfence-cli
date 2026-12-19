"""
Matches database rows against db-scan's rules with Python's re. A worker
process calls initialize() once with the rules and the scanned site's hosts,
then match_rows() for every batch of rows it is sent.
"""
import re
from typing import Dict, List, Optional, Sequence, Tuple

# A rule's pattern holds this where the scanned site's own hosts belong, so
# that a script or iframe loaded from the site itself is not reported.
SITE_HOSTS_PLACEHOLDER = '__SITE_HOSTS__'

# Table (without the site's prefix) => the columns holding its content, which
# WordPress prints on pages; a rule matches a row when any of them matches.
TABLE_COLUMNS = {
        'posts': ['post_content', 'post_title', 'post_excerpt'],
        'postmeta': ['meta_value'],
        'options': ['option_value'],
        'comments': ['comment_content'],
        'usermeta': ['meta_value'],
        'termmeta': ['meta_value'],
        'term_taxonomy': ['description'],
    }

# Table => the column a rule's option_name pattern is tested on.
NAME_COLUMNS = {'options': 'option_name'}

FLAGS = {
        'i': re.IGNORECASE,
        'm': re.MULTILINE,
        's': re.DOTALL,
        'x': re.VERBOSE
    }

# (name column value, content column values) of one row
Row = Tuple[Optional[str], Sequence[Optional[str]]]

# (rule ID, index of the content column, start, end of the matched text)
Match = Tuple[int, int, int, int]


def compile_regex(spec: Dict[str, str], site_hosts: str) -> re.Pattern:
    """
    @param spec       'pattern', and 'flags' with any of i, m, s and x.
    @param site_hosts An alternation of the site's hosts, escaped for re, to
                      put in place of SITE_HOSTS_PLACEHOLDER.
    """
    flags = 0
    for flag in spec.get('flags', ''):
        flags |= FLAGS[flag]
    return re.compile(
            spec['pattern'].replace(SITE_HOSTS_PLACEHOLDER, site_hosts),
            flags
        )


class RuleMatcher:

    def __init__(self, identifier: int, match: Dict, site_hosts: str):
        """
        @param identifier The rule's ID.
        @param match      The rule's kind, pattern, flags, unless and
                          option_name, as in the rules file.
        @param site_hosts As for compile_regex().
        """
        self.identifier = identifier
        self.regex = None
        self.hex_parts = None
        if match['kind'] == 'hex':
            # Each part has to start after the end of the part before it.
            self.hex_parts = [
                    bytes.fromhex(part)
                    for part in match['pattern'].split('*') if part
                ]
        else:
            self.regex = compile_regex(match, site_hosts)
        self.unless = [
                compile_regex(spec, site_hosts)
                for spec in match.get('unless', [])
            ]
        self.option_name = compile_regex(match['option_name'], site_hosts) \
            if 'option_name' in match else None

    def _find_in_value(
                self,
                value: str,
                encoded: bytes
            ) -> Optional[Tuple[int, int]]:
        """
        @param value   A column's content.
        @param encoded The same content as UTF-8 bytes, which hex signatures
                       are compared with.
        @return The start and end of the matched text in value, or None.
        """
        if self.hex_parts is not None:
            position = 0
            first = None
            for part in self.hex_parts:
                position = encoded.find(part, position)
                if position < 0:
                    return None
                first = position if first is None else first
                position += len(part)
            # Byte offsets as offsets in the text.
            span = (
                    len(encoded[:first].decode('utf-8', 'ignore')),
                    len(encoded[:position].decode('utf-8', 'ignore'))
                )
        else:
            match = self.regex.search(value)
            if match is None:
                return None
            span = match.span()
        if any(regex.search(value) for regex in self.unless):
            return None
        return span

    def find(
                self,
                name: Optional[str],
                values: Sequence[Optional[str]],
                encoded: Sequence[Optional[bytes]]
            ) -> Optional[Match]:
        """
        @param name    The row's option_name, or None in other tables.
        @param values  The row's content columns; None for a NULL column.
        @param encoded The same values as UTF-8 bytes.
        @return Where the rule matches the row, or None.
        """
        if self.option_name is not None \
                and (name is None or self.option_name.search(name) is None):
            return None
        for column, (value, data) in enumerate(zip(values, encoded)):
            if value is None:
                continue
            span = self._find_in_value(value, data)
            if span is not None:
                return (self.identifier, column, *span)
        return None


# Table => its rules' matchers in ID order, set by initialize().
matchers: Dict[str, List[RuleMatcher]] = {}


def initialize(
            rules: Dict[str, List[Tuple[int, Dict]]],
            site_hosts: str
        ) -> None:
    """
    @param rules      Table => (ID, match) of each of its rules in ID order.
    @param site_hosts As for compile_regex().
    """
    global matchers
    matchers = {
            table: [
                RuleMatcher(identifier, match, site_hosts)
                for identifier, match in table_rules
            ]
            for table, table_rules in rules.items()
        }


def _text(value) -> Optional[str]:
    # A binary column comes back as bytes.
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return value


def match_rows(table: str, rows: List[Row]) -> List[Optional[Match]]:
    """
    @param table The table the rows come from, without the site's prefix.
    @param rows  The rows' name and content columns.
    @return For each row, where the first rule in ID order that matches it
            matches, or None.
    """
    found = []
    for name, values in rows:
        values = [_text(value) for value in values]
        encoded = [
                value.encode('utf-8', 'surrogatepass')
                if value is not None else None
                for value in values
            ]
        found.append(next((
                match for match in (
                    matcher.find(name, values, encoded)
                    for matcher in matchers.get(table, [])
                ) if match is not None
            ), None))
    return found

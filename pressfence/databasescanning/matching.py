"""
Matches database rows against db-scan's rules with Python's re. A worker
process calls initialize() once with the rules and the scanned site's hosts,
then match_rows() for every batch of rows it is sent.
"""
import re
from typing import Dict, List, Optional, Sequence, Tuple, Union

import _sre

from . import decoders

try:
    from re import _parser as regex_parser, _constants as regex_constants
    from re._casefix import _EXTRA_CASES as EXTRA_CASES
except ImportError:  # Python before 3.11
    import sre_parse as regex_parser
    import sre_constants as regex_constants
    from sre_compile import _ignorecase_fixes as EXTRA_CASES

# A rule's pattern holds this where the scanned site's own hosts belong, so
# that a script or iframe loaded from the site itself is not reported.
SITE_HOSTS_PLACEHOLDER = '__SITE_HOSTS__'

FLAGS = {
        'i': re.IGNORECASE,
        'm': re.MULTILINE,
        's': re.DOTALL,
        'x': re.VERBOSE
    }

# (option_name value, or None in a table without that column; the values of
# the row's text columns; and optionally, for each text column, the names of
# the decodings of decoders.DECODED_PLACES the row is in, or None) of one row
Row = Union[
        Tuple[Optional[str], Sequence[Optional[str]]],
        Tuple[Optional[str], Sequence[Optional[str]],
              Optional[Sequence[Sequence[str]]]]
    ]

# (rule ID, index of the content column, start, end of the matched text in
# the stored value, the decodings that found it, or None when the rule
# matches the value as stored, and for a match found by decoding base64 the
# decoded text of the pieces it falls in with the match's start and end in
# that text, else None)
Match = Tuple[str, int, int, int, Optional[str],
              Optional[Tuple[str, int, int]]]

# How many decodings may be applied one after another: Elementor's cached
# widget, say, is base64-encoded JSON, whose escapes are decoded in turn.
DECODING_DEPTH = 3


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


# Fixed texts shorter than this are too common to save a regex search.
REQUIRED_TEXT_LENGTH = 3

# Character => the one character standing for every character Python's re
# takes as equal to it when ignoring case, for those that are not their own:
# re compares the simple lowercase forms, and treats as equal the lowercase
# forms EXTRA_CASES groups, such as s and the long s.
fold_table: Dict[int, int] = {}


def fold(text: str) -> str:
    """
    @return The text with every character replaced by the one standing for
            all characters re takes as equal to it when ignoring case, so
            that where a pattern ignoring case matches, the folded text
            contains the folded fixed texts of the pattern.
    """
    if not fold_table:
        for code in range(0x110000):
            lower = _sre.unicode_tolower(code)
            folded = min((lower,) + EXTRA_CASES.get(lower, ()))
            if folded != code:
                fold_table[code] = folded
    # An ASCII character's representative is its lowercase letter, which
    # str.lower() gives much faster than str.translate().
    return text.lower() if text.isascii() else text.translate(fold_table)


def required_texts(items) -> Optional[List[str]]:
    """
    Finds texts at least one of which every match of a parsed pattern
    contains, so that a value holding none of them can be passed over without
    running the regex: '<script[^>]*>eval' gives ['<script'], 'a(bcd|efg)'
    gives ['bcd', 'efg'].

    @param items A pattern as Python's regex parser returns it.
    @return The texts, or None when the pattern has none worth searching for.
    """
    candidates = []
    run = []

    def end_run() -> None:
        if run:
            candidates.append([''.join(run)])
            run.clear()

    for op, argument in items:
        if op is regex_constants.LITERAL:
            run.append(chr(argument))
            continue
        end_run()
        inner = None
        if op is regex_constants.SUBPATTERN:
            inner = required_texts(argument[-1])
        elif op is regex_constants.BRANCH:
            alternatives = [required_texts(branch) for branch in argument[1]]
            if all(alternatives):
                inner = [text for texts in alternatives for text in texts]
        elif op in (
                    regex_constants.MAX_REPEAT, regex_constants.MIN_REPEAT,
                    getattr(regex_constants, 'POSSESSIVE_REPEAT', None)
                ) and argument[0] >= 1:
            inner = required_texts(argument[2])
        elif op is getattr(regex_constants, 'ATOMIC_GROUP', None):
            inner = required_texts(argument)
        elif op is regex_constants.ASSERT:
            # A lookahead or lookbehind that must hold: its text is there.
            inner = required_texts(argument[1])
        if inner:
            candidates.append(inner)
    end_run()
    candidates = [
            texts for texts in candidates
            if min(map(len, texts)) >= REQUIRED_TEXT_LENGTH
        ]
    if not candidates:
        return None
    return max(candidates, key=lambda texts: min(map(len, texts)))


class RuleMatcher:

    def __init__(self, identifier: str, match: Dict, site_hosts: str):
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
        # Texts one of which a value must contain for the regex to match it,
        # compared folded when the pattern ignores case anywhere.
        self.required = None
        self.fold_case = False
        if self.regex is not None:
            parsed = regex_parser.parse(self.regex.pattern, self.regex.flags)
            self.fold_case = bool(self.regex.flags & re.IGNORECASE) \
                or '(?i' in self.regex.pattern
            texts = required_texts(parsed)
            if texts:
                self.required = [
                        fold(text) if self.fold_case else text
                        for text in texts
                    ]
        self.unless = [
                compile_regex(spec, site_hosts)
                for spec in match.get('unless', [])
            ]
        self.option_name = compile_regex(match['option_name'], site_hosts) \
            if 'option_name' in match else None

    def _find_in_value(
                self,
                value: str,
                encoded: bytes,
                folded: str
            ) -> List[Tuple[int, int]]:
        """
        @param value   A column's content.
        @param encoded The same content as UTF-8 bytes, which hex signatures
                       are compared with.
        @param folded  The same content folded by fold(), which required
                       texts of a pattern ignoring case are looked for in.
        @return The start and end in value of every text the rule matches,
                none overlapping another, in order.
        """
        spans = []
        if self.hex_parts is not None:
            start = 0
            while True:
                position = start
                first = None
                for part in self.hex_parts:
                    position = encoded.find(part, position)
                    if position < 0:
                        break
                    first = position if first is None else first
                    position += len(part)
                if position < 0 or first is None:
                    break
                # Byte offsets as offsets in the text.
                spans.append((
                        len(encoded[:first].decode('utf-8', 'ignore')),
                        len(encoded[:position].decode('utf-8', 'ignore'))
                    ))
                start = position
        else:
            if self.required is not None:
                text = folded if self.fold_case else value
                if not any(required in text for required in self.required):
                    return []
            spans = [match.span() for match in self.regex.finditer(value)]
        # An exception clears a match whose own text it matches.
        return [
                (start, end) for start, end in spans
                if not any(regex.search(value[start:end])
                           for regex in self.unless)
            ]

    def applies(self, name: Optional[str]) -> bool:
        """
        @param name The row's option_name, or None in a table without that
                    column.
        @return Whether the rule applies to the row: a rule for some options
                applies only to them.
        """
        return self.option_name is None \
            or (name is not None and self.option_name.search(name) is not None)

    def find(
                self,
                name: Optional[str],
                values: Sequence[Optional[str]],
                encoded: Sequence[Optional[bytes]],
                folded: Sequence[Optional[str]]
            ) -> List[Match]:
        """
        @param name    The row's option_name, or None in a table without
                       that column.
        @param values  The row's content columns; None for a NULL column.
        @param encoded The same values as UTF-8 bytes.
        @param folded  The same values folded by fold().
        @return Every place the rule matches in the row, column by column.
        """
        if not self.applies(name):
            return []
        found = []
        for column, (value, data, text) in enumerate(
                    zip(values, encoded, folded)
                ):
            if value is None:
                continue
            for start, end in self._find_in_value(value, data, text):
                found.append((
                        self.identifier, column, start, end, None, None
                    ))
        return found


# The rules' matchers, in the order a row is reported under them, set by
# initialize().
matchers: List[RuleMatcher] = []


def initialize(rules: List[Tuple[str, Dict]], site_hosts: str) -> None:
    """
    @param rules      (ID, match) of each rule, in the order
                      DatabaseRuleSet.get_rules() gives them.
    @param site_hosts As for compile_regex().
    """
    global matchers
    matchers = [
            RuleMatcher(identifier, match, site_hosts)
            for identifier, match in rules
        ]


def _text(value) -> Optional[str]:
    # A binary column comes back as bytes.
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return value


def decoded_views(
            value: str,
            folded: str,
            decodings: Sequence[str]
        ) -> List[Tuple[decoders.View, bytes, str]]:
    """
    @param value     A column's value as stored.
    @param folded    The value folded by fold().
    @param decodings The names of the decodings of the places of
                     decoders.DECODED_PLACES the value is in.
    @return Every view of the value its decodings give, each with its text
            as UTF-8 bytes and folded, for the rules to be matched against.
    """
    stored = decoders.View(value)
    views = []
    waiting = [(stored, folded, 0)]
    while waiting:
        view, view_folded, depth = waiting.pop()
        if depth == DECODING_DEPTH:
            continue
        applied = [
                (name, decode)
                for name, triggers, decode in decoders.GENERIC_DECODINGS
                if any(trigger in view_folded for trigger in triggers)
            ]
        if view is stored:
            applied += [
                    (name, decoders.PLACE_DECODINGS[name])
                    for name in decodings
                ]
        for name, decode in applied:
            decoded = decode(view.text)
            if decoded is None:
                continue
            child = decoders.View(decoded[0], view, decoded[1], name)
            child_folded = fold(child.text)
            views.append((
                    child,
                    child.text.encode('utf-8', 'surrogatepass'),
                    child_folded
                ))
            waiting.append((child, child_folded, depth + 1))
    return views


def match_rows(rows: List[Row]) -> List[List[Match]]:
    """
    @param rows The rows' option_name and text columns, and the decodings of
                the places they are in.
    @return For each row, every place each rule matches in it, rule by rule
            in the order initialize() got them, the stored value's matches
            first and then those
            only decoding finds; an empty list for a row no rule matches.
    """
    found = []
    for row in rows:
        name, values = row[0], row[1]
        place_decodings = row[2] if len(row) > 2 else None
        values = [_text(value) for value in values]
        encoded = [
                value.encode('utf-8', 'surrogatepass')
                if value is not None else None
                for value in values
            ]
        folded = [
                fold(value) if value is not None else None
                for value in values
            ]
        views = [
                decoded_views(
                    value, text,
                    place_decodings[column] if place_decodings else ()
                ) if value is not None else []
                for column, (value, text) in enumerate(zip(values, folded))
            ]
        row_matches = []
        for matcher in matchers:
            matches = matcher.find(name, values, encoded, folded)
            if any(views) and matcher.applies(name):
                # A match in text a decoding left as it was is the match of
                # the text it was decoded from, down to the stored value's
                # own matches: (column, view, start, end) of each origin,
                # the view None for the stored value.
                seen = {
                        (match[1], None, match[2], match[3])
                        for match in matches
                    }
                for column, column_views in enumerate(views):
                    for view, data, text in column_views:
                        for start, end in matcher._find_in_value(
                                    view.text, data, text
                                ):
                            origin, origin_start, origin_end = view.origin(
                                    start, end
                                )
                            key = (
                                    column,
                                    origin if origin.parent else None,
                                    origin_start,
                                    origin_end
                                )
                            if key in seen:
                                continue
                            seen.add(key)
                            stored_start, stored_end = view.stored_span(
                                    start, end
                                )
                            decoded = None
                            if view.decodes_base64():
                                piece_start, piece_end = view.decoded_span(
                                        start, end
                                    )
                                decoded = (
                                        view.text[piece_start:piece_end],
                                        start - piece_start,
                                        end - piece_start
                                    )
                            matches.append((
                                    matcher.identifier, column, stored_start,
                                    stored_end, view.describe(), decoded
                                ))
            row_matches.extend(matches)
        found.append(row_matches)
    return found

"""
Matches database rows against db-scan's rules with Python's re. A worker
process calls initialize() once with the rules, the scanned site's hosts and
the rate calibrate() measured, then match_rows() for every batch of rows it
is sent. Each rule has a limit of CPU time on each value, so that a value
built to make a regular expression backtrack does not stall the scan.
"""
import re
import signal
import time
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
# matches the value as stored, for a match found by decoding base64 the
# decoded text of the pieces it falls in with the match's start and end in
# that text, else None, and the CPU seconds the rule had taken on the value
# when its time ran out, else None). A rule whose time ran out has a Match
# of its own, with start and end 0.
Match = Tuple[str, int, int, int, Optional[str],
              Optional[Tuple[str, int, int]], Optional[float]]

# A rule may take this many times as long per character of a value, counting
# its decoded copies, as all rules together took on calibration_text(), and
# at least LIMIT_FLOOR seconds of CPU time.
LIMIT_MARGIN = 10
LIMIT_FLOOR = 0.5

# Whether the system has the timer that counts the process's own CPU time:
# Linux and macOS do, Windows does not, and there a rule has no limit.
CPU_TIMER = hasattr(signal, 'SIGVTALRM') and hasattr(signal, 'setitimer')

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


# What every match of a pattern holds: a text; ('and', parts), every one of
# which it holds; or ('or', parts), one of which it holds.
Requirement = Union[str, Tuple[str, List['Requirement']]]


def requirement(items) -> Optional[Requirement]:
    """
    Finds what every match of a parsed pattern holds, so that a value
    without it can be passed over without running the regex:
    '<script[^>]*>eval' gives ('and', ['<script', '>eval']), 'a(bcd|efg)'
    gives ('or', ['bcd', 'efg']), and String\\.fromCharCode|document\\s*\\.
    \\s*write gives ('or', ['string.fromcharcode', ('and', ['document',
    'write'])]) when folded.

    @param items A pattern as Python's regex parser returns it.
    @return The requirement, its texts at least REQUIRED_TEXT_LENGTH long;
            None when the pattern requires nothing worth searching for.
    """
    parts: List[Requirement] = []
    run: List[str] = []

    def end_run() -> None:
        if len(run) >= REQUIRED_TEXT_LENGTH:
            parts.append(''.join(run))
        run.clear()

    for op, argument in items:
        if op is regex_constants.LITERAL:
            run.append(chr(argument))
            continue
        end_run()
        inner = None
        if op is regex_constants.SUBPATTERN:
            inner = requirement(argument[-1])
        elif op is regex_constants.BRANCH:
            alternatives = [requirement(branch) for branch in argument[1]]
            if all(alternatives):
                inner = ('or', alternatives)
        elif op in (
                    regex_constants.MAX_REPEAT, regex_constants.MIN_REPEAT,
                    getattr(regex_constants, 'POSSESSIVE_REPEAT', None)
                ) and argument[0] >= 1:
            inner = requirement(argument[2])
        elif op is getattr(regex_constants, 'ATOMIC_GROUP', None):
            inner = requirement(argument)
        elif op is regex_constants.ASSERT:
            # A lookahead or lookbehind that must hold: its text is there.
            inner = requirement(argument[1])
        if inner:
            parts.append(inner)
    end_run()
    if not parts:
        return None
    return parts[0] if len(parts) == 1 else ('and', parts)


def _folded(required: Requirement) -> Requirement:
    """@return The requirement with its texts folded by fold()."""
    if isinstance(required, str):
        return fold(required)
    kind, parts = required
    return kind, [_folded(part) for part in parts]


def _holds(required: Requirement, text: str) -> bool:
    """
    @param required A requirement from requirement().
    @param text     A value, folded when the requirement's texts are.
    @return Whether the value holds the requirement.
    """
    if isinstance(required, str):
        return required in text
    kind, parts = required
    if kind == 'and':
        return all(_holds(part, text) for part in parts)
    return any(_holds(part, text) for part in parts)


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
        # What a value must hold for the regex to match it, compared folded
        # when the pattern ignores case anywhere.
        self.required = None
        self.fold_case = False
        if self.regex is not None:
            parsed = regex_parser.parse(self.regex.pattern, self.regex.flags)
            self.fold_case = bool(self.regex.flags & re.IGNORECASE) \
                or '(?i' in self.regex.pattern
            required = requirement(parsed)
            if required is not None:
                self.required = _folded(required) if self.fold_case \
                    else required
        self.unless = [
                compile_regex(spec, site_hosts)
                for spec in match.get('unless', [])
            ]
        self.option_name = compile_regex(match['option_name'], site_hosts) \
            if 'option_name' in match else None
        # Whether the rule also reads the text a browser shows, as a rule
        # looking for spam a visitor reads does.
        self.shown_text = bool(match.get('shown_text'))
        # The CPU seconds the rule may take on the value being matched and
        # its decoded copies, or None for no limit, set by match_rows() for
        # each value; and whether the timer runs for the rule on the value,
        # set when its first search of the value starts.
        self.limit: Optional[float] = None
        self.timing = False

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
                if not _holds(self.required, text):
                    return []
            if self.limit is None:
                spans = [match.span() for match in self.regex.finditer(value)]
            else:
                # The timer is set at the rule's first search of the value,
                # past the prefilter, so that the rules the prefilter passes
                # over cost no system calls, and runs on through the searches
                # of the value's copies until match_rows() stops it; the
                # exceptions are searched within the limit too.
                if not self.timing:
                    _timer.expired = False
                    signal.setitimer(signal.ITIMER_VIRTUAL, self.limit)
                    self.timing = True
                elif _timer.expired:
                    raise RuleStopped()
                _timer.searching = True
                try:
                    return [
                            match.span()
                            for match in self.regex.finditer(value)
                            if not any(regex.search(match.group())
                                       for regex in self.unless)
                        ]
                finally:
                    _timer.searching = False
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


# The rules' matchers, in the order a row is reported under them, and the
# CPU seconds per character that a rule's limit is based on, or None for no
# limit, set by initialize().
matchers: List[RuleMatcher] = []
# Whether a rule of matchers reads the text a browser shows.
reading_shown_text = False
seconds_per_character: Optional[float] = None


class RuleStopped(Exception):
    """A rule's time on a value ran out."""


class _Timer:
    """The state of the CPU-time timer of the rule matching a value."""

    # True while a regular expression search runs, the only time the
    # timer's signal may raise RuleStopped: raised anywhere else, the
    # exception could escape match_rows().
    searching = False
    # True once the rule's time on the value has run out.
    expired = False


_timer = _Timer()


def _stop(_signal: int, _frame) -> None:
    """
    Ends the regular expression search running when the CPU-time timer goes
    off: CPython's regular expression engine checks for signals every 4,096
    steps, and the exception the handler raises ends the search. Outside a
    search the handler only notes that the time has run out, and the rule's
    next search of the value raises it.

    @param _signal SIGVTALRM.
    @param _frame  The frame running when the signal came.
    """
    _timer.expired = True
    if _timer.searching:
        raise RuleStopped()


def initialize(
            rules: List[Tuple[str, Dict]],
            site_hosts: str,
            rate: Optional[float] = None
        ) -> None:
    """
    @param rules      (ID, match) of each rule, in the order
                      DatabaseRuleSet.get_rules() gives them.
    @param site_hosts As for compile_regex().
    @param rate       The CPU seconds per character calibrate() measured,
                      which each rule's limit on a value is based on; None
                      for no limit, as on a system without CPU_TIMER.
    """
    global matchers, seconds_per_character, reading_shown_text
    matchers = [
            RuleMatcher(identifier, match, site_hosts)
            for identifier, match in rules
        ]
    reading_shown_text = any(matcher.shown_text for matcher in matchers)
    seconds_per_character = rate if CPU_TIMER else None
    if seconds_per_character is not None:
        signal.signal(signal.SIGVTALRM, _stop)


# Typical WordPress content, in the forms values hold it: block markup with
# links, images, embeds and inline styles, Elementor's JSON, a tracking
# script, a serialized option, prose with Slovak letters, an inline image.
CALIBRATION_PIECES = [
        '<!-- wp:paragraph -->\n<p>Odstavec s <a href="https://example.com/'
        'clanok/">odkazom</a>, <strong>tučným</strong> textom a čísla 2024, '
        'čšťžýáíé.</p>\n<!-- /wp:paragraph -->\n',
        '<!-- wp:image {"id":12,"sizeSlug":"large"} -->\n<figure class="'
        'wp-block-image size-large"><img src="https://example.com/wp-content/'
        'uploads/2024/01/foto-1024x683.jpg" alt="Foto" class="wp-image-12" '
        'srcset="https://example.com/wp-content/uploads/2024/01/foto.jpg '
        '1200w, https://example.com/wp-content/uploads/2024/01/'
        'foto-300x200.jpg 300w" sizes="(max-width: 1024px) 100vw, 1024px" />'
        '</figure>\n'
        '<!-- /wp:image -->\n',
        '[{"id":"4f2a1b","elType":"section","settings":{"background_'
        'background":"classic","gap":"wide"},"elements":[{"id":"9c3d2e",'
        '"elType":"widget","settings":{"editor":"<p>Text s <a href=\\"https:'
        '\\/\\/example.com\\/\\">odkazom<\\/a> a \\u00e1\\u010d.<\\/p>",'
        '"title_color":"#333333"},"widgetType":"text-editor"}],"isInner":'
        'false}]\n',
        '<div class="wrap" style="display:flex;gap:12px;color:#333"><span '
        'style="font-size:14px">Cena: 12,50&nbsp;&euro; s DPH &amp; '
        'dopravou</span></div>\n',
        '<script>window.dataLayer=window.dataLayer||[];function gtag(){'
        'dataLayer.push(arguments);}gtag("js",new Date());gtag("config",'
        '"G-ABC123");</script>\n',
        '<iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ" width="560" '
        'height="315" frameborder="0" allowfullscreen></iframe>\n',
        'a:3:{s:5:"title";s:13:"Nadpis strány";s:4:"size";i:12;s:5:"items";'
        'a:2:{i:0;s:3:"one";i:1;s:3:"two";}}\n',
        'Bežný text s vetami, číslami 2024 a adresou info@example.com, '
        'ktorý pokračuje ďalšou vetou.\n',
        '<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAY'
        'AAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==" '
        'alt="">\n'
    ]
# How many times the pieces are repeated: about 150,000 characters.
CALIBRATION_REPEATS = 90


def calibrate() -> float:
    """
    Measures how fast the rules initialize() was given run on this computer,
    as the CPU seconds per character all of them together take on the
    pieces of CALIBRATION_PIECES, repeated: the median of three runs.

    @return The seconds per character.
    """
    text = ''.join(CALIBRATION_PIECES) * CALIBRATION_REPEATS
    times = []
    for _run in range(3):
        start = time.process_time()
        match_rows([(None, [text])])
        times.append(time.process_time() - start)
    return sorted(times)[1] / len(text)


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
            # A place decoding every entity covers those inside tags; the
            # addresses are read in the view it decodes.
            if 'HTML entities' in decodings:
                applied = [
                        (name, decode) for name, decode in applied
                        if decode is not decoders.tag_attributes
                    ]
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


def shown_views(
            value: str,
            views: List[Tuple[decoders.View, bytes, str]]
        ) -> List[Tuple[decoders.View, bytes, str]]:
    """
    @param value A column's value as stored.
    @param views Its decoded copies, from decoded_views().
    @return The text a browser shows (decoders.shown_text()) of the stored
            value and of each copy, where it differs, each with its text as
            UTF-8 bytes and folded.
    """
    shown = []
    for view in [decoders.View(value)] + [view for view, _data, _text
                                          in views]:
        decoded = decoders.shown_text(view.text)
        if decoded is None:
            continue
        child = decoders.View(
                decoded[0], view, decoded[1], decoders.SHOWN_TEXT
            )
        shown.append((
                child,
                child.text.encode('utf-8', 'surrogatepass'),
                fold(child.text)
            ))
    return shown


def match_rows(rows: List[Row]) -> List[List[Match]]:
    """
    @param rows The rows' option_name and text columns, and the decodings of
                the places they are in.
    @return For each row, every place each rule matches in it, rule by rule
            in the order initialize() got them and column by column, the
            stored value's matches first and then those only decoding finds,
            and a Match of its own for a rule whose time on a value ran out;
            an empty list for a row no rule matches.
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
        # The text a browser shows, of the stored value and of each decoded
        # copy, for the rules reading it only.
        shown = [
                shown_views(value, column_views)
                if value is not None and reading_shown_text else []
                for value, column_views in zip(values, views)
            ]
        # One limit for each rule on a value and all its decoded copies, so
        # that a value decoded many times cannot give a rule more time on it.
        limits = [
                max(LIMIT_FLOOR, LIMIT_MARGIN * seconds_per_character * (
                    len(value) + sum(len(view.text) for view, _data, _text
                                     in column_views + column_shown)
                ))
                if value is not None and seconds_per_character is not None
                else None
                for value, column_views, column_shown
                in zip(values, views, shown)
            ]
        row_matches = []
        for matcher in matchers:
            if not matcher.applies(name):
                continue
            for column, value in enumerate(values):
                if value is None:
                    continue
                matcher.limit = limits[column]
                try:
                    stored = matcher._find_in_value(
                            value, encoded[column], folded[column]
                        )
                    if stored:
                        row_matches.extend(
                                (matcher.identifier, column, start, end, None,
                                 None, None)
                                for start, end in stored
                            )
                    column_views = views[column] + shown[column] \
                        if matcher.shown_text else views[column]
                    if not column_views:
                        continue
                    # One match per position (View.position()): the same
                    # match found through several decodings, or in the
                    # stored value too, is reported once, by the first
                    # view it is found in.
                    seen = {(start,) for start, _end in stored}
                    for view, data, text in column_views:
                        for start, end in matcher._find_in_value(
                                    view.text, data, text
                                ):
                            key = view.position(start, end)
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
                            row_matches.append((
                                    matcher.identifier, column, stored_start,
                                    stored_end, view.describe(), decoded,
                                    None
                                ))
                except RuleStopped:
                    row_matches.append((
                            matcher.identifier, column, 0, 0, None, None,
                            round(matcher.limit, 1)
                        ))
                finally:
                    if matcher.timing:
                        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
                        matcher.timing = False
        found.append(row_matches)
    return found

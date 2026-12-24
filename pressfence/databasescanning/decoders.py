"""
Decodes the encoded forms in which a stored value can hold markup that a
plugin turns back into live HTML or script before printing it, so that
db-scan's rules can match the markup, and maps every match in the decoded
text back to the stored text it came from.

Two kinds of decoding apply. JSON escapes, base64 and WPBakery's raw
shortcodes are decoded in any text value: decoding JSON escapes gives back
the value as it was before it was stored, base64 hides code from every rule
that reads the stored text, and a shortcode is expanded wherever the text
holding it is printed through do_shortcode(). HTML entities are decoded only
in DECODED_PLACES: elsewhere an entity is usually the escaped, harmless form
of a text, and decoding it would report text a page shows rather than code
it runs.
"""
import base64
import html
import re
import urllib.parse
from bisect import bisect_left, bisect_right
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, \
    Tuple

# (start, end) of one decoded piece in the text it was decoded from, then
# (start, end) of the piece it decoded to.
Segment = Tuple[int, int, int, int]

# A decoding's result: the decoded text and its segments, in order; None when
# the text held nothing to decode.
Decoded = Optional[Tuple[str, List[Segment]]]


class View:
    """A column's value as stored, or as one decoding chain decodes it."""

    def __init__(
                self,
                text: str,
                parent: Optional['View'] = None,
                segments: Sequence[Segment] = (),
                decoding: Optional[str] = None
            ):
        """
        @param text     The value, decoded as far as this view goes.
        @param parent   The view this one was decoded from; None for the
                        stored value.
        @param segments Where each decoded piece was in the parent's text and
                        is in this text.
        @param decoding The name of the decoding that made this view from its
                        parent.
        """
        self.text = text
        self.parent = parent
        self.segments = list(segments)
        self.decoding = decoding
        self._starts = [segment[2] for segment in self.segments]
        self._parent_starts = [segment[0] for segment in self.segments]

    def describe(self) -> str:
        """
        @return The decodings from the stored value to this view, in the
                order they were applied, such as 'base64, JSON escapes'.
        """
        names = []
        view = self
        while view.parent is not None:
            names.append(view.decoding)
            view = view.parent
        return ', '.join(reversed(names))

    def stored_span(self, start: int, end: int) -> Tuple[int, int]:
        """
        @param start Where a match starts in this view's text.
        @param end   Where it ends.
        @return The span of the stored value it was decoded from: a match
                inside a decoded piece covers that piece's whole encoded
                text, such as a whole base64 string or a whole entity.
        """
        view = self
        while view.parent is not None:
            start = view._to_parent(start, False)
            end = view._to_parent(end, True)
            view = view.parent
        return start, end

    def decoded_span(self, start: int, end: int) -> Tuple[int, int]:
        """
        @param start Where a match starts in this view's text.
        @param end   Where it ends.
        @return The span of this view's text decoded from stored_span(): the
                whole decoded pieces the match falls in, such as the whole
                text a base64 string decodes to.
        """
        start, end = self.stored_span(start, end)
        chain = []
        view = self
        while view.parent is not None:
            chain.append(view)
            view = view.parent
        for view in reversed(chain):
            start = view._from_parent(start, False)
            end = view._from_parent(end, True)
        return start, end

    def origin(self, start: int, end: int) -> Tuple['View', int, int]:
        """
        @param start Where a match starts in this view's text.
        @param end   Where it ends.
        @return The match mapped up through every decoding that left its
                text as it was: the view where the match first takes in
                decoded text, or the stored value when no decoding changed
                it, and its span there. Two matches are the same match when
                their origins are.
        """
        view = self
        while view.parent is not None:
            # The last piece starting before the end: the match takes in
            # decoded text when that piece reaches past its start.
            index = bisect_left(view._starts, end) - 1
            if index >= 0 and view.segments[index][3] > start:
                break
            start, end = view._to_parent(start, False), \
                view._to_parent(end, True)
            view = view.parent
        return view, start, end

    def decodes_base64(self) -> bool:
        """
        @return True when a decoding from the stored value to this view
                decodes base64, whose stored text says nothing to a reader.
        """
        view = self
        while view.parent is not None:
            if view.decoding in BASE64_DECODINGS:
                return True
            view = view.parent
        return False

    def _from_parent(self, position: int, is_end: bool) -> int:
        """
        @param position A start or end in the parent's text.
        @param is_end   True for the end of a span, which maps to the end of
                        the piece it falls in.
        @return The same place in this view's text.
        """
        # The last piece starting before the position, or at it for a start.
        index = (bisect_left if is_end else bisect_right)(
                self._parent_starts, position
            ) - 1
        if index < 0:
            return position
        parent_start, parent_end, start, end = self.segments[index]
        if position < parent_end or (is_end and position == parent_end):
            return end if is_end else start
        return end + position - parent_end

    def _to_parent(self, position: int, is_end: bool) -> int:
        """
        @param position A start or end in this view's text.
        @param is_end   True for the end of a match, which maps to the end of
                        the piece it falls in.
        @return The same place in the parent's text.
        """
        # The last piece starting before the position, or at it for a start.
        index = (bisect_left if is_end else bisect_right)(
                self._starts, position
            ) - 1
        if index < 0:
            return position
        parent_start, parent_end, start, end = self.segments[index]
        if position < end or (is_end and position == end):
            return parent_end if is_end else parent_start
        return parent_end + position - end


def _replace(
            text: str,
            pattern: re.Pattern,
            decode: Callable[[re.Match], Optional[str]],
            group: int = 0
        ) -> Decoded:
    """
    @param text    The text to decode.
    @param pattern Finds the encoded pieces.
    @param decode  Decodes one: given the pattern's match, returns the
                   decoded text of the group, or None to leave it as it is.
    @param group   The group of the pattern that is replaced.
    @return The text with every piece decode() decodes replaced.
    """
    pieces = []
    segments = []
    position = 0
    length = 0
    for match in pattern.finditer(text):
        decoded = decode(match)
        if decoded is None or decoded == match.group(group):
            continue
        start, end = match.span(group)
        pieces.append(text[position:start])
        length += start - position
        segments.append((start, end, length, length + len(decoded)))
        pieces.append(decoded)
        length += len(decoded)
        position = end
    if not segments:
        return None
    pieces.append(text[position:])
    return ''.join(pieces), segments


JSON_ESCAPE = re.compile(r'\\u([0-9a-fA-F]{4})')


def json_escapes(text: str) -> Decoded:
    """Decodes every \\uXXXX escape, as json_decode() reads a string."""

    def decode(match: re.Match) -> Optional[str]:
        code = int(match.group(1), 16)
        # Half of a surrogate pair is no character of its own.
        return None if 0xD800 <= code <= 0xDFFF else chr(code)

    return _replace(text, JSON_ESCAPE, decode)


ENTITY = re.compile(
        r'&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});'
    )


def html_entities(text: str) -> Decoded:
    """Decodes every HTML entity, as html_entity_decode() does."""
    return _replace(text, ENTITY, lambda match: html.unescape(match.group()))


def _base64(data: str) -> Optional[str]:
    """
    @return The data decoded, read as UTF-8, or None when it is not base64.
            Characters outside base64's alphabet are passed over, as PHP's
            base64_decode() does.
    """
    data = re.sub(r'[^A-Za-z0-9+/]', '', data)
    if not data:
        return None
    try:
        decoded = base64.b64decode(data + '=' * (-len(data) % 4))
    except ValueError:
        return None
    return decoded.decode('utf-8', 'replace')


# A run of base64 long enough to hold "<script" or "<?php" in any of the
# three alignments of a 3-byte group, with the padding at either end: a
# reversed string, as strrev(base64_encode()) stores it, starts with it.
BASE64_RUN = re.compile(r'={0,2}[A-Za-z0-9+/]{20,}={0,2}')


def _base64_text(data: str) -> Optional[str]:
    """
    @param data A run of base64 without its padding.
    @return The data decoded, when it is UTF-8 text with at most one
            character in ten that is neither printable nor a tab or line
            break; None for binary data such as an image, a hash or a key.
    """
    if len(data) % 4 == 1:
        return None
    try:
        decoded = base64.b64decode(data + '=' * (-len(data) % 4)) \
            .decode('utf-8')
    except ValueError:
        return None
    unprintable = sum(
            1 for character in decoded
            if not character.isprintable() and character not in '\t\n\r'
        )
    return decoded if unprintable * 10 <= len(decoded) else None


def base64_runs(text: str) -> Decoded:
    """Decodes every run of base64 holding text, forwards or reversed."""

    def decode(match: re.Match) -> Optional[str]:
        run = match.group()
        decoded = _base64_text(run.strip('='))
        if decoded is None:
            decoded = _base64_text(run[::-1].strip('='))
        return decoded

    return _replace(text, BASE64_RUN, decode)


# WPBakery stores the code of its Raw HTML and Raw JS elements percent-encoded
# and then base64-encoded as the shortcode's content, and prints it decoded.
WPBAKERY_RAW = re.compile(
        r'\[vc_raw_(html|js)\b[^\]]*\](.*?)\[/vc_raw_\1\]',
        re.DOTALL | re.IGNORECASE
    )


def wpbakery_raw(text: str) -> Decoded:
    """Decodes the content of every [vc_raw_html] and [vc_raw_js]."""

    def decode(match: re.Match) -> Optional[str]:
        # WPBakery strips tags from the content before decoding it.
        decoded = _base64(re.sub(r'<[^>]*>', '', match.group(2)))
        return None if decoded is None \
            else urllib.parse.unquote(decoded, errors='replace')

    return _replace(text, WPBAKERY_RAW, decode, 2)


# (name, texts one of which a value must contain, folded as by
# matching.fold(), and the decoding) of each decoding applied to any value.
GENERIC_DECODINGS: List[Tuple[str, Tuple[str, ...],
                              Callable[[str], Decoded]]] = [
        ('JSON escapes', ('\\u003c', '\\u003e'), json_escapes),
        # Every value: '' is in any text.
        ('base64', ('',), base64_runs),
        ('base64 and percent-encoding in [vc_raw_html] or [vc_raw_js]',
         ('[vc_raw_html', '[vc_raw_js'), wpbakery_raw)
    ]

# The names of the decodings of GENERIC_DECODINGS that decode base64.
BASE64_DECODINGS = {
        name for name, _triggers, decode in GENERIC_DECODINGS
        if decode in (base64_runs, wpbakery_raw)
    }

# Name => decoding, for the decodings of DECODED_PLACES.
PLACE_DECODINGS: Dict[str, Callable[[str], Decoded]] = {
        'HTML entities': html_entities
    }


class Place(NamedTuple):
    # The plugin that stores the value encoded and prints it decoded.
    plugin: str
    # The table, named without the table prefix and compared ignoring case.
    table: str
    # The column that holds the value.
    column: str
    # The column that selects the rows, and the values it must have in them;
    # None for every row of the table.
    where: Optional[Tuple[str, Tuple[str, ...]]]
    # A name in PLACE_DECODINGS.
    decoding: str


# Where a plugin stores markup HTML-entity-encoded and prints it decoded.
# docs/db-scan/Decoded-places.md explains how the list was built.
DECODED_PLACES = [
        Place('OptinMonster', 'posts', 'post_content',
              ('post_type', ('omapi',)), 'HTML entities'),
        Place('All-In-One Security', 'options', 'option_value',
              ('option_name', ('aio_wp_security_configs',)), 'HTML entities'),
        Place('Cookie Notice', 'options', 'option_value',
              ('option_name', ('cookie_notice_options',)), 'HTML entities'),
        Place('Header Footer Code Manager', 'hfcm_scripts', 'snippet', None,
              'HTML entities')
    ]


def table_places(table: str, columns: Sequence[str]) -> List[Place]:
    """
    @param table   The table's full name.
    @param columns The names of its text columns.
    @return The places of DECODED_PLACES in the table.
    """
    lowered = table.lower()
    return [
            place for place in DECODED_PLACES
            if lowered.endswith(place.table) and place.column in columns
            and (place.where is None or place.where[0] in columns)
        ]


def row_decodings(
            places: Sequence[Place],
            columns: Sequence[str],
            row: Dict
        ) -> Optional[List[List[str]]]:
    """
    @param places  The table's places, from table_places().
    @param columns The names of its text columns.
    @param row     A row of the table.
    @return For each text column, the names of the decodings of the places
            the row is in; None when it is in none.
    """
    decodings = None
    for place in places:
        if place.where is not None:
            value = row.get(place.where[0])
            if isinstance(value, bytes):
                value = value.decode('utf-8', 'replace')
            if value not in place.where[1]:
                continue
        if decodings is None:
            decodings = [[] for _ in columns]
        decodings[columns.index(place.column)].append(place.decoding)
    return decodings

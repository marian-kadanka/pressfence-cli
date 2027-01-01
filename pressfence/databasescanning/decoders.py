"""
Decodes the encoded forms in which a stored value can hold markup that a
plugin turns back into live HTML or script before printing it, so that
db-scan's rules can match the markup, and maps every match in the decoded
text back to the stored text it came from.

Two kinds of decoding apply. JSON and JavaScript escapes, tag attributes,
the pages of iframes' srcdoc, base64 and WPBakery's raw shortcodes are
decoded in any text value: decoding JSON escapes gives back the value as it
was before it was stored, and JavaScript escapes as a browser reads a
script; a browser reads a tag's attribute values, entities decoded, before
using them, and shows a srcdoc's page as a page of its own; base64 hides code
from every rule that reads the stored text; and a shortcode is expanded
wherever the text holding it is printed through do_shortcode().
HTML entities outside tags are decoded only in DECODED_PLACES: elsewhere such
an entity is usually the escaped, harmless form of a text, and decoding it
would report text a page shows rather than code it runs.
"""
import base64
import html
import re
import urllib.parse
from bisect import bisect_left, bisect_right
from typing import Callable, Dict, Iterator, List, NamedTuple, Optional, \
    Sequence, Tuple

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

    def position(self, start: int, end: int) -> Tuple[int, ...]:
        """
        @param start Where a match starts in this view's text.
        @param end   Where it ends.
        @return Where the match is, which two matches of one rule share when
                they are the same match found through different decodings:
                its stored_span(), and when a base64 decoding lies between
                the stored value and this view, its start and end in the
                text the nearest such decoding decoded, counted from where
                that text starts. A match in a page of an iframe's srcdoc,
                found through the tag attributes' decoding or without it,
                has one position; two matches in one base64 string have
                two.
        """
        stored_start, stored_end = self.stored_span(start, end)
        view = self
        while view.parent is not None \
                and view.decoding not in BASE64_DECODINGS:
            start, end = view._to_parent(start, False), \
                view._to_parent(end, True)
            view = view.parent
        if view.parent is None:
            return stored_start, stored_end
        piece_start, _piece_end = view.decoded_span(start, end)
        return stored_start, stored_end, start - piece_start, \
            end - piece_start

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
    edits = []
    for match in pattern.finditer(text):
        decoded = decode(match)
        if decoded is not None and decoded != match.group(group):
            edits.append((*match.span(group), decoded))
    return _apply(text, edits)


def _apply(text: str, edits: Sequence[Tuple[int, int, str]]) -> Decoded:
    """
    @param text  The text to decode.
    @param edits (start, end, decoded text) of each piece to replace, in
                 order and not overlapping.
    @return The text with the pieces replaced, or None when there are none.
    """
    if not edits:
        return None
    pieces = []
    segments = []
    position = 0
    length = 0
    for start, end, decoded in edits:
        pieces.append(text[position:start])
        length += start - position
        segments.append((start, end, length, length + len(decoded)))
        pieces.append(decoded)
        length += len(decoded)
        position = end
    pieces.append(text[position:])
    return ''.join(pieces), segments


# An escape of JSON or JavaScript that stands for one character: \\uHHHH,
# \\u{H…} or \\xHH, after any number of escaped backslashes, which stay as
# they are: \\\\u0041 is a backslash and the text u0041.
SCRIPT_ESCAPE = re.compile(
        r'(?<!\\)(?:\\\\)*'
        r'(\\(?:u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|x([0-9a-fA-F]{2})))'
    )


def script_escapes(text: str) -> Decoded:
    """
    Decodes every escape of SCRIPT_ESCAPE that stands for an ASCII character,
    as json_decode() reads a JSON string and a browser a JavaScript one:
    location='\\x2f\\x2fother.example/' goes to other.example. An escape of
    any other character is left as it is: no rule looks for one, and the
    escaped letters of a language in JSON would otherwise give every such
    value a decoded copy.
    """

    def decode(match: re.Match) -> Optional[str]:
        code = int(match.group(2) or match.group(3) or match.group(4), 16)
        return chr(code) if code < 0x80 else None

    return _replace(text, SCRIPT_ESCAPE, decode, 1)


ENTITY = re.compile(
        r'&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});'
    )


def html_entities(text: str) -> Decoded:
    """Decodes every HTML entity, as html_entity_decode() does."""
    return _replace(text, ENTITY, lambda match: html.unescape(match.group()))


# A start tag: its name, then its attributes, a quoted value allowed to hold
# ">", then the ">" that closes it. A tag that is never closed, or whose
# quoted value is never closed, matches without its ">".
TAG = re.compile(
        r"""<([A-Za-z][^\s/>"']*)((?:[^>"']+|"[^"]*"|'[^']*')*)(>)?"""
    )


def _tags(text: str) -> Iterator[re.Match]:
    """
    Finds every start tag in one pass, as a browser reads them: a tag that
    is never closed, or whose quoted value is never closed, takes in the
    rest of the text, so no tag starts inside it, and the search ends there.
    Searching on would look for the end of a tag from every later <, which
    takes minutes on a value of many < never closed.

    @return The TAG match of each closed tag.
    """
    position = 0
    while True:
        tag = TAG.search(text, position)
        if tag is None or tag.group(3) is None:
            return
        yield tag
        position = tag.end()


# One attribute: its name, then = and its value, if it has one. A value
# quoted with \" or \' sits in JSON, such as Elementor's data.
ATTRIBUTE = re.compile(
        r"""[\s/]*([^\s/>=]+|=[^\s/>=]*)(?:\s*=\s*(?:(\\?")(.*?)\2"""
        r"""|(\\?')(.*?)\4|([^\s>]*)))?""",
        re.S
    )

# A tag holding something tag_attributes() decodes: an entity, a control
# character, a backslash other than the one escaping a quote or slash in
# JSON, a value starting with a space, or an address scheme without //. A
# meta tag, which may refresh the page, is read whatever it holds.
TAG_WORK = re.compile(
        r"""[&\x00-\x1f]|\\(?!["'/])|=\s*\\?["']?[\x00-\x20]"""
        r"""|:(?!\\?/\\?/)(?:(?<=http:)|(?<=https:)|(?<=ws:)|(?<=wss:)"""
        r"""|(?<=ftp:))""",
        re.I
    )

# An entity as a browser decodes it in an attribute value: a numeric one also
# without its semicolon, and with any number of leading zeros.
TAG_ENTITY = re.compile(
        r'&(?:#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[A-Za-z][A-Za-z0-9]{1,31};)'
    )

# An escape inside a JSON string.
JSON_STRING_ESCAPE = re.compile(r'\\(?:u[0-9a-fA-F]{4}|.)', re.S)
JSON_SHORT_ESCAPES = {
        'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'
    }

# The attributes a browser loads or follows as an address. A lazy loader
# copies an address from an attribute such as data-src or data-lazy-src.
ADDRESS_ATTRIBUTES = {
        'src', 'href', 'action', 'formaction', 'data', 'poster',
        'background', 'xlink:href'
    }

# The schemes after which a browser reads a backslash as a slash and passes
# over any number of slashes before the host.
SPECIAL_SCHEMES = {'http', 'https', 'ws', 'wss', 'ftp'}
SCHEME = re.compile(r'[A-Za-z][A-Za-z0-9+.\-]*:')

# What a meta refresh's content holds before its address: the seconds, a ;
# or a , and url=, each optional, and the quote the address may open with.
REFRESH_PREFIX = re.compile(
        r"""[\t\n\f\r ]*[\d.]*[\t\n\f\r ]*[;,]?[\t\n\f\r ]*"""
        r"""(?:url[\t\n\f\r ]*=[\t\n\f\r ]*)?(["']?)""",
        re.I
    )


def _units(
            text: str,
            start: int,
            end: int,
            json: bool
        ) -> List[List]:
    """
    @param text  The text holding an attribute's value.
    @param start Where the value starts.
    @param end   Where it ends.
    @param json  True when the value sits in a JSON string, quoted with \".
    @return [start, end, decoded text] of each piece of the value, in
            order: an entity, a JSON escape, or one character.
    """
    units = []
    position = start
    while position < end:
        character = text[position]
        match = None
        if character == '&':
            match = TAG_ENTITY.match(text, position, end)
            if match:
                units.append([*match.span(), html.unescape(match.group())])
        elif character == '\\' and json:
            match = JSON_STRING_ESCAPE.match(text, position, end)
            if match:
                escape = match.group()[1:]
                units.append([*match.span(), chr(int(escape[1:], 16))
                              if escape[0] == 'u' and len(escape) == 5
                              else JSON_SHORT_ESCAPES.get(escape, escape)])
        if match is None:
            units.append([position, position + 1, character])
        position = units[-1][1]
    return units


def _browser_address(characters: List[List]) -> List[List]:
    """
    Rewrites an address as a browser's URL parser reads it before loading
    it: C0 controls and spaces at either end are removed, and tabs and line
    breaks anywhere; after an http(s), ws(s) or ftp scheme, or at the start
    of an address without a scheme, a run of slashes and backslashes, such
    as \\\\, /\\ or ///, reads as //, so the host follows it; and before a
    ? or # a backslash reads as a slash. "https:other.example" reads as
    "https://other.example", which it is on a page whose own scheme is not
    https; on an https page it is a path on the same site.

    @param characters [unit, character] of each character of the address,
                      the unit an index into the value's units.
    @return The characters of the address as the browser reads it, a
            character turned into // standing for a whole run.
    """
    first = 0
    while first < len(characters) and characters[first][1] <= ' ':
        first += 1
    last = len(characters)
    while last > first and characters[last - 1][1] <= ' ':
        last -= 1
    kept = [
            character for character in characters[first:last]
            if character[1] not in '\t\n\r'
        ]
    address = ''.join(character[1] for character in kept)
    scheme = SCHEME.match(address)
    if scheme and scheme.group()[:-1].lower() not in SPECIAL_SCHEMES:
        return kept
    position = scheme.end() if scheme else 0
    run_end = position
    while run_end < len(kept) and kept[run_end][1] in '/\\':
        run_end += 1
    if run_end - position >= 2 or (scheme and run_end > position):
        if address[position:run_end] != '//':
            kept[position][1] = '//'
            del kept[position + 1:run_end]
    elif scheme and position < len(kept):
        kept[position - 1][1] = '://'
    for character in kept[position:]:
        if character[1] in '?#':
            break
        if character[1] == '\\':
            character[1] = '/'
    return kept


# A style attribute, whose value CSS reads.
STYLE = re.compile(r'[\s/]style\s*=', re.I)
HEX_DIGITS = frozenset('0123456789abcdefABCDEF')


def _css_escapes(characters: List[List]) -> None:
    """
    Decodes the CSS escapes of a style value as a browser's CSS parser does:
    a backslash and one to six hexadecimal digits, then one optional space,
    stand for that character, as \\61 for a in displ\\61 y:none; a backslash
    and any other character but a line break stand for that character.

    @param characters [unit, character] of each character of the value,
                      changed in place: the backslash of an escape becomes
                      the character it stands for, and the rest of the
                      escape becomes empty.
    """
    position = 0
    while position < len(characters):
        if characters[position][1] != '\\' \
                or position + 1 == len(characters):
            position += 1
            continue
        end = position + 1
        digits = ''
        while end < len(characters) and len(digits) < 6 \
                and characters[end][1] in HEX_DIGITS:
            digits += characters[end][1]
            end += 1
        if digits:
            if end < len(characters) and characters[end][1] == '\r':
                end += 1
                if end < len(characters) and characters[end][1] == '\n':
                    end += 1
            elif end < len(characters) and characters[end][1] in ' \t\n\f':
                end += 1
            code = int(digits, 16)
            decoded = chr(code) if 0 < code <= 0x10FFFF \
                and not 0xD800 <= code <= 0xDFFF else '\ufffd'
        elif characters[end][1] in '\n\r\f':
            position += 1
            continue
        else:
            decoded = characters[end][1]
            end += 1
        characters[position][1] = decoded
        for character in characters[position + 1:end]:
            character[1] = ''
        position = end


# What a quote inside a value is written as, so that it cannot be read as
# the value's end.
QUOTE_ENTITIES = {'"': '&quot;', "'": '&#39;'}

# In a quoted value without entities: a CSS escape, as _css_escapes() reads
# it, a quote or a >.
CSS_ESCAPE_OR_QUOTE = re.compile(
        r'\\(?:([0-9a-fA-F]{1,6})(?:\r\n|[ \t\n\r\f])?|([^\n\r\f0-9a-fA-F]))'
        r"""|["'>]"""
    )


def _attributes(
            text: str,
            start: int,
            end: int
        ) -> List[Tuple[str, int, int, bool, str]]:
    """
    @param text  The text holding a tag.
    @param start Where the tag's attributes start, after its name.
    @param end   Where they end, before its >.
    @return (name in lower case, start and end of the value, True when the
            value is quoted with \\" or \\' as in JSON, its quote or '' when
            unquoted) of each attribute that has a value, in order.
    """
    attributes = []
    position = start
    while position < end:
        attribute = ATTRIBUTE.match(text, position, end)
        if attribute is None or attribute.end() == position:
            break
        position = attribute.end()
        for group in (3, 5, 6):
            if attribute.group(group) is not None:
                delimiter = (attribute.group(group - 1) or '') \
                    if group < 6 else ''
                attributes.append((
                        attribute.group(1).lower(),
                        *attribute.span(group),
                        delimiter.startswith('\\'),
                        delimiter[-1:]
                    ))
                break
    return attributes


def tag_attributes(text: str) -> Decoded:
    """
    Writes the attribute values of every tag as a browser reads them before
    using them, so that rules reading the stored text see what the browser
    sees:

    - every entity is decoded, as in src="https&#58;//…";
    - in an address, which a browser loads or follows, the URL parser's
      rewriting is applied too (_browser_address()): src=" //a.example/x.js"
      and src="\\\\a.example/x.js" both load from a.example;
    - a > inside a quoted value is written &gt;, so that a rule reading a tag
      up to its first > reads all of it: title="a>b" src="…";
    - in a style value, CSS escapes are decoded (_css_escapes()), a quote of
      the other kind than the value's own is written as an entity, and an
      unquoted value is quoted, so that a rule reading a style value up to a
      quote reads all of it: style="font-family:'a';display:none".

    A value in a JSON string, quoted with \\", is read with its JSON escapes
    decoded, so that \\/ counts as a slash and \\\\ as one backslash; a JSON
    escape the reading leaves as it was is kept as it is stored.
    """
    edits = []
    for tag in _tags(text):
        name = tag.group(1).lower()
        body_start, body_end = tag.span(2)
        if name != 'meta' and not TAG_WORK.search(text, *tag.span()) \
                and text.find('>', body_start, body_end) < 0 \
                and not STYLE.search(text, tag.start(), body_end):
            continue
        attributes = _attributes(text, body_start, body_end)
        refresh = name == 'meta' and any(
                attribute[0] == 'http-equiv'
                and html.unescape(text[attribute[1]:attribute[2]])
                .strip().lower() == 'refresh'
                for attribute in attributes
            )
        for attribute, start, end, json, quote in attributes:
            value = text[start:end]
            address = attribute in ADDRESS_ATTRIBUTES \
                or attribute.endswith(('src', 'href')) \
                or (refresh and attribute == 'content')
            style = attribute == 'style'
            other = {'"': "'", "'": '"'}.get(quote)
            if '&' not in value \
                    and not (address and (TAG_WORK.search(text, start, end)
                                          or value != value.strip())) \
                    and not (quote and '>' in value) \
                    and not (style and value and (
                        not quote or '\\' in value or other in value
                    )):
                continue
            if quote and not json and not address and '&' not in value:
                # Each piece to rewrite found by one search, without a list
                # of the value's characters.
                for piece in CSS_ESCAPE_OR_QUOTE.finditer(text, start, end):
                    if piece.group().startswith('\\'):
                        if not style:
                            continue
                        digits = piece.group(1)
                        code = int(digits, 16) if digits else None
                        read = piece.group(2) if digits is None \
                            else chr(code) if 0 < code <= 0x10FFFF \
                            and not 0xD800 <= code <= 0xDFFF else '\ufffd'
                    else:
                        read = piece.group()
                    if read == '>':
                        read = '&gt;'
                    elif style and read in QUOTE_ENTITIES and read != quote:
                        read = QUOTE_ENTITIES[read]
                    if read != piece.group():
                        edits.append((*piece.span(), read))
                continue
            units = _units(text, start, end, json and (address or style))
            characters = [
                    [index, character]
                    for index, unit in enumerate(units)
                    for character in unit[2]
                ]
            if address:
                begin = 0
                finish = len(characters)
                if refresh and attribute == 'content':
                    content = ''.join(unit[2] for unit in units)
                    prefix = REFRESH_PREFIX.match(content)
                    begin = prefix.end()
                    opening = prefix.group(1)
                    if opening and opening in content[begin:]:
                        finish = content.index(opening, begin)
                characters = characters[:begin] \
                    + _browser_address(characters[begin:finish]) \
                    + characters[finish:]
            if style:
                _css_escapes(characters)
            for character in characters:
                if quote and character[1] == '>':
                    character[1] = '&gt;'
                elif style and character[1] in QUOTE_ENTITIES \
                        and character[1] != quote:
                    character[1] = QUOTE_ENTITIES[character[1]]
            if style and not quote and characters:
                characters[0][1] = '"' + characters[0][1]
                characters[-1][1] += '"'
            texts = [''] * len(units)
            for index, character in characters:
                texts[index] += character
            for index, unit in enumerate(units):
                stored = text[unit[0]:unit[1]]
                # A JSON escape the reading left alone stays as it is
                # stored: \\/ matches the rules as a slash does.
                if texts[index] != stored and (
                            stored[0] == '&' or texts[index] != unit[2]
                        ):
                    edits.append((unit[0], unit[1], texts[index]))
    return _apply(text, edits)


# Spaces and block comments, which JavaScript allows between the parts of a
# member access. A comment is read up to a length, so that a value of many
# unclosed /* is read in time in proportion to its length.
_JS_GAP = r'(?:\s|/\*[^*]{0,100}\*+(?:[^/*][^*]{0,100}\*+){0,10}/)*'

# A member named in brackets by a quoted name, as ['eval'] or [`eval`], the ?.
# of optional chaining allowed before the brackets; or ?. before a call or a
# name. A quote may be escaped, as in JSON.
# Only after what a member access follows: a name, a closing bracket or
# parenthesis, or a string.
JS_MEMBER = re.compile(
        r'''(?<=[A-Za-z0-9_$\])'"`])(?:(\?\.)?''' + _JS_GAP + r'\[' + _JS_GAP
        + r'''(\\?['"`])([A-Za-z_$][\w$]*)\2''' + _JS_GAP + r'\]'
        r'|\?\.(?=[(A-Za-z_$]))'
    )


def js_members(text: str) -> Decoded:
    """
    Writes each member JavaScript reaches through brackets and a quoted name
    with a dot, as a browser reads it the same: window['eval'] is
    window.eval and document["write"] is document.write. Optional chaining
    goes too: setTimeout?.(…) is setTimeout(…) and location?.href is
    location.href. Only a member access is rewritten, after a name, a
    closing bracket or parenthesis or a string: a JSON array such as
    ["a","b"] follows a colon, a comma or an opening bracket and is left as
    it is.
    """
    edits = []
    for match in JS_MEMBER.finditer(text):
        start = match.start()
        if match.group(3) is not None:
            edits.append((start, match.end(), '.' + match.group(3)))
        else:
            following = text[match.end():match.end() + 1]
            edits.append((start, match.end(), '' if following == '(' else '.'))
    return _apply(text, edits)


def iframe_documents(text: str) -> Decoded:
    """
    Gives the page each iframe's srcdoc attribute holds, its entities and,
    in JSON, its escapes decoded, as a browser reads the value: the browser
    shows that page in the frame and runs its scripts as the site's own, so
    <iframe srcdoc="&lt;script&gt;…"> runs a script that the stored text
    holds only encoded. The decoded text holds these pages alone, one per
    line, so that every rule reads each as a page of its own and none reads
    it as part of the iframe tag around it. A browser uses an iframe's first
    srcdoc attribute.
    """
    edits = []
    position = 0
    for tag in _tags(text):
        if tag.group(1).lower() != 'iframe':
            continue
        for name, start, end, json, _quote in _attributes(
                    text, *tag.span(2)
                ):
            if name == 'srcdoc':
                edits.append((position, start, '\n' if edits else ''))
                edits.append((start, end, ''.join(
                        unit[2] for unit in _units(text, start, end, json)
                    )))
                position = end
                break
    if not edits:
        return None
    edits.append((position, len(text), ''))
    return _apply(text, edits)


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
WPBAKERY_OPENING = re.compile(r'\[vc_raw_(html|js)\b', re.IGNORECASE)
WPBAKERY_CLOSING = {
        kind: re.compile(rf'\[/vc_raw_{kind}\]', re.IGNORECASE)
        for kind in ('html', 'js')
    }


def _strip_tags(content: str) -> str:
    """
    @return The content without its tags, each from a < to the next >,
            found in one pass.
    """
    pieces = []
    position = 0
    while True:
        start = content.find('<', position)
        end = content.find('>', start) if start >= 0 else -1
        if end < 0:
            break
        pieces.append(content[position:start])
        position = end + 1
    pieces.append(content[position:])
    return ''.join(pieces)


def wpbakery_raw(text: str) -> Decoded:
    """
    Decodes the content of every [vc_raw_html] and [vc_raw_js], each up to
    the first closing shortcode of its kind, as WordPress expands
    shortcodes. The text is read in one pass: once no closing shortcode of a
    kind follows, none follows a later opening one either.
    """
    edits = []
    position = 0
    closed = {'html': True, 'js': True}
    while True:
        opening = WPBAKERY_OPENING.search(text, position)
        if opening is None:
            break
        kind = opening.group(1).lower()
        content_start = text.find(']', opening.end()) + 1
        if content_start == 0:
            break
        closing = WPBAKERY_CLOSING[kind].search(text, content_start) \
            if closed[kind] else None
        if closing is None:
            closed[kind] = False
            position = content_start
            continue
        # WPBakery strips tags from the content before decoding it.
        decoded = _base64(_strip_tags(text[content_start:closing.start()]))
        if decoded is not None:
            decoded = urllib.parse.unquote(decoded, errors='replace')
            if decoded != text[content_start:closing.start()]:
                edits.append((content_start, closing.start(), decoded))
        position = closing.end()
    return _apply(text, edits)


# (name, texts one of which a value must contain, folded as by
# matching.fold(), and the decoding) of each decoding applied to any value.
GENERIC_DECODINGS: List[Tuple[str, Tuple[str, ...],
                              Callable[[str], Decoded]]] = [
        ('JSON and JavaScript escapes', ('\\u', '\\x'), script_escapes),
        ('JavaScript members written in brackets',
         ("['", '["', '[`', '[\\', '[ ', '[/', '[\t', '[\n', '[\r', '?.'),
         js_members),
        ('tag attributes as a browser reads them', ('<',), tag_attributes),
        ('pages in an iframe\'s srcdoc', ('srcdoc',), iframe_documents),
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

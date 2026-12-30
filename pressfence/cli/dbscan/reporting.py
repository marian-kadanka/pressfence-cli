import re
from typing import Callable, List, Optional, Dict, Set, Tuple

from pressfence.databasescanning.scanner import DatabaseScanResult, \
    DatabaseRuleMatch, describe_database
from pressfence.util.terminal import Color, ESC
from ..reporting import ReportManager, ReportColumnEnum, ReportFormatEnum, \
    ReportRecord, Report, ReportFormat, ReportColumn, ReportEmail, \
    BaseHumanReadableWriter, RowlessWriter, \
    get_config_options, generate_html_table, generate_report_email_html, \
    REPORT_FORMAT_CSV, REPORT_FORMAT_TSV, REPORT_FORMAT_NULL_DELIMITED, \
    REPORT_FORMAT_LINE_DELIMITED
from ..context import CliContext
from ..email import Mailer


LINE_BREAK = re.compile(r'\r\n|\n|\r')


def column_text(row: Dict, column: str) -> Optional[str]:
    """
    @param row    A reported row.
    @param column One of its columns.
    @return The column's value as text, a binary value decoded as UTF-8 as
            it was matched; None for a value that is not text, such as NULL.
    """
    value = row.get(column)
    if isinstance(value, bytes):
        value = value.decode('utf-8', 'replace')
    return value if isinstance(value, str) else None


def describe_key(
            result: DatabaseScanResult,
            printable: Callable[[str], str] = str
        ) -> str:
    """
    @param result    A reported row.
    @param printable Makes a value safe to print as it is shown.
    @return The columns and values that find the row, such as 'umeta_id =
            22121, user_id = 5, meta_key = session_tokens', or its checksum
            when it has none of them.
    """
    names = []
    for name in result.name_columns:
        value = result.row.get(name)
        if isinstance(value, bytes):
            value = value.decode('utf-8', 'replace')
        names.append(f'{name} = {printable(str(value))}')
    return ', '.join(names) or f'checksum {result.key}'


def matched_text(record: 'DatabaseScanReportRecord') -> str:
    """
    @param record One match of a reported row.
    @return The stored text the rule matched, or '' for a value that is not
            text.
    """
    value = column_text(record.result.row, record.match.column)
    return value[record.match.start:record.match.end] \
        if value is not None else ''


def line_and_character(text: str, start: int) -> Tuple[str, str]:
    """
    @param text  A column's value, or a decoded text.
    @param start Where a match starts in it.
    @return The line the match starts on and its character in that line,
            both counted from 1.
    """
    line = 1
    line_start = 0
    for line_break in LINE_BREAK.finditer(text, 0, start):
        line += 1
        line_start = line_break.end()
    return str(line), str(start - line_start + 1)


def position(record: 'DatabaseScanReportRecord') -> Tuple[str, str]:
    """
    @param record One match of a reported row.
    @return The line and character where the matched stored text starts in
            the column's value, or two empty values for a rule stopped on
            the value, which matched nothing.
    """
    if record.match.stopped is not None:
        return '', ''
    return line_and_character(
            column_text(record.result.row, record.match.column) or '',
            record.match.start
        )


def decoded_position(record: 'DatabaseScanReportRecord') -> Tuple[str, str]:
    """
    @param record One match of a reported row.
    @return The line and character where the match starts in its decoded
            text, or two empty values for a match not found by decoding
            base64.
    """
    if record.match.decoded_text is None:
        return '', ''
    return line_and_character(
            record.match.decoded_text, record.match.decoded_start
        )


def description(match: DatabaseRuleMatch) -> str:
    """
    @param match One match of a reported row.
    @return Its rule's description, saying so when the rule's time on the
            value ran out.
    """
    text = match.rule.description or ''
    if match.stopped is not None:
        text += f'{": " if text else ""}matching stopped after ' \
            f'{match.stopped} s of CPU time'
    return text


def merge_spans(spans: List[List[int]]) -> List[List[int]]:
    """
    @param spans [start, end] of each match in one text.
    @return The same spans in order, overlapping ones joined into one.
    """
    merged: List[List[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


class DatabaseScanReportColumn(ReportColumnEnum):
    SEVERITY = 'severity', lambda record: record.match.severity
    RULE_ID = 'rule_id', lambda record: record.match.rule.identifier
    RULE_DESCRIPTION = 'rule_description', \
        lambda record: description(record.match)
    DECODING = 'decoding', lambda record: record.match.decoding or ''
    TABLE = 'table', lambda record: record.result.table
    COLUMN = 'column', lambda record: record.match.column
    KEY = 'key', lambda record: describe_key(record.result)
    LINE = 'line', lambda record: position(record)[0]
    CHARACTER = 'character', lambda record: position(record)[1]
    TEXT = 'text', matched_text
    DECODED_LINE = 'decoded_line', lambda record: decoded_position(record)[0]
    DECODED_CHARACTER = 'decoded_character', \
        lambda record: decoded_position(record)[1]
    DECODED_TEXT = 'decoded_text', \
        lambda record: record.match.decoded_text or ''
    VALUE = 'value', lambda record: column_text(
            record.result.row, record.match.column
        ) or ''


class HumanReadableWriter(BaseHumanReadableWriter):

    # The color of the "Failure:" and "Warning:" labels.
    LABEL_COLORS = {'failure': Color.RED, 'warning': Color.YELLOW}

    # Characters that would move the cursor or change colors when printed:
    # every control character but the tab.
    CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f]')

    def _marker(self, text: str, color: Color) -> str:
        """
        @param text  Text that starts a part of a finding, such as its column
                     line's "->".
        @param color The color of the finding, which the text switches back
                     to.
        @return The text in white on magenta, set apart as a matched text is
                in white on red.
        """
        if not self.colored:
            return text
        return f'{ESC}[1;37;45m{text}{ESC}[49m' + self._escape(color)

    def _label(self, severity: str, color: Color) -> str:
        """
        @param severity A rule's severity, 'failure' or 'warning'.
        @param color    The color of the text around the label, which the
                        label switches back to.
        @return The severity as a label, such as "Failure:", in its color.
        """
        return self._escape(self.LABEL_COLORS.get(severity, color)) \
            + f'{severity.capitalize()}:' + self._escape(color)

    def _printable(self, text: str) -> str:
        """@return The text with each control character written as \\xNN."""
        return self.CONTROL.sub(
                lambda match: f'\\x{ord(match.group()):02x}', text
            )

    def _rule_lines(self, result: DatabaseScanResult, color: Color) -> str:
        """
        @param result The finding.
        @param color  The color the finding is printed in.
        @return One line for each rule that matches in the row, with how
                many times it matches and the decoding that found the
                matches.
        """
        counts: Dict[tuple, int] = {}
        matches = {}
        for match in result.matches:
            key = (match.rule.identifier, match.decoding, match.stopped)
            counts[key] = counts.get(key, 0) + 1
            matches[key] = match
        lines = []
        for key, count in counts.items():
            match = matches[key]
            rule = match.rule
            lines.append(
                    f'{self._label(match.severity, color)} '
                    + (f'{count}\u00d7 ' if count > 1 else '')
                    + f'{rule.description} (rule {rule.identifier})'
                    + (f' decoded from {match.decoding}'
                       if match.decoding else '')
                    + (f': matching stopped after {match.stopped} s of CPU '
                       'time' if match.stopped is not None else '')
                    + '\n'
                )
        return ''.join(lines)

    def _value(self, value: str, spans: List[List[int]], color: Color) -> str:
        """
        @param value The column's value.
        @param spans Where the matches are in the value, merged so that none
                     overlap, in order.
        @param color The color the finding is printed in.
        @return Every line of the value, indented, with control characters
                escaped and the matches in white on red.
        """
        highlight = f'{ESC}[1;37;41m' if self.colored else ''
        background = f'{ESC}[49m' if self.colored else ''
        output = []
        line_start = 0
        breaks = [(match.start(), match.end())
                  for match in LINE_BREAK.finditer(value)]
        # A line break that ends the value is not followed by a line.
        if not breaks or breaks[-1][1] < len(value):
            breaks.append((len(value), len(value)))
        for line_end, next_start in breaks:
            pieces = []
            position = line_start
            for start, end in spans:
                start, end = max(start, line_start), min(end, line_end)
                if start >= end:
                    continue
                pieces.append(self._printable(value[position:start]))
                pieces.append(
                        highlight + self._printable(value[start:end])
                        + background + self._escape(color)
                    )
                position = end
            pieces.append(self._printable(value[position:line_end]))
            output.append('    ' + ''.join(pieces) + '\n')
            line_start = next_start
        return ''.join(output)

    def format_record(self, record) -> str:
        result = record.result
        # Color.YELLOW is the orange the output has always used.
        color = Color.YELLOW if result.severity == 'failure' \
            else Color.WHITE
        output = [self._escape(color) + self._rule_lines(result, color)]
        columns: Dict[str, List[DatabaseRuleMatch]] = {}
        for match in result.matches:
            columns.setdefault(match.column, []).append(match)
        for column, matches in columns.items():
            value = column_text(result.row, column)
            if value is None:
                continue
            key = describe_key(result, self._printable)
            bold = self._escape(color, bold=True)
            plain = self._escape(color)
            arrow = self._marker('->', color)
            output.append(f'{arrow} in {bold}{column}{plain} of '
                          f'{bold}{result.table}{plain}, {key}:\n'
                          + self._value(value, merge_spans(
                              # A base64 match is highlighted in its decoded
                              # text below, not in the base64.
                              [[match.start, match.end] for match in matches
                               if match.decoded_text is None]
                          ), color))
            # Each piece of base64 a rule matched in, decoded, with the
            # matches in it.
            pieces: Dict[Tuple[str, str], List[List[int]]] = {}
            for match in matches:
                if match.decoded_text is not None:
                    pieces.setdefault(
                            (match.decoding, match.decoded_text), []
                        ).append([match.decoded_start, match.decoded_end])
            for (decoding, text), spans in pieces.items():
                label = self._marker(f'decoded from {decoding}', color)
                output.append(f'  {label}:\n'
                              + self._value(text, merge_spans(spans), color))
        # The writer's line break leaves an empty line after each finding,
        # setting it apart from the next.
        return ''.join(output) + self._escape(Color.RESET)


REPORT_FORMAT_HUMAN = ReportFormat(
        'human',
        lambda stream, columns, colored: HumanReadableWriter(
            stream, colored
        ),
        allows_headers=False,
        allows_column_customization=False
    )


class DatabaseScanReportFormat(ReportFormatEnum):
    CSV = REPORT_FORMAT_CSV
    TSV = REPORT_FORMAT_TSV
    NULL_DELIMITED = REPORT_FORMAT_NULL_DELIMITED
    LINE_DELIMITED = REPORT_FORMAT_LINE_DELIMITED
    HUMAN = REPORT_FORMAT_HUMAN


class DatabaseScanReportRecord(ReportRecord):

    def __init__(
                self,
                result: DatabaseScanResult,
                match: Optional[DatabaseRuleMatch] = None
            ):
        """
        @param result The reported row.
        @param match  One of its matches, for the formats that write a line
                      per match; None for the human format, which writes the
                      row whole.
        """
        self.result = result
        self.match = match


class DatabaseScanReport(Report):

    def __init__(
                self,
                format: ReportFormat,
                columns: List[ReportColumn],
                email_addresses: List[str],
                mailer: Optional[Mailer],
                write_headers: bool = False
            ):
        super().__init__(
                format,
                columns,
                email_addresses,
                mailer,
                write_headers
            )
        self.result_count = 0
        # (database, table) of every reported row, by describe_database().
        self.tables: Set[Tuple[str, str]] = set()
        self.database_count = 0

    def add_result(self, result: DatabaseScanResult):
        self.result_count += 1
        self.tables.add((describe_database(result.database), result.table))
        self._write_headers()
        self.rows_written += 1
        record = DatabaseScanReportRecord(result)
        lines = None
        for writer in self.writers:
            if isinstance(writer, RowlessWriter):
                writer.write_record(record)
                continue
            # The other formats write a line for each match.
            if lines is None:
                lines = [
                        self._format_record(
                            DatabaseScanReportRecord(result, match)
                        )
                        for match in result.matches
                    ]
            for line in lines:
                writer.write_row(line)

    def generate_email(
                self,
                recipient: str,
                attachments: Dict[str, str],
                hostname: str
            ) -> ReportEmail:
        plain = (
                'Database Scan Complete\n\n'
                f'Scanned Databases: {self.database_count}\n\n'
                f'Results Found: {self.result_count}\n\n'
            )

        results = {
                'Scanned Databases': self.database_count,
                'Results Found': self.result_count
            }

        table = generate_html_table(results)

        document = generate_report_email_html(
                table,
                'Database Scan Results',
                hostname
            )

        return ReportEmail(
                recipient=recipient,
                subject=f'Database Scan Results for {hostname}',
                plain_content=plain,
                html_content=document.to_html()
            )


class DatabaseScanReportManager(ReportManager):

    def __init__(self, context: CliContext):
        super().__init__(
                formats=DatabaseScanReportFormat,
                columns=DatabaseScanReportColumn,
                context=context,
                read_stdin=context.config.read_stdin,
                input_delimiter=context.config.path_separator,
                binary_input=True
            )

    def _instantiate_report(
                self,
                format: ReportFormat,
                columns: List[ReportColumn],
                email_addresses: List[str],
                mailer: Optional[Mailer],
                write_headers: bool
            ) -> Report:
        return DatabaseScanReport(
                format,
                columns,
                email_addresses,
                mailer,
                write_headers
            )


DATABASE_SCAN_REPORT_CONFIG_OPTIONS = get_config_options(
        DatabaseScanReportFormat,
        DatabaseScanReportColumn,
        default_format='human'
    )

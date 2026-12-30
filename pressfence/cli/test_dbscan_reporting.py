import base64
import csv
import io
import unittest
from types import SimpleNamespace
from typing import List

# pressfence.cli.cli loads the CLI's modules in the order their circular
# imports need: the db-scan report cannot be imported first.
from . import cli  # noqa: F401
from .dbscan.reporting import DatabaseScanReport, DatabaseScanReportColumn, \
    DatabaseScanReportRecord, HumanReadableWriter, DatabaseScanReportFormat
from ..databasescanning.scanner import DatabaseRuleMatch, DatabaseScanResult
from ..intel.database_rules import DatabaseRule
from ..util.terminal import Color, ESC, RESET, escape

FAILURE = DatabaseRule(1, description='Code run by eval()')
WARNING = DatabaseRule(2, description='Inline script', severity='warning')

VALUE = '<script>eval(a)</script> <script>b</script>'


def result(
            *matches: DatabaseRuleMatch,
            value: str = VALUE
        ) -> DatabaseScanResult:
    """
    @param matches Every match in the row, the first being the one it is
                   reported under.
    @param value   The option's value.
    @return An option holding the value, reported with the matches.
    """
    first = matches[0]
    return DatabaseScanResult(
            rule=first.rule,
            table='wp_options',
            row={'option_id': 1532, 'option_name': 'widget_custom',
                 'option_value': value},
            match=(first.column, first.start, first.end),
            matches=list(matches),
            key='1532',
            key_columns=['option_id']
        )


def human(scan_result: DatabaseScanResult, colored: bool = True) -> str:
    """
    @param scan_result The finding.
    @param colored     Whether the report is written with color codes.
    @return The finding as the human-readable report prints it.
    """
    stream = io.StringIO()
    HumanReadableWriter(stream, colored).write_record(
            DatabaseScanReportRecord(scan_result)
        )
    return stream.getvalue()


def label(severity: str, color: Color) -> str:
    """
    @param severity 'Failure' or 'Warning'.
    @param color    The color of the finding the label is in.
    @return The label as the report colors it: "Failure:" red, "Warning:"
            yellow, then back to the finding's color.
    """
    label_color = Color.RED if severity == 'Failure' else Color.YELLOW
    return escape(label_color) + f'{severity}:' + escape(color)


def bold(text: str, color: Color) -> str:
    """@return The text in bold, then back to the finding's color."""
    return escape(color, bold=True) + text + escape(color)


def highlighted(text: str) -> str:
    """@return The text as the report highlights it, white on red."""
    return f'{ESC}[1;37;41m{text}{ESC}[49m'


class TestHumanReadableReport(unittest.TestCase):

    def test_rules_counted(self):
        """
        Each rule matching in the row is one line, with how many times it
        matches, and every matched text is highlighted in the value.
        """
        output = human(result(
                DatabaseRuleMatch(FAILURE, 'option_value', 8, 13),
                DatabaseRuleMatch(WARNING, 'option_value', 0, 7),
                DatabaseRuleMatch(WARNING, 'option_value', 25, 32)
            ))
        self.assertTrue(output.split('\n')[0].endswith(
                label('Failure', Color.YELLOW) + ' Code run by eval() (rule 1)'
            ))
        self.assertIn('\n' + label('Warning', Color.YELLOW)
                      + ' 2\u00d7 Inline script (rule 2)\n', output)
        self.assertIn(f'\n{ESC}[1;37;45m->{ESC}[49m' + escape(Color.YELLOW)
                      + ' in ' + bold('option_value', Color.YELLOW) + ' of '
                      + bold('wp_options', Color.YELLOW)
                      + ', option_id = 1532:\n', output)
        self.assertEqual(output.count(highlighted('<script')), 2)
        self.assertIn(highlighted('eval('), output)

    def test_overlapping_matches_highlighted_once(self):
        """Matches over the same text are highlighted as one piece."""
        output = human(result(
                DatabaseRuleMatch(FAILURE, 'option_value', 8, 13),
                DatabaseRuleMatch(WARNING, 'option_value', 8, 12)
            ))
        value = next(line for line in output.split('\n')
                     if line.startswith('    '))
        self.assertIn(highlighted('eval('), value)
        self.assertEqual(value.count('eval'), 1)

    def test_whole_value_printed(self):
        """
        Every line of the matched column's value is printed, indented, with
        control characters escaped; the row's other columns are not.
        """
        value = 'one\n<script>x</script>\r\ntwo\x1b[2J three\r\n'
        output = human(result(
                DatabaseRuleMatch(WARNING, 'option_value', 4, 12),
                value=value
            ))
        self.assertTrue(output.endswith(
                ':\n    one\n    ' + highlighted('<script>')
                + escape(Color.WHITE) + 'x</script>\n    two\\x1b[2J three\n'
                + RESET + '\n'
            ), repr(output))
        self.assertNotIn('in option_name', output)

    def test_without_colors(self):
        """
        A report written without colors holds no color codes, and the same
        text as with them.
        """
        output = human(result(
                DatabaseRuleMatch(FAILURE, 'option_value', 8, 13),
                DatabaseRuleMatch(WARNING, 'option_value', 0, 7)
            ), colored=False)
        self.assertEqual(output,
                         'Failure: Code run by eval() (rule 1)\n'
                         'Warning: Inline script (rule 2)\n'
                         '-> in option_value of wp_options, '
                         'option_id = 1532:\n'
                         '    ' + VALUE + '\n\n')

    def test_row_without_key(self):
        """
        A row identified by a checksum is shown by the values of the columns
        that help find it, or by the checksum when there are none.
        """
        scan_result = result(DatabaseRuleMatch(WARNING, 'option_value', 0, 7))
        scan_result.key = 'sha1:0123'
        scan_result.key_columns = []
        scan_result.name_columns = ['option_id']
        self.assertIn(', option_id = 1532:\n', human(scan_result))
        scan_result.name_columns = []
        self.assertIn(', checksum sha1:0123:\n', human(scan_result))

    def test_describing_columns(self):
        """
        The columns that tell what the row holds follow its key, with
        control characters in their values escaped.
        """
        scan_result = result(DatabaseRuleMatch(WARNING, 'option_value', 0, 7))
        scan_result.row['option_name'] = 'widget\x1b[2J_custom'
        scan_result.name_columns = ['option_id', 'option_name']
        self.assertIn(', option_id = 1532, '
                      'option_name = widget\\x1b[2J_custom:\n',
                      human(scan_result, colored=False))

    def test_decoded_match_named(self):
        """
        A match found in decoded text says which decoding found it, and the
        stored text it came from is highlighted.
        """
        output = human(result(
                DatabaseRuleMatch(FAILURE, 'option_value', 8, 13),
                DatabaseRuleMatch(WARNING, 'option_value', 25, 32,
                                  decoding='JSON escapes')
            ))
        self.assertIn('\n' + label('Warning', Color.YELLOW)
                      + ' Inline script (rule 2) decoded from JSON escapes\n',
                      output)
        self.assertEqual(output.count(highlighted('<script')), 1)

    def test_decoded_base64_printed(self):
        """
        A match found by decoding base64 is followed by the decoded text,
        with the match highlighted there and not in the base64.
        """
        stored = base64.b64encode(b'Hi <script>').decode()
        scan_result = result(
                DatabaseRuleMatch(WARNING, 'option_value', 2, 2 + len(stored),
                                  decoding='base64',
                                  decoded=('Hi <script>', 3, 10)),
                value='x ' + stored
            )
        self.assertTrue(human(scan_result, colored=False).endswith(
                '\n    x ' + stored + '\n  decoded from base64:\n'
                '    Hi <script>\n\n'
            ))
        self.assertIn('\n    x ' + stored + '\n  '
                      + f'{ESC}[1;37;45mdecoded from base64{ESC}[49m'
                      + escape(Color.WHITE) + ':\n    Hi '
                      + highlighted('<script'), human(scan_result))

    def test_stopped_rule_named_as_warning(self):
        """
        A rule whose time on the value ran out is a warning line saying so,
        whatever the rule's own severity, and highlights nothing; the row is
        colored as its heading match's severity, here the stop's.
        """
        stopped = DatabaseRuleMatch(FAILURE, 'option_value', 0, 0,
                                    stopped=0.5)
        scan_result = result(stopped)
        scan_result.severity = stopped.severity
        output = human(scan_result)
        self.assertTrue(output.startswith(
                escape(Color.WHITE) + label('Warning', Color.WHITE)
                + ' Code run by eval() (rule 1): matching stopped after 0.5 s'
                ' of CPU time\n'
            ))
        self.assertNotIn(f'{ESC}[1;37;41m', output)


def csv_lines(scan_result: DatabaseScanResult) -> List[List[str]]:
    """
    @param scan_result The finding.
    @return The lines the CSV format writes for it, with every column.
    """
    scan_result.database = SimpleNamespace(
            server=SimpleNamespace(host='localhost', port=3306), name='wp'
        )
    stream = io.StringIO()
    report = DatabaseScanReport(DatabaseScanReportFormat.CSV,
                                list(DatabaseScanReportColumn), [], None)
    report.add_target(stream)
    report.add_result(scan_result)
    return list(csv.reader(io.StringIO(stream.getvalue())))


class TestColumns(unittest.TestCase):

    def test_line_per_match(self):
        """
        The CSV format writes a line for each match, with the rule, where it
        matched, the matched text and the column's whole value; the same
        text matched in two places makes two lines that differ in line or
        character.
        """
        self.assertEqual(csv_lines(result(
                DatabaseRuleMatch(FAILURE, 'option_value', 8, 13),
                DatabaseRuleMatch(WARNING, 'option_value', 0, 7),
                DatabaseRuleMatch(WARNING, 'option_value', 25, 32)
            )), [
                ['failure', '1', 'Code run by eval()', '', 'wp_options',
                 'option_value', 'option_id = 1532', '1', '9', 'eval(', '', '',
                 '', VALUE],
                ['warning', '2', 'Inline script', '', 'wp_options',
                 'option_value', 'option_id = 1532', '1', '1', '<script', '',
                 '', '', VALUE],
                ['warning', '2', 'Inline script', '', 'wp_options',
                 'option_value', 'option_id = 1532', '1', '26', '<script', '',
                 '', '', VALUE]
            ])

    def test_stopped_rule_line(self):
        """
        A rule whose time on the value ran out is a warning line whose
        description says so, without a position or matched text.
        """
        self.assertEqual(csv_lines(result(
                DatabaseRuleMatch(FAILURE, 'option_value', 0, 0, stopped=0.5)
            )), [
                ['warning', '1', 'Code run by eval(): matching stopped after '
                 '0.5 s of CPU time', '', 'wp_options', 'option_value',
                 'option_id = 1532', '', '', '', '', '', '', VALUE]
            ])

    def test_position_counts_lines(self):
        """
        The line counts lines, whichever line break ends them, and the
        character counts the characters in the match's line.
        """
        lines = csv_lines(result(
                DatabaseRuleMatch(WARNING, 'option_value', 10, 17),
                value='a\r\nb\nc\rdd <script>'
            ))
        self.assertEqual([line[7:9] for line in lines], [['4', '4']])

    def test_decoded_text(self):
        """
        A match found by decoding base64 names the decoding and gives the
        decoded text beside the stored text.
        """
        stored = base64.b64encode(b'Hi\n <script>').decode()
        lines = csv_lines(result(
                DatabaseRuleMatch(WARNING, 'option_value', 2, 2 + len(stored),
                                  decoding='base64',
                                  decoded=('Hi\n <script>', 4, 11)),
                value='x ' + stored
            ))
        self.assertEqual([line[3] for line in lines], ['base64'])
        self.assertEqual([line[7:13] for line in lines],
                         [['1', '3', stored, '2', '2', 'Hi\n <script>']])

    def test_key(self):
        """
        The key names the row as the human format does: by the columns that
        find it, or by its checksum.
        """
        scan_result = result(DatabaseRuleMatch(WARNING, 'option_value', 0, 7))
        scan_result.name_columns = ['option_id', 'option_name']
        self.assertEqual(csv_lines(scan_result)[0][6],
                         'option_id = 1532, option_name = widget_custom')
        scan_result.key = 'sha1:0123'
        scan_result.name_columns = []
        self.assertEqual(csv_lines(scan_result)[0][6], 'checksum sha1:0123')


class TestTableCount(unittest.TestCase):

    def test_tables_counted_once(self):
        """
        The report counts each table its results come from once, and a
        table of the same name in another database separately.
        """
        report = DatabaseScanReport(
                DatabaseScanReportFormat.HUMAN, [], [], None
            )
        report.add_target(io.StringIO())
        match = DatabaseRuleMatch(WARNING, 'option_value', 0, 7)
        for table, database in (('wp_options', 'one'), ('wp_options', 'one'),
                                ('wp_posts', 'one'), ('wp_options', 'two')):
            scan_result = result(match)
            scan_result.table = table
            scan_result.database = SimpleNamespace(
                    server=SimpleNamespace(host='localhost', port=3306),
                    name=database
                )
            report.add_result(scan_result)
        self.assertEqual(report.result_count, 4)
        self.assertEqual(len(report.tables), 3)

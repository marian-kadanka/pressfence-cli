import json
import uuid
from typing import List, Optional, Dict

from pressfence.databasescanning.scanner import DatabaseScanResult
from pressfence.util.terminal import Color, escape, ESC, RESET
from pressfence.util.json import safe_json_encode
from ..reporting import ReportManager, ReportColumnEnum, ReportFormatEnum, \
    ReportRecord, Report, ReportFormat, ReportColumn, ReportEmail, \
    BaseHumanReadableWriter, \
    get_config_options, generate_html_table, generate_report_email_html, \
    REPORT_FORMAT_CSV, REPORT_FORMAT_TSV, REPORT_FORMAT_NULL_DELIMITED, \
    REPORT_FORMAT_LINE_DELIMITED
from ..context import CliContext
from ..email import Mailer


def describe_row(row: Dict) -> str:
    """
    @param row A reported row, by lowercased column name.
    @return What the row is, such as 'post 53500: Cookies ENG' or
            'option ShortPixel-notices'.
    """
    if 'option_name' in row:
        return f"option {row['option_name']}"
    if 'post_title' in row:
        return f"post {row['id']}: {row['post_title']}"
    if 'post_id' in row:
        return f"post {row['post_id']} meta {row['meta_key']}"
    if 'user_id' in row:
        return f"user {row['user_id']} meta {row['meta_key']}"
    if 'term_taxonomy_id' in row:
        return f"{row['taxonomy']} term {row['term_id']} description"
    if 'term_id' in row:
        return f"term {row['term_id']} meta {row['meta_key']}"
    if 'comment_id' in row:
        return f"comment {row['comment_id']}"
    return ''


class DatabaseScanReportColumn(ReportColumnEnum):
    SEVERITY = 'severity', lambda record: record.result.rule.severity
    TABLE = 'table', lambda record: record.result.table
    RULE_ID = 'rule_id', lambda record: record.result.rule.identifier
    RULE_DESCRIPTION = 'rule_description', \
        lambda record: record.result.rule.description
    RECORD = 'record', lambda record: describe_row(record.result.row)
    ROW = 'row', lambda record: safe_json_encode(record.result.row)


class HumanReadableWriter(BaseHumanReadableWriter):

    def format_record(self, record) -> str:
        result = record.result
        # Color.YELLOW is the orange the output has always used.
        color = Color.YELLOW if result.rule.severity == 'failure' \
            else Color.WHITE
        row = safe_json_encode(result.row)
        if result.match is not None:
            column, start, end = result.match
            value = result.row.get(column)
            if isinstance(value, str):
                # The row is encoded with a marker in place of the matched
                # column, which is then put back with the match in white on
                # red, each piece escaped as JSON escapes it.
                marker = uuid.uuid4().hex
                row = safe_json_encode({**result.row, column: marker})
                row = row.replace(json.dumps(marker), (
                        '"' + json.dumps(value[:start])[1:-1]
                        + f'{ESC}[1;37;41m'
                        + json.dumps(value[start:end])[1:-1]
                        + f'{ESC}[49m' + escape(color)
                        + json.dumps(value[end:])[1:-1] + '"'
                    ), 1)
        return (
                escape(color)
                + 'Suspicious database record found in table '
                f'"{result.table}" matching rule '
                f'"{result.rule.severity.capitalize()}: '
                f'{result.rule.description}"'
                ': ' + row + RESET
                # An empty line after each finding sets it apart from the next.
                + '\n'
            )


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

    def __init__(self, result: DatabaseScanResult):
        self.result = result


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
        self.database_count = 0

    def add_result(self, result: DatabaseScanResult):
        self.result_count += 1
        self.write_record(
                DatabaseScanReportRecord(result)
            )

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

import io
import unittest
from types import SimpleNamespace

# pressfence.cli.cli loads the CLI's modules in the order their circular
# imports need: the reports cannot be imported first.
from . import cli  # noqa: F401
from .reporting import ReportManager
from .vulnscan.reporting import HumanReadableWriter, VulnScanReportRecord
from ..intel.vulnerabilities import ScannableSoftware, SoftwareType, \
    Vulnerability
from ..util.terminal import ESC


class Stream(io.StringIO):
    """A stream that is a terminal or not, as the test needs."""

    def __init__(self, terminal: bool):
        """
        @param terminal Whether isatty() says the stream is a terminal.
        """
        super().__init__()
        self.terminal = terminal

    def isatty(self) -> bool:
        return self.terminal


class Report:
    """Records the targets a report manager adds to a report."""

    def __init__(self):
        self.targets = []

    def add_target(self, stream, filename=None, colored=False) -> None:
        """
        @param stream   Where the report is written.
        @param filename The file's name, or None for standard output.
        @param colored  Whether the report is written with color codes.
        """
        self.targets.append((stream, colored))


def targets(stdout: Stream, color) -> list:
    """
    @param stdout The standard output the report is written to.
    @param color  The --color option: True, False for --no-color, or None
                  when it is not given.
    @return Each stream the report is written to, standard output and then
            the --output-path file, with whether it is written with colors.
    """
    manager = ReportManager.__new__(ReportManager)
    manager.config = SimpleNamespace(color=color,
                                     output_path='/report.txt')
    manager.io_manager = SimpleNamespace(should_write_stdout=lambda: True)
    manager._get_stdout_target = lambda: stdout
    report = Report()
    output_file = Stream(terminal=False)
    manager._add_targets(report, output_file)
    return report.targets


class TestTargetColors(unittest.TestCase):

    def test_terminal_colored_file_not(self):
        """
        Standard output that is a terminal is written with colors, the
        --output-path file without.
        """
        stdout = Stream(terminal=True)
        result = targets(stdout, None)
        self.assertEqual(result[0], (stdout, True))
        self.assertFalse(result[1][1])

    def test_redirected_output_not_colored(self):
        """Standard output redirected to a file is written without colors."""
        self.assertFalse(targets(Stream(terminal=False), None)[0][1])

    def test_no_color(self):
        """--no-color writes a terminal without colors too."""
        self.assertFalse(targets(Stream(terminal=True), False)[0][1])


class TestVulnScanColors(unittest.TestCase):

    def human(self, colored: bool) -> str:
        """
        @param colored Whether the report is written with color codes.
        @return A vulnerability as the human-readable report prints it.
        """
        stream = io.StringIO()
        HumanReadableWriter(stream, colored).write_record(
                VulnScanReportRecord(
                    ScannableSoftware(SoftwareType.PLUGIN, 'akismet',
                                      b'1.0', None),
                    Vulnerability('id', 'XSS in Akismet', references=[
                        'https://www.wordfence.com/threat-intel/x'
                    ])
                )
            )
        return stream.getvalue()

    def test_colored(self):
        """The report is written with color codes when colored."""
        self.assertIn(ESC, self.human(True))

    def test_without_colors(self):
        """Written without colors, the report holds no color codes."""
        self.assertEqual(
                self.human(False),
                'Found vulnerability XSS in Akismet in akismet(1.0)\n'
                'Details: https://www.wordfence.com/threat-intel/x'
                '?source=cli-scan\n'
            )

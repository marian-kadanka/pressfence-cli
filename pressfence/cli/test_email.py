import os
import unittest
from types import SimpleNamespace
from unittest import mock

# pressfence.cli.cli loads the CLI's modules in the order their circular
# imports need: email.py cannot be imported first.
from . import cli  # noqa: F401
from . import email
from .email import EmailException, initialize_sender
from .reporting import generate_report_email_html
from ..util.html import Tag


def smtp_config(password=None, password_env=None) -> SimpleNamespace:
    """
    @param password     The --smtp-password value, or None when not given.
    @param password_env The --smtp-password-env value, or None when not given.
    @return The settings initialize_sender() reads, for an SMTPS server.
    """
    return SimpleNamespace(
            smtp_host='smtp.example.com',
            smtp_port=465,
            smtp_tls_mode='smtps',
            smtp_user='user@example.com',
            smtp_password=password,
            smtp_password_env=password_env
        )


class TestSmtpPassword(unittest.TestCase):

    def setUp(self) -> None:
        patcher = mock.patch.object(email.smtplib, 'SMTP_SSL')
        self.smtp = patcher.start()
        self.addCleanup(patcher.stop)

    def logged_in_with(self) -> str:
        """@return The password the SMTP connection logged in with."""
        self.smtp.return_value.login.assert_called_once()
        return self.smtp.return_value.login.call_args.args[1]

    def test_password_from_environment(self):
        """The password is read from the variable --smtp-password-env names."""
        with mock.patch.dict(os.environ, {'TEST_SMTP_PASSWORD': 'secret'}):
            initialize_sender(smtp_config(password_env='TEST_SMTP_PASSWORD'))
        self.assertEqual(self.logged_in_with(), 'secret')

    def test_password_option_comes_first(self):
        """--smtp-password is used when both options are given."""
        with mock.patch.dict(os.environ, {'TEST_SMTP_PASSWORD': 'secret'}):
            initialize_sender(smtp_config(
                    password='given',
                    password_env='TEST_SMTP_PASSWORD'
                ))
        self.assertEqual(self.logged_in_with(), 'given')

    def test_unset_or_empty_variable_is_an_error(self):
        """
        An unset or empty variable stops sending with an error naming the
        variable, before connecting.
        """
        for environment in ({}, {'TEST_SMTP_PASSWORD': ''}):
            with self.subTest(environment=environment), \
                    mock.patch.dict(os.environ, environment, clear=True):
                with self.assertRaisesRegex(
                            EmailException,
                            'TEST_SMTP_PASSWORD'
                        ):
                    initialize_sender(
                            smtp_config(password_env='TEST_SMTP_PASSWORD')
                        )
        self.smtp.assert_not_called()


class TestReportEmail(unittest.TestCase):

    def test_names_pressfence(self):
        """The report email's heading names Pressfence CLI, not Wordfence."""
        html = generate_report_email_html(
                Tag('p'), 'Vulnerability Scan Results', 'host'
            ).to_html()
        self.assertIn('Press</span>fence', html)
        self.assertNotIn('wordfence', html.lower())

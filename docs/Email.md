# Email

Pressfence CLI can be configured to send a summary of scan results (the vulnerability scan and the database scan) to an email address. The email will only send when the scan actually finds something, for instance a WordPress plugin has a vulnerability, or a database row matches a malware rule. An email will also not be sent in the event a scan fails. We recommend reviewing scan findings regularly.

## Configuration

The following command line arguments can be supplied to either the vulnerability scan or the database scan to tell CLI how to send email. If using SMTP, we recommend storing the configuration in the INI rather than supplying credentials as command line parameters.

- `-E`, `--email`: Email address(es) to which to send reports.
	* `--email-from`: The From address to use when sending emails. If not specified, the current username and hostname will be used.
	* `--smtp-host`: The host name of the SMTP server to use for sending email.
	* `--smtp-port`: The port of the SMTP server to use for sending email.
	* `--smtp-tls-mode`: The SSL/TLS mode to use when communicating with the SMTP server. none disables TLS entirely. smtps requires TLS for all communication while starttls will negotiate TLS if supported using the STARTTLS SMTP command. Options: `none`, `smtps`, `starttls` (default: `starttls`)
	* `--smtp-user`: The username for authenticating with the SMTP server.
	* `--smtp-password`: The password for authentication with the SMTP server. This should generally be specified in an INI file as including passwords as command line arguments can expose them to other users on the same system.
	* `--smtp-password-env`: The name of an environment variable holding the password for authentication with the SMTP server, used when `--smtp-password` is not given; for example a password Docker or systemd passes in, as below. An unset or empty variable stops the email with an error naming it.
	* `--sendmail-path`: The path to the sendmail executable. This will be used to send email if SMTP is not configured. (default: `sendmail`)

If you do not have access to an external SMTP server, `sendmail` can be used as a local relay. We recommend going through the process of authenticating your server as an email sender using SPF, DKIM, and DMARC to prevent emails from CLI from being flagged as spam.

## Passing the SMTP password in an environment variable

Where the password already reaches the scan in an environment variable, name the variable with `--smtp-password-env` instead of writing the password into the INI file: Docker sets it with `-e` or `--env-file`, systemd with `Environment=` or `EnvironmentFile=` in the service. For example, with `SMTP_PASSWORD=…` in `smtp.env`:

	docker run --env-file smtp.env -v /var/www:/var/www pressfence-cli:latest vuln-scan --api-key <your API key> --email you@example.com --smtp-host smtp.example.com --smtp-user you@example.com --smtp-password-env SMTP_PASSWORD /var/www/wordpress

## Attaching Output Files

Using the `--output-path` option in conjunction with `--email` will cause the output file to be added as an attachment to the emailed report.

## Further reading

- [Email Authentication](https://en.wikipedia.org/wiki/Email_authentication)
- [SPF](https://en.wikipedia.org/wiki/Sender_Policy_Framework)
- [DKIM](https://en.wikipedia.org/wiki/DomainKeys_Identified_Mail)
- [DMARC](https://en.wikipedia.org/wiki/DMARC)

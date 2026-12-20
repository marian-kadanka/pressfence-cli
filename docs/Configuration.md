# Configuration

Configuration can be set through command line arguments, or globally in the `pressfence-cli.ini` file (by default `~/.config/pressfence/pressfence-cli.ini`), for example `api_key = …` in its `[DEFAULT]` section.

## Global Command Line Arguments

These arguments apply to all subcommands.

**General Options:**

- `-c`, `--configuration`: Path to a configuration INI file to use. (default: `~/.config/pressfence/pressfence-cli.ini`)
- `--api-key`: Wordfence Intelligence API key, which `vuln-scan` needs to download the vulnerability feed. Keys are created under Account > Integrations on wordfence.com. The key is not checked with a request of its own, because the API allows each key very few requests.
- `--version`: Display the version of Pressfence CLI.
- `-h`, `--help`: Display help information.

**Output Control:**

- `--color`: Enable ANSI escape sequences in output.

**Email:**

- `-E`, `--email`: Email address(es) to which to send reports.
	* `--email-from`: The From address to use when sending emails. If not specified, the current username and hostname will be used.
	* `--smtp-host`: The host name of the SMTP server to use for sending email.
	* `--smtp-port`: The port of the SMTP server to use for sending email.
	* `--smtp-tls-mode`: The SSL/TLS mode to use when communicating with the SMTP server. none disables TLS entirely. smtps requires TLS for all communication while starttls will negotiate TLS if supported using the STARTTLS SMTP command. Options: `none`, `smtps`, `starttls` (default: `starttls`)
	* `--smtp-user`: The username for authenticating with the SMTP server.
	* `--smtp-password`: The password for authentication with the SMTP server. This should generally be specified in an INI file as including passwords as command line arguments can expose them to other users on the same system.
	* `--smtp-password-env`: The name of an environment variable holding the password for authentication with the SMTP server, used when `--smtp-password` is not given; for example a password Docker or systemd passes in, as [Email](Email.md#passing-the-smtp-password-in-an-environment-variable) shows. An unset or empty variable stops the email with an error naming it.
	* `--sendmail-path`: The path to the sendmail executable. This will be used to send email if SMTP is not configured. (default: `sendmail`)

**Logging:**

- `-v`, `--verbose`: Enable verbose logging. If not specified, verbose logging will be enabled automatically if stdout is a TTY. (use `--no-verbose` to disable)
- `-d`, `--debug`: Enable debug logging. (use `--no-debug` to disable)
- `-q`, `--quiet`: Suppress all output other than scan results. (use `--no-quiet` to disable)
	* `--prefix-log-levels`: Prefix log messages with their respective levels. This is enabled by default when colored output is not enabled.
- `-L`, `--log-level`: Only log messages at or above the specified level. Options: `DEBUG`, `VERBOSE`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`

**Caching:**

- `--cache-directory`: A path to use for cache files. (default: `~/.cache/pressfence`)
- `--cache`: Enable caching. Caching is enabled by default. (use `--no-cache` to disable)
- `--purge-cache`: Purge any existing values from the cache.

## pressfence-cli.ini

By default, the configuration file will reside at `~/.config/pressfence/pressfence-cli.ini`. This INI file is best suited for global configuration options for Pressfence CLI. The API key is the item typically configured here.

### Global INI Options

```ini
[DEFAULT]
api_key = <your Wordfence Intelligence API key>
verbose = [on|off]
debug = [on|off]
quiet = [on|off]
email = <recipient email address for reports>
email_from = <sender email address for reports>
smtp_host = <hostname of SMTP server for mailing reports>
smtp_port = <port for SMTP server for mailing reports>
smtp_tls_mode = [none|smtps|starttls]
smtp_user = <username>
smtp_password = [on|off]
smtp_password_env = <name of an environment variable holding the SMTP password>
sendmail_path = <path to sendmail executable, used when SMTP is not configured>
cache_directory = <path to a directory to use for caching>
cache = [on|off]
```

### Subcommand INI Options

See documentation for each [subcommand](Subcommands.md) for its respective INI options. Most command line options can also be set in the INI file. Generally, only settings that should be applied every time CLI is invoked should be stored in the config file. For example, don't store options specific to one site being scanned in the global config file. Global options may also be overwritten for each subcommand section.

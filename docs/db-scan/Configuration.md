# Database Scan Configuration

Database scanning can be configured using either command line arguments, the [INI file](../Configuration.md#pressfence-cliini), or a combination of both.

## Command Line Arguments

- `-H`, `--host`: Database hostname. Defaults to `localhost`.
- `-P`, `--port`: Database port. Defaults to `3306`.
- `-u`, `--user`: Database user. Defaults to `root`.
- `--password`: Provide the database password via the command line. This is insecure and should be avoided in favor of prompting or environment variables.
- `-p`, `--prompt-for-password`: Prompt for the database password on invocation.
- `--password-env`: Environment variable containing the database password. Defaults to `WFCLI_DB_PASSWORD`.
- `-x`, `--prefix`: WordPress database prefix. Defaults to `wp_`.
- `-D`, `--database-name`: Name of the database to scan.
- `-C`, `--collation`: Collation to use when connecting to MySQL. Defaults to `utf8mb4_unicode_ci`.
- `--read-stdin`: Force reading database configuration paths from stdin. When stdin is not a terminal, the command automatically reads paths without specifying this flag.
- `-s`, `--path-separator`: Separator used when reading paths from stdin. Defaults to the null byte (`AA==` in base64 form).
- `--require-database`: Error if no databases are provided. This is automatically enforced when running interactively.
- `-S`, `--locate-sites`: Scan one or more filesystem paths for `wp-config.php` files and extract database credentials automatically. The credentials are read by a PHP parser that never runs the file: a statement it cannot read or evaluate, such as a call to a function other than `define()`, is skipped, and the statements after it are still read. A database setting computed by code, for example read from the environment as the official Docker image's `wp-config.php` does, therefore cannot be determined, and the site is skipped with a warning naming it; give its credentials with `-u`, `-D`, `-x` and `--password-env` instead, as in the [examples](Examples.md#scanning-a-site-with-credentials-read-by-wp-cli).
- `--allow-nested`: Permit nested WordPress installations when locating sites. Enabled by default.
- `--allow-io-errors`: Continue locating sites when IO errors occur. Enabled by default.
- `-w`, `--workers`: Number of processes matching rows against the rules at the same time, each on its own CPU core. Defaults to 1.
- `--include-revisions`: Also scan post revisions and their postmeta. By default only autosaves are scanned among revisions, because WordPress renders no other revision on a page; Wordfence CLI's `db-scan` scanned every post. (use `--no-include-revisions` to disable)
- `--include-log-tables`: Also scan the log tables of the plugins that `db-scan` skips by default, listed in [Log tables that are not scanned](README.md#log-tables-that-are-not-scanned). A log table gets new rows with every request it records, so a baseline accepts its findings only until the next ones are logged. (use `--no-include-log-tables` to disable)

- `-e`, `--exclude-rules`: Rule IDs to ignore when scanning, such as `ishacked-inline-script`. Accepts comma-delimited lists and repeated flags.
- `-i`, `--include-rules`: Rule IDs to include when scanning, such as `ishacked-inline-script`. Accepts comma-delimited lists and repeated flags.
- `--baseline`: Leave out the rows all of whose rule matches are accepted in the baseline file (see `--baseline-path`), so that only rows with a new match are reported and emailed. This is the default behavior; `--no-baseline` reports every row.
- `--baseline-path`: The baseline file: a CSV file of accepted rule matches, one per row, identified by the database's server, port and name, the table, the row's key (its primary key, else the table's first unique key, else its auto-increment column, else a checksum of the whole row) and the rule ID and version. (default: `~/.config/pressfence/db-scan-baseline.csv`)
- `--update-baseline`: Accept every rule match of this scan: the rows with a match not yet in the baseline file are reported, all their matches are added to it, and no email is sent. Rows already in the file are kept.
- `--output`: Write results to stdout (default when `--output-path` is not set).
- `--output-path`: Destination file for scan results.
- `--output-columns`: Comma-delimited list of columns to include in the output. Every format but `human` writes one line per match: each place a rule matches in a reported row, apart from rules the baseline accepts in it. Available columns: `severity`, `rule_id`, `rule_description`, `decoding` (the decodings that found the match, such as `base64`, or empty for a match in the stored text), `table`, `column`, `key` (the columns and values that find the row, as the human output prints them, such as `option_id = 1532, option_name = widget_custom`), `line` and `character` (where the matched stored text starts in the value: its line and its character in that line, both counted from 1), `text` (the stored text the rule matched), `decoded_line` and `decoded_character` (for a match found by decoding base64, where the match starts in the decoded text), `decoded_text` (for a match found by decoding base64, the decoded text of that stored text), `value` (the column's whole value as stored). Column customization is supported for `csv`, `tsv`, `null-delimited`, and `line-delimited` formats.
- `-m`, `--output-format`: Output format for results. Supported values: `human` (default), `csv`, `tsv`, `null-delimited`, `line-delimited`.
- `--output-headers`: Include column headers in formats that support them (`csv`, `tsv`, `null-delimited`, `line-delimited`).

# INI Options

```ini
[DB_SCAN]
# The name of an environment variable containing the database password to use
password_env = <variable>
# Read paths from stdin
read_stdin = [on|off]
# Separator string when reading paths from stdin, defaults to null byte
path_separator = <separator>
# Controls whether or not output is written to stdout
output = [on|off]
output_path = <path to which to write results>
# Comma-delimited list of columns to include in output (`severity`, `rule_id`, `rule_description`, `decoding`, `table`, `column`, `key`, `line`, `character`, `text`, `decoded_line`, `decoded_character`, `decoded_text`, `value`)
output_columns = <columns>
output_format = [human|csv|tsv|null-delimited|line-delimited]
# Whether to include headers in output
output_headers = [on|off]
allow_nested = [on|off]
allow_io_errors = [on|off]
# Comma-delimited list of rule IDs
exclude_rules = <rules>
include_rules = <rules>
# Leave out the rows all of whose rule matches are accepted in the baseline file
baseline = [on|off]
baseline_path = <path to the baseline file>
```

# JSON Configuration

When `--locate-sites` is not used, each trailing argument should be a JSON file containing a list of database configurations in the following shape:

	[
	  {
	    "name": "wordpress",
	    "user": "wordpress",
	    "password": "example",
	    "host": "db.example.com",
	    "port": 3306,
	    "collation": "utf8mb4_unicode_ci",
	    "prefix": "wp_"
	  }
	]

Entries may omit `port`, `collation`, or `prefix`; defaults are applied automatically.

When databases are discovered through `--locate-sites` or provided via JSON files, connection details from those sources override the command-line defaults for each database.


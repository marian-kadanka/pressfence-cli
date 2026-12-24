# Pressfence CLI: a Wordfence CLI alternative that needs no license

Pressfence CLI is a fork of [Wordfence CLI](https://github.com/wordfence/wordfence-cli) for one job: checking WordPress sites from the command line, for example from a cron job, for two things:

- plugins, themes and WordPress core with known vulnerabilities (`vuln-scan`), checked against the [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) vulnerability feed;
- malicious code stored in the sites' databases (`db-scan`), checked against rules built from free malware pattern collections.

Wordfence ended Wordfence CLI's Free licenses on 14 October 2026 and issues no new licenses. Once its license has expired, the original CLI cannot run any scan: it validates the license with Wordfence's license server, and downloads the vulnerability feed, the malware signatures and the database rules through it. This fork needs no license, so it can take the place of Wordfence CLI wherever the Wordfence CLI license has expired.

## What this fork changes

- **`vuln-scan` uses a Wordfence Intelligence API key** instead of a license: `--api-key` on the command line or `api_key = …` in the configuration file. Keys are created under Account > Integrations on wordfence.com. The API allows each key very few requests, so the fork sends none to check the key: the feed is downloaded once and kept in the cache for a day.
- **No license is checked or needed** by any command, and the end-of-life warning and the license prompt are gone.
- **`db-scan` is a rewrite of our own.** Only the command-line side is the original's: how databases and their credentials are found, and the report formats. What it looks for, how it looks and what it reports are new:
  - Its rules are built by [`scripts/build-db-scan-rules.py`](https://github.com/marian-kadanka/pressfence-cli/blob/main/scripts/build-db-scan-rules.py) from free pattern collections, listed with their licenses in [`NOTICE.md`](https://github.com/marian-kadanka/pressfence-cli/blob/main/pressfence/databasescanning/rules/NOTICE.md), plus patterns written for this fork from published analyses of real database injections. The built rules are committed in [`default-rules.json`](https://github.com/marian-kadanka/pressfence-cli/blob/main/pressfence/databasescanning/rules/default-rules.json).
  - Rows are read from MySQL and matched in Python, in as many processes as `--workers` sets, so no value is too long to check.
  - It reads every text column of every table in the database, plugins' tables included, apart from the log tables of some plugins, which record what visitors send; [the documentation](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/db-scan/README.md#log-tables-that-are-not-scanned) lists them and explains why; `--include-log-tables` scans them too.
  - It skips post revisions other than autosaves unless `--include-revisions` is given.
  - Each finding has a severity, failure or warning, and the report names the row by its table and primary key (`wp_options 1532`); the full output highlights the matched text.
- **Commands removed:** `malware-scan`, `remediate`, `configure` and `terms`; see below.

See the [db-scan documentation](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/db-scan/README.md) for how it works and its options.

## Installation

Each release on the [Releases page](https://github.com/marian-kadanka/pressfence-cli/releases) carries a Debian package, an RPM package for Enterprise Linux 9, a standalone executable for 64-bit x86 Linux and a Python wheel. On Debian or Ubuntu, for example:

	wget https://github.com/marian-kadanka/pressfence-cli/releases/latest/download/pressfence.deb
	sudo apt install ./pressfence.deb
	pressfence version

With [pipx](https://pipx.pypa.io/), it installs from [PyPI](https://pypi.org/project/pressfence/), on any system with Python 3.8 or later:

	pipx install pressfence

With pip, it installs into the current Python environment, for example a virtual environment:

	pip install pressfence

[Installation](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/Installation.md) covers every package, installing a particular release with pipx, and installing from a checkout of this repository. `pip install wordfence` and the packages of Wordfence CLI install the original Wordfence CLI, not this fork.

### Requirements

- Python >= 3.8
- Python packages:
	- `packaging` >= 21.0
	- `requests` >= 2.3
	- `pymysql` >= 0.9.3

## Usage

You can run `pressfence help` for a full list of options that can be passed to Pressfence CLI. Read more about the [configuration options](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/Configuration.md) that can be passed to Pressfence CLI.

#### Scanning a WordPress installation for vulnerabilities

Scanning the `/var/www/wordpress` directory for vulnerabilities:

	pressfence vuln-scan --api-key <your API key> /var/www/wordpress

A [full list of examples for the vulnerability scan](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/vuln-scan/Examples.md) is included in our documentation.

#### Reporting only new vulnerabilities

Accept every vulnerability found now, so that later scans report and email only vulnerabilities that are new:

	pressfence vuln-scan --api-key <your API key> --update-baseline /var/www

The accepted findings are added to the baseline file `~/.config/pressfence/vuln-scan-baseline.csv`, one row per site, plugin, theme or core and vulnerability, and every later `vuln-scan` leaves them out. An accepted finding stays accepted after the software is updated. To report a finding again, delete its row from the file; to see every finding in one scan, add `--no-baseline`. The [vulnerability scan options](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/vuln-scan/Configuration.md) cover `--baseline-path` for using another file.

#### Scanning a WordPress database for malicious code

Scanning the database of the site at `/var/www/wordpress`, with its credentials read from its `wp-config.php`, in 8 processes, listing one line per match:

	pressfence db-scan -S -w 8 -m csv --output-columns severity,rule_description,table,column,key /var/www/wordpress

When a site's `wp-config.php` computes its database settings, for example from environment variables, the [examples](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/db-scan/Examples.md#scanning-a-site-with-credentials-read-by-wp-cli) show how to read them with WP-CLI instead.

> [!WARNING]
> Unlike Wordfence CLI's `db-scan`, which scans every post, Pressfence CLI's `db-scan` skips post revisions and their postmeta by default, except autosaves. Malicious code stored only in a revision is not reported. To scan every post, revisions included, add `--include-revisions`:
>
> ```
> pressfence db-scan -S /var/www/wordpress --include-revisions
> ```

#### Reporting only new database findings

Accept every rule match found now, so that later scans report and email only rows with a new match:

	pressfence db-scan -S --update-baseline /var/www

The accepted matches are added to the baseline file `~/.config/pressfence/db-scan-baseline.csv`, one line per database, table, row and rule, and every later `db-scan` leaves out a row whose every match is accepted. A database is named by its server, port and name, such as `localhost:3306/wordpress`, and a row by its table and primary key. When a rule not accepted in a row starts to match it, the row is reported again under that rule, with every match in it listed and the accepted ones marked. The matched text is not part of an accepted match, so a rule stays accepted in a row when the row is edited. To report a match again, delete its line from the file; to see every finding in one scan, add `--no-baseline`. The [database scan options](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/db-scan/Configuration.md) cover `--baseline-path` for using another file.

More [examples for the database scan](https://github.com/marian-kadanka/pressfence-cli/blob/main/docs/db-scan/Examples.md) are included in our documentation.

## Removed commands

Pressfence CLI has no `malware-scan`, `remediate`, `configure` and `terms` commands:

- `malware-scan` scanned files with Wordfence's malware signatures, which come from the license server. Other free tools do its job: [AMWScan (PHP Antimalware Scanner)](https://github.com/marcocesarato/PHP-Antimalware-Scanner) scans PHP files for malicious code. [Linux Malware Detect](https://github.com/rfxn/linux-malware-detect), [ClamAV](https://github.com/Cisco-Talos/clamav) and [YARA](https://github.com/VirusTotal/yara), with the web shell rules from [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base), scan files of any kind, PHP included.
- `remediate` restored files from originals served by the license server. WP-CLI does the same: `wp core verify-checksums` and `wp plugin verify-checksums` find the files that differ from the originals. `wp core download --version=<version> --skip-content --force`, `wp plugin install <slug> --version=<version> --force` and `wp theme install <slug> --version=<version> --force` restore them. Like `remediate`, this works only for WordPress core and for plugins and themes hosted on wordpress.org.
- `configure` only wrote the API key and the cache directory into the configuration file, and the original then required a configuration before any scan would run. Every command now runs without one: give `--api-key` to `vuln-scan`, or write `api_key = …` into `~/.config/pressfence/pressfence-cli.ini` yourself.
- `terms` printed the Wordfence CLI License Terms and Conditions, downloaded from the license server, and the `--accept-terms` option accepted them when the license server reported that they had changed. They are the terms of Wordfence's license for Wordfence CLI, and Pressfence CLI never contacts the license server, so the command and the option are gone. The terms are still published at https://www.wordfence.com/wordfence-cli-license-terms-and-conditions/.

## Documentation

The full documentation for Pressfence CLI can be found [here](https://github.com/marian-kadanka/pressfence-cli/tree/main/docs) which includes installation instructions, configuration options, detailed examples, and frequently asked questions.

## License

Pressfence CLI, like Wordfence CLI, is open source, licensed under GPLv3. The license can be found [here](https://github.com/marian-kadanka/pressfence-cli/blob/main/LICENSE).


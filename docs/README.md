# Pressfence CLI Documentation

Pressfence CLI, a fork of Wordfence CLI, is a command-line scanner, written in Python, for WordPress vulnerabilities and for malware stored in WordPress databases. It needs no Wordfence CLI license; the [README](../README.md) explains what the fork changes and why.

## Contents

- [Installation](Installation.md)
	- [Installation with `pip`](Installation.md#installation-with-pip)
	- [Install the Debian package](Installation.md#install-the-debian-package)
	- [Install the RPM package](Installation.md#install-the-rpm-package)
	- [Binaries](Installation.md#binaries)
	- [Docker](Installation.md#docker)
	- [Manual Installation](Installation.md#manual-installation)
- [Updating](Updating.md)
- [Configuration](Configuration.md)
- [Configuring your server to send email](Email.md)
- **Vulnerability Scanning**
	- [Subcommand Configuration](vuln-scan/Configuration.md)
	- [Examples](vuln-scan/Examples.md)
		- [Scanning a single WordPress installation for vulnerabilities](vuln-scan/Examples.md#scanning-a-single-wordpress-installation-for-vulnerabilities)
		- [Writing vulnerability scan results to a CSV](vuln-scan/Examples.md#writing-vulnerability-scan-results-to-a-csv)
		- [Reporting only new vulnerabilities](vuln-scan/Examples.md#reporting-only-new-vulnerabilities)
		- [Running the vulnerability scan in a cron](vuln-scan/Examples.md#running-the-vulnerability-scan-in-a-cron)
- **Database Scanning**
	- [Subcommand Configuration](db-scan/Configuration.md)
	- [How db-scan works](db-scan/README.md#how-db-scan-works)
	- [Examples](db-scan/Examples.md)
		- [Scanning a single WordPress database](db-scan/Examples.md#scanning-a-single-wordpress-database)
		- [Scanning a site with credentials read by WP-CLI](db-scan/Examples.md#scanning-a-site-with-credentials-read-by-wp-cli)
		- [Automatically locating WordPress installations](db-scan/Examples.md#automatically-locating-wordpress-installations)
		- [Scanning databases listed in a JSON file](db-scan/Examples.md#scanning-databases-listed-in-a-json-file)
		- [Listing findings one per line](db-scan/Examples.md#listing-findings-one-per-line)
		- [Writing database scan results to a CSV](db-scan/Examples.md#writing-database-scan-results-to-a-csv)
		- [Scanning revisions too](db-scan/Examples.md#scanning-revisions-too)
- [Autocomplete of CLI's subcommands and parameters](Autocomplete.md)
- [Frequently Asked Questions](FAQs.md)

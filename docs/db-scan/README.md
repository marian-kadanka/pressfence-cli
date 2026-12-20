## Database Scanning Contents

Documentation for the `pressfence db-scan` subcommand

- [How db-scan works](#how-db-scan-works)
- [Subcommand Configuration](Configuration.md)
- [Examples](Examples.md)
	- [Scanning a single WordPress database](Examples.md#scanning-a-single-wordpress-database)
	- [Scanning a site with credentials read by WP-CLI](Examples.md#scanning-a-site-with-credentials-read-by-wp-cli)
	- [Automatically locating WordPress installations](Examples.md#automatically-locating-wordpress-installations)
	- [Scanning databases listed in a JSON file](Examples.md#scanning-databases-listed-in-a-json-file)
	- [Listing findings one per line](Examples.md#listing-findings-one-per-line)
	- [Writing database scan results to a CSV](Examples.md#writing-database-scan-results-to-a-csv)
	- [Scanning revisions too](Examples.md#scanning-revisions-too)

## How db-scan works

In this fork `db-scan` is a rewrite of our own; only finding the databases and their credentials, and the report formats, are the original Wordfence CLI's.

> [!WARNING]
> Unlike Wordfence CLI's `db-scan`, which scans every post, Pressfence CLI's `db-scan` skips post revisions and their postmeta by default, except autosaves. Malicious code stored only in a revision is not reported. To scan every post, revisions included, add `--include-revisions`:
>
> ```
> pressfence db-scan -S /var/www/wordpress --include-revisions
> ```

**Rules.** `db-scan` scans with the rules in [`pressfence/databasescanning/rules/default-rules.json`](../../pressfence/databasescanning/rules/default-rules.json), built by [`scripts/build-db-scan-rules.py`](../../scripts/build-db-scan-rules.py) from free malware pattern collections, listed with their licenses in [`NOTICE.md`](../../pressfence/databasescanning/rules/NOTICE.md), and from patterns written for this fork. Each rule keeps its pattern in its original form, a regular expression or a hex signature, and has a severity: `failure` for code that is malicious wherever it is found, `warning` for code worth a look, such as a script loaded from a domain that is not a known provider. A row matching several rules is reported under the first one in ID order, and failures have the lower IDs. `--include-rules` and `--exclude-rules` select rules by ID.

**What is read.** Post content, titles and excerpts; postmeta; options; comments; usermeta; termmeta; and category, tag and other term descriptions. On a multisite network every site's tables are scanned, such as `wp_2_posts` for the second site. Post revisions and their postmeta are skipped, because WordPress prints no revision on a page, except autosaves, which a post's preview shows; `--include-revisions` scans them all.

**How it is matched.** Rows are read from MySQL in batches and matched with Python's regular expressions, so no value is too long to check. `--workers` sets how many processes match at the same time, each on its own CPU core.

**What is reported.** Each finding has the table, the rule's ID, severity and description, the row itself, and a `record` column naming the row, such as `post 53500: Cookies ENG` or `option ShortPixel-notices`. The full output (`human`) prints failures in orange and warnings in white, highlights the matched text in white on red, and leaves an empty line after each finding.

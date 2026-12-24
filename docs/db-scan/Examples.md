# Examples

## Scanning a single WordPress database

Scan a WordPress database using explicit connection settings and prompt for the password at runtime.

	pressfence db-scan -H db.example.com -P 3306 -u wordpress -D wordpress --prompt-for-password

## Scanning a site with credentials read by WP-CLI

Read the database name, user, password and table prefix of the site at `/var/www/wordpress` with WP-CLI, and scan its database in 8 processes.

	site=/var/www/wordpress; WF_DB_PASSWORD="$(wp --path=$site config get DB_PASSWORD)" pressfence db-scan -w 8 -u "$(wp --path=$site config get DB_USER)" -D "$(wp --path=$site config get DB_NAME)" -x "$(wp --path=$site db prefix)" --password-env WF_DB_PASSWORD

## Automatically locating WordPress installations

Search the supplied directories for `wp-config.php`, extract the database credentials, and scan each discovered site.

	pressfence db-scan -S /var/www/wordpress /srv/wordpress

## Scanning databases listed in a JSON file

Provide a JSON file that lists one or more database configurations. Each entry must include `name`, `user`, `password`, and `host`, with optional `port`, `collation`, and `prefix` values. Multiple JSON files can be supplied.

	pressfence db-scan /etc/pressfence/databases.json

## Listing matches one per line

Print each match's severity, rule, table, column and row, without the stored value.

	pressfence db-scan -S /var/www/wordpress -m csv --output-columns severity,rule_description,table,column,key

## Writing database scan results to a CSV

Output scan results to a CSV file with headers and explicitly selected columns.

	pressfence db-scan -S /var/www/wordpress --output-format csv --output-columns severity,rule_id,table,column,key,text,decoded_text --output-headers --output-path /home/username/db-scan-results.csv

## Scanning revisions too

Scan every post revision and its postmeta, for example after an incident; by default only autosaves are scanned among revisions.

	pressfence db-scan -S /var/www/wordpress --include-revisions

## Reporting only new findings

Accept every rule match found in the databases of the sites under `/var/www` now, so that later scans report and email only rows with a new match. The accepted matches are added to `~/.config/pressfence/db-scan-baseline.csv`, which every later scan reads:

	pressfence db-scan -S --update-baseline /var/www

A rule stays accepted in a row when the row is edited. A rule not accepted in a row brings the row back, with every match in it listed. To report a match again, delete its line from the file; to see every finding once, add `--no-baseline`.

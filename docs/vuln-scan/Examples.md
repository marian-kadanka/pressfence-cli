# Examples

## Scanning a single WordPress installation for vulnerabilities

A basic example of scanning the `/var/www/wordpress` directory for vulnerabilities. 

	pressfence vuln-scan /var/www/wordpress

## Writing vulnerability scan results to a CSV

A basic example of scanning the `/var/www/wordpress` directory for vulnerabilities and writing the results to `/home/username/pressfence-cli-vuln-scan.csv`. 

	pressfence vuln-scan --output-format csv --output-path /home/username/pressfence-cli-vuln-scan.csv /var/www/wordpress

## Reporting only new vulnerabilities

Accept every vulnerability found in the sites under `/var/www` now, so that later scans report and email only vulnerabilities found since. The accepted findings are added to `~/.config/pressfence/vuln-scan-baseline.csv`, which every later scan reads:

	pressfence vuln-scan --update-baseline /var/www

A finding stays accepted after the plugin, theme or WordPress core it was found in is updated. To report a finding again, delete its row from the file; to see every finding once, add `--no-baseline`.

## Running the vulnerability scan in a cron

Run Pressfence CLI in a cron job daily to scan `/var/www/wordpress` and write the results to `/home/username/pressfence-cli-vuln-scan.csv` as the `username` user. This would be similar to how a scheduled scan works within the Wordfence plugin.

	0 0 * * *  username /usr/bin/flock -w 0 /tmp/pressfence-cli-vuln-scan.lock /usr/local/bin/pressfence vuln-scan --output-format csv --output-path /home/username/pressfence-cli-vuln-scan.csv /var/www/wordpress 2>&1 /var/log/pressfence/vuln-scan.log; /usr/bin/rm /tmp/pressfence-cli-vuln-scan.lock

The cronjob uses a lock file at `/tmp/pressfence-cli-vuln-scan.lock` to prevent duplicate vulnerability scans from running at the same time. Any output and errors are logged to `/var/log/pressfence/vuln-scan.log`. Please update the paths from this example based on the system this is intended to run on.


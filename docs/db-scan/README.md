## Database Scanning Contents

Documentation for the `pressfence db-scan` subcommand

- [How db-scan works](#how-db-scan-works)
	- [Reviewing the hosts db-scan trusts](Trusted-hosts.md)
- [Subcommand Configuration](Configuration.md)
- [Examples](Examples.md)
	- [Scanning a single WordPress database](Examples.md#scanning-a-single-wordpress-database)
	- [Scanning a site with credentials read by WP-CLI](Examples.md#scanning-a-site-with-credentials-read-by-wp-cli)
	- [Automatically locating WordPress installations](Examples.md#automatically-locating-wordpress-installations)
	- [Scanning databases listed in a JSON file](Examples.md#scanning-databases-listed-in-a-json-file)
	- [Listing matches one per line](Examples.md#listing-matches-one-per-line)
	- [Writing database scan results to a CSV](Examples.md#writing-database-scan-results-to-a-csv)
	- [Scanning revisions too](Examples.md#scanning-revisions-too)
	- [Reporting only new findings](Examples.md#reporting-only-new-findings)
- [Log tables that are not scanned](#log-tables-that-are-not-scanned)
	- [Reviewing the log tables db-scan skips](Skipped-log-tables.md)
- [Encoded markup that is decoded](#encoded-markup-that-is-decoded)
	- [Reviewing encoded markup db-scan decodes](Decoded-places.md)

## How db-scan works

In this fork `db-scan` is a rewrite of our own; only finding the databases and their credentials, and the report formats, are the original Wordfence CLI's.

> [!WARNING]
> Unlike Wordfence CLI's `db-scan`, which scans every post, Pressfence CLI's `db-scan` skips post revisions and their postmeta by default, except autosaves. Malicious code stored only in a revision is not reported. To scan every post, revisions included, add `--include-revisions`:
>
> ```
> pressfence db-scan -S /var/www/wordpress --include-revisions
> ```

**Rules.** `db-scan` scans with the rules in [`pressfence/databasescanning/rules/default-rules.json`](../../pressfence/databasescanning/rules/default-rules.json), built by [`scripts/build-db-scan-rules.py`](../../scripts/build-db-scan-rules.py) from free malware pattern collections, listed with their licenses in [`NOTICE.md`](../../pressfence/databasescanning/rules/NOTICE.md), and from patterns written for this fork. Each rule has a readable ID made of its source and the source's own name for it, such as `ishacked-inline-script` or `scanforge-shell-c99`, and a version; it keeps its pattern in its original form, a regular expression or a hex signature, and has a severity: `failure` for code that is malicious wherever it is found, `warning` for code worth a look, such as a script loaded from a domain that is not a trusted provider. Every rule applies to every text column of every table; a rule that also tests an option's name applies to the rows of any table with an `option_name` column. Each rule is also either specific, finding a particular technique or a known piece of malware, or general, finding code or text legitimate content also holds, such as any inline script. A row matching several rules is reported under the first one the baseline does not accept, failures before warnings, specific rules before general ones, then by ID; every place each rule matches in the row is listed with it. The collections overlap, so the build leaves out a rule when another rule, at least as severe, matches every text built from it; such a row is reported under the remaining rule. `--include-rules` and `--exclude-rules` select rules by ID.

**Trusted hosts.** A script loaded from a domain, by a `<script src>` tag, by `import()` or by code that creates a script element, is reported unless the domain is the scanned site's own or on a short list of trusted hosts: the embed hosts IsHacked trusts for scripts, such as `platform.twitter.com` and `player.vimeo.com`, and a few analytics and consent hosts, `cdn.cookielaw.org`, `static.hotjar.com`, `script.hotjar.com`, `www.clarity.ms` and `plausible.io`. A host is trusted only when no account can make it run code of its own, show a page at an address it names, or show input fields whose look it designs, unless only a plan sold under a contract allows it. Several well-known hosts fail that test and are left out on purpose. `www.googletagmanager.com`, `www.google-analytics.com` and `ssl.google-analytics.com` all serve Google Tag Manager containers, which hold whatever JavaScript the container's owner puts into them, and anyone can create a container; `consent.cookiebot.com` and `consentcdn.cookiebot.com` serve banner templates whose HTML and JavaScript the account owner writes; a report on `lookerstudio.google.com` or `datastudio.google.com` can show a page of any address; on `fast.wistia.net` a video's "Call to action" can be HTML its owner writes, with forms and iframes of any address. A script from any of them is therefore reported. Iframes are judged the same way: an iframe is reported unless it loads from the site itself, from the embed hosts IsHacked trusts for iframes, such as `www.youtube.com` and `player.vimeo.com`, or from the hosts of a few more embed players: Amazon Music on each of its twelve country sites, such as `music.amazon.com` and `music.amazon.co.uk`, `embed.music.apple.com`, the Kindle previews WordPress embeds from Amazon (`read.amazon.com`, `read.amazon.co.uk`, `read.amazon.com.au` and `read.amazon.in`), and Mixcloud's `www.mixcloud.com` and `player-widget.mixcloud.com`, whose pages other than its player refuse to be shown in another site's frame. The two Looker Studio hosts and `fast.wistia.net` are left out of the iframe list too, for the same reasons, and so are `www.tiktok.com`, whose sign-in form shows inside another site's frame, its embed script staying trusted, and `www.google.com` and `maps.google.com`, whose redirect notice for any address shows inside another site's frame; their maps are trusted by address, `www.google.com/maps/embed`, `www.google.com/maps/d` and `maps.google.com/maps`. The lists are kept in [`scripts/build-db-scan-rules.py`](../../scripts/build-db-scan-rules.py) as `ANALYTICS_CONSENT_HOSTS`, `EMBED_PLAYER_HOSTS`, `UNTRUSTED_HOSTS`, `UNTRUSTED_FRAME_HOSTS` and `TRUSTED_FRAME_PATHS`; [Reviewing the hosts db-scan trusts](Trusted-hosts.md) gives the criteria a host has to meet and the procedure for checking and adding one.

**What is read.** Every table of the database, whatever its prefix, and every text column in it: the `char`, `varchar`, text, `json`, `enum` and `set` columns, and the binary and blob columns read as UTF-8. That covers WordPress's own tables, the tables of plugins, and the tables of any other installation in the same database. A database several of the scanned sites share is scanned once. Two kinds of rows are skipped:

- Post revisions and their postmeta, because WordPress prints no revision on a page, except autosaves, which a post's preview shows; `--include-revisions` scans them all. A table counts as a posts table when it has WordPress's `ID`, `post_type` and `post_name` columns.
- The log tables of some plugins, listed in [Log tables that are not scanned](#log-tables-that-are-not-scanned); `--include-log-tables` scans them too.

**How it is matched.** Rows are read from MySQL in batches and matched with Python's regular expressions, so no value is too long to check. `--workers` sets how many processes match at the same time, each on its own CPU core. Most rules cannot match unless a fixed piece of text is present, such as `eval` or `<script`; a rule's regular expression runs only on values that contain one of its fixed texts, compared the way Python's regular expressions compare characters when a rule ignores case.

**Encoded markup.** Some plugins store markup encoded and print it decoded, so `db-scan` also matches the rules against decoded copies of a value in the cases explained in [Encoded markup that is decoded](#encoded-markup-that-is-decoded).

**What is reported.** A finding is a row some rule matches in; the matches of rules the baseline accepts in the row are left out. The CSV, TSV and other column outputs write one line per match, with its rule, the decoding that found it if it was found in decoded text, the table, the column, the row's key as the full output prints it, the line and character where the match starts in the value, the matched stored text, for a match found by decoding base64 where the match starts in the decoded text and the decoded text, and the column's whole value; [Configuration](Configuration.md) lists the columns. The full output (`human`) prints, for each finding, one line per rule that matches in the row, with how many times it matches, then for each column a rule matched in, a line starting with `->` in white on magenta that names the column, the table and the row's key with its columns, such as `option_id = 1532`, or for a row named by a checksum the values of its columns that are not text, such as numbers and dates, followed by those of the columns `option_name`, `post_id`, `user_id`, `term_id`, `comment_id`, `blog_id`, `site_id`, `meta_key`, `post_type`, `post_status`, `comment_post_ID` and `user_login` the table has, in any table, such as `umeta_id = 22121, user_id = 5, meta_key = session_tokens`, and the column's whole value as stored, with control characters written as `\xNN` and every matched text highlighted in white on red, apart from matches found by decoding base64, then under "decoded from base64:", its words in white on magenta like the `->`, the decoded text of each base64 string a rule matched in, with the matches highlighted in it; failures are printed in orange and warnings in white, each with its "Failure:" label in red or its "Warning:" label in yellow, and an empty line follows each finding. Colors are written only to a terminal: output redirected to a file or a pipe, the `--output-path` file and output under `--no-color` hold the same text without them, so matched text is not marked there.

**Baseline.** `--update-baseline` accepts every match of every reported row, and later scans leave out a row whose every match is accepted, so that they report and email only rows with a new match. The accepted matches are kept in `~/.config/pressfence/db-scan-baseline.csv` (`--baseline-path` names another file), one line per database, table, row and rule, with the rule's version, severity and description. A rule keeps its ID when it is adjusted; its version is raised only when a change should bring the rows it was accepted in back into the report, and a line with an older version accepts nothing. A baseline file from a db-scan whose rule IDs were numbers accepts nothing either; `--update-baseline` moves it aside, adding `.old` to its name, and starts a new one. A database is named by its server, port and name, such as `localhost:3306/wordpress`, and a row by its key: the values of its primary key, else of the table's first unique key, else of its auto-increment column; a row of a table with none of them is named by a checksum of all its columns, which changes when any of them does, so such a row is reported again after an edit. The matched text is not part of an accepted match, so a rule stays accepted in a row when the row is edited; a rule not accepted in the row brings the row back, under that rule, with the matches of the rules not accepted in it only. To report a match again, delete its line from the file; `--no-baseline` reports every row.

## Log tables that are not scanned

Some plugins write what visitors send into tables of their own: the addresses visitors request, the pages they come from, their browsers' user agents, the usernames they try, what they type into a search box, the emails the site sends. A security plugin records the attacks it blocks. Scanned, such a table reports a finding for every attack the site receives, and a new row of it is reported again however many earlier rows the baseline accepts, so scheduled scans would keep emailing about attacks that failed. The rows themselves are a record of what someone sent, not code the site runs: they are dangerous only if the plugin prints them unescaped on one of its screens.

`db-scan` therefore skips the log tables of the plugins below, and only of those. A plugin is listed only when both of the following hold:

- The [Wordfence Intelligence vulnerability feed](https://www.wordfence.com/threat-intel/vulnerabilities/) records no unauthenticated stored cross-site scripting in it published since 1 January 2020: no case of an anonymous visitor's input being stored and later printed unescaped. Records published before 2020 are not counted. Plugins with such a record, among them WP Statistics, Slimstat, Post SMTP, CleanTalk, WP Activity Log, Check & Log Email, FluentSMTP, All-In-One Security, Activity Log, Relevanssi, Independent Analytics, Rank Math, WPForms, Jetpack, WP Fastest Cache, WP-Optimize and Fluent Forms, are not listed, and their tables are scanned.
- A review of the version named below found every place that reads the table printing its values escaped, or not printing them at all, and none running, including or unserializing them. 404 to 301 is not listed for this reason: its versions up to 2.3.0 logged the Referer header unchanged, version 4 copies those rows into its new log table when the old logs are migrated, and its Logs screen makes the referrer a link, so a `javascript:` referrer logged then runs when the link is clicked.

The plugins were chosen from the most installed plugins on wordpress.org whose purpose is logging visitor activity (security, redirects and 404s, statistics, activity logs, searches and sent email) and from the 100 most installed plugins on wordpress.org.

| Plugin | Version reviewed | Tables skipped |
|---|---|---|
| Wordfence | 9.2.1 | `wfHits`, `wfLogins`, `wfAuditEvents`, `wfSecurityEvents` |
| Redirection | 5.10.1 | `redirection_logs`, `redirection_404` |
| Security Optimizer | 1.7.1 | `sgs_log_events` |
| Solid Security | 10.0.10 | `itsec_logs`, `itsec_lockouts`, `itsec_temp` |
| Statify | 2.0.4 | `statify` |
| Simple History | 5.38.0 | `simple_history`, `simple_history_contexts` |
| Stream | 4.5.1 | `stream`, `stream_meta` |
| Burst Statistics | 3.7.7 | `burst_statistics`, `burst_sessions`, `burst_page_urls`, `burst_referrers`, `burst_searches`, `burst_browsers`, `burst_browser_versions`, `burst_platforms`, `burst_devices`, `burst_report_logs`, `burst_gsc_diagnostic_logs` |
| Koko Analytics | 2.6.0 | `koko_analytics_paths`, `koko_analytics_referrer_labels`, `koko_analytics_referrer_urls` |
| CloudSecure WP Security | 1.4.21 | `cloudsecurewp_login_log`, `cloudsecurewp_waf_log`, `cloudsecurewp_server_error` |
| Defender | 6.5.0 | `defender_lockout_log`, `defender_audit_log`, `defender_email_log` |
| Loginizer | 2.1.4 | `loginizer_logs` |
| Email Log | 2.64 | `email_log` |
| SureMail | 2.0.5 | `suremails_email_log` |
| WP Mail SMTP | 4.11.0 | `wpmailsmtp_debug_events`, `wpmailsmtp_emails_queue` |
| Easy WP SMTP | 2.16.0 | `easywpsmtp_debug_events`, `easywpsmtp_emails_queue` |
| FiboSearch | 1.35.0 | `dgwt_wcas_stats` |
| Ajax Search Lite | 4.14.10 | `asp_stat_searches` |
| Redirect Redirection (by Inisev) | 1.4.1 | `irrp_redirection_logs` |
| All in One SEO | 5.0.7 | `aioseo_crawl_cleanup_logs` |

A table is skipped when its name, ignoring case, is one of the database's WordPress table prefixes, optionally followed by a site number and an underscore as on a multisite network, and then a name above: `wp_wfhits` and `wp_2_statify` are skipped, `wp_livestream` is not. A database's prefixes are the names of its tables that end in `options` and have an `option_name` column, without that ending. `--verbose` names every table skipped.

The list is a judgement made at one point in time, and it will change: a plugin is removed from it when a vulnerability of that kind is published for it, and others may be added after the same review, described in [Reviewing the log tables db-scan skips](Skipped-log-tables.md). A site running an old version of a listed plugin is protected only by updating it; `vuln-scan` reports versions with known vulnerabilities.

## Encoded markup that is decoded

`db-scan`'s rules look for markup as it is stored: a rule for scripts matches the text `<script`. Some plugins, however, store markup encoded and turn it back into markup when they print a page. Header Footer Code Manager, for example, saves a snippet `<script src="…">` as `&lt;script src="…"&gt;` and prints it decoded on the pages the snippet is set to appear on. A script hidden there runs on those pages, while the rules see only `&lt;script`, which they do not match. `db-scan` therefore also decodes such values and matches the rules against the decoded text.

HTML entities are not decoded everywhere, because they are also how harmless text is stored. `&lt;script&gt;` is exactly what WordPress stores when a site's tagline reads "Learn <script> tags", and what every article about HTML holds: the page shows the text and nothing runs. Decoding entities everywhere would report all of these. So `db-scan` decodes:

- **JSON escapes, in any value.** A value containing `\u003c` or `\u003e`, the JSON escapes of `<` and `>`, has all its escapes decoded. JSON escaping is a way of storing a text, not of showing it: decoding gives back the value the plugin works with, and `db-scan` already checks such values wherever they are stored without escapes. WordPress stores every block attribute this way, and Elementor prints its HTML widget from the JSON in the `_elementor_data` post meta.
- **Base64, in any value.** Every run of 20 or more base64 characters is decoded, forwards and reversed, as malware stores it with `strrev(base64_encode(…))`, and the result is kept when it is UTF-8 text in which at most one character in ten is neither printable nor a tab or line break. Images, hashes and keys decode to binary data and are passed over. Plugins store markup base64-encoded and print it decoded, such as Elementor in its `[elementor-element … data="…"]` shortcode, which holds a whole widget, and Jetpack in its sitemap posts; malware stores its code base64-encoded to hide it from every rule that reads the stored text. Decoding base64 everywhere also decodes copies of data held elsewhere in the database, such as the copies of a post WPML keeps for a translation job, so a script in a post can be reported in the copy too.
- **WPBakery's raw shortcodes, in any value.** `[vc_raw_html]` and `[vc_raw_js]` hold their code percent-encoded and then base64-encoded. A shortcode runs wherever the text holding it is printed through WordPress's `do_shortcode()`, whatever column it is stored in.
- **HTML entities, only where a plugin prints them decoded:**

| Plugin | Where the value is stored | Decoding |
|---|---|---|
| OptinMonster | `post_content` of `omapi` posts (its campaigns) | HTML entities |
| All-In-One Security | the `aio_wp_security_configs` option (its site lockout and HTTP authentication failure messages) | HTML entities |
| Cookie Notice | the `cookie_notice_options` option (its scripts printed after consent) | HTML entities |
| Header Footer Code Manager | the `snippet` column of its `hfcm_scripts` table | HTML entities |

The list is kept as `DECODED_PLACES` in [`pressfence/databasescanning/decoders.py`](../../pressfence/databasescanning/decoders.py).

A match in decoded text is reported at the stored text it came from, so the matched text and the highlight show what the database holds, and the report names the decoding. A match found by decoding base64 is followed by the decoded text of the base64 string it is in, under "decoded from base64:", with the match highlighted there too:

```
Warning: Inline script (rule ishacked-inline-script) decoded from JSON escapes
-> in meta_value of wp_postmeta, meta_id = 4711, post_id = 12, meta_key = _elementor_data:
    [{"settings":{"html":"\u003cscript\u003efetch(1)\u003c/script\u003e"}}]

Warning: Script loaded from a domain that is not a trusted embed, analytics or consent provider (rule ishacked-untrusted-script) decoded from base64
-> in meta_value of wp_postmeta, meta_id = 4712, post_id = 12, meta_key = cache:
    PHA+TmV3czwvcD4KPHNjcmlwdCBzcmM9Imh0dHBzOi8vZXZpbC5leGFtcGxlL3QuanMiPjwvc2NyaXB0Pg==
  decoded from base64:
    <p>News</p>
    <script src="https://evil.example/t.js"></script>
```

For JSON escapes and HTML entities the highlighted stored text is the escapes or entities themselves. A match found by decoding base64 is not highlighted in the stored base64 but only in the decoded text below it. The CSV and TSV outputs give the decoded text in the `decoded_text` column.

The places for HTML entities were found by reading code, not by sampling databases. In December 2026 we listed every call of a PHP function that decodes HTML entities, URLs, base64, compressed data or JSON in the 100 most installed plugins on wordpress.org, and in Header Footer Code Manager and WPBakery, and traced the calls that read stored data. Most of them decode something that is never printed as a page, such as a site name for an email subject, a price, a URL path, a key or an API response, or they escape or filter the result before printing it. The places above are the ones left: a value read from the database, decoded, and printed as HTML or script as it is. [Reviewing encoded markup db-scan decodes](Decoded-places.md) describes the procedure and the results.

The list is a judgement made at one point in time, and it will change. It covers only the plugins reviewed, and other plugins may store markup entity-encoded as well; markup stored with HTML entities at a place that is not listed is still not matched. A plugin that changes how it stores or prints a value may need to be added or removed. Places are added after the same review.

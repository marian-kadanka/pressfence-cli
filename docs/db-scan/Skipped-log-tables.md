## Reviewing the log tables db-scan skips

This is the procedure for building and re-checking the list of plugin log tables that `db-scan` does not scan: `SKIPPED_LOG_TABLES` in [`pressfence/databasescanning/scanner.py`](../../pressfence/databasescanning/scanner.py), explained to users in [Log tables that are not scanned](README.md#log-tables-that-are-not-scanned). Re-run the check in step 1 whenever a new copy of the vulnerability feed is at hand, and the whole review when the list is to grow or a listed plugin changes its tables.

- [The two rules](#the-two-rules)
- [1. Check the listed plugins against the feed](#1-check-the-listed-plugins-against-the-feed)
- [2. Choose candidates](#2-choose-candidates)
- [3. Find each candidate's tables](#3-find-each-candidates-tables)
- [4. Find out who writes each table](#4-find-out-who-writes-each-table)
- [5. Review every place that reads the table](#5-review-every-place-that-reads-the-table)
- [6. Update the list](#6-update-the-list)
- [Last review](#last-review)

### The two rules

A plugin's log table is skipped only when both hold:

1. The Wordfence Intelligence vulnerability feed records no unauthenticated stored cross-site scripting in the plugin published since 1 January 2020. Records published earlier are not counted. Reflected cross-site scripting, cross-site request forgery that leads to stored scripting, and vulnerabilities that need a logged-in user do not count either.
2. A review of the plugin's current version finds every place that reads the table printing its values escaped, or not printing them at all, and none running, including or unserializing them.

A table qualifies at all only when it is a log that anonymous visitors fill: addresses they request, referrers, user agents, usernames they try, searches, emails a site sends on their behalf. Skipping a table is worth something only because such a log collects the attacks a site receives, which `db-scan` would otherwise report on every scan. A table that holds content the site prints or runs, or a log that only administrators' actions fill, stays scanned: skipping it removes no noise and leaves a place where injected code goes unnoticed.

### 1. Check the listed plugins against the feed

The check reads a copy of the production feed from a file. The feed is fetched with a Wordfence Intelligence API key, and every request counts against that key's rate limit, so download it once and reuse the file. Run this in a terminal, from any directory, with the key in a file of your own; it prints `200` when the file holds the feed:

```bash
curl -sS -o wordfence-feed-production.json -w '%{http_code}\n' -H "Authorization: Bearer $(tr -d '[:space:]' < wordfence-api-key.txt)" https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production
```

Then, from the repository root, check every plugin of `SKIPPED_LOG_TABLES`:

```bash
python3 scripts/check-skipped-log-tables.py wordfence-feed-production.json
```

[`scripts/check-skipped-log-tables.py`](../../scripts/check-skipped-log-tables.py) prints one line per plugin and the records behind any verdict other than `passes`, each with its CVSS vector, description and link:

- `FAILS`: a record's title or description names unauthenticated attackers and stored scripts. Read it to confirm, then take the plugin off the list.
- `CHECK`: a record may be such a vulnerability but its text does not say so, such as WooCommerce's "Unauthenticated HTML Injection" in order forms, or an old record naming no attacker. Read the record, and its CVE entry on NVD where it has one, and decide.

Classify a record by its description, not its title: titles before about 2020 rarely say who the attacker is. Where the CVSS vector and the text disagree, the text decides: FiboSearch's 2022 record carries `PR:N`, no privileges required, beside a title and description that name administrators. `--since YYYY-MM-DD` changes the cutoff date, and `--slug SLUG`, repeated, checks other plugins by their wordpress.org slug instead of the list.

### 2. Choose candidates

Two sources served so far:

- Plugins whose purpose is logging visitor activity: security and firewalls, redirects and 404s, statistics, activity logs, site search, and sent email. Search wordpress.org for each kind and take the most installed.
- The most installed plugins overall, from the wordpress.org API, 50 per page, in the order of its popular list:

```bash
curl -s 'https://api.wordpress.org/plugins/info/1.2/?action=query_plugins&request%5Bbrowse%5D=popular&request%5Bpage%5D=1&request%5Bper_page%5D=50&request%5Bfields%5D%5Bsections%5D=0&request%5Bfields%5D%5Bdescription%5D=0&request%5Bfields%5D%5Bshort_description%5D=0'
```

Run every candidate through step 1 with `--slug` first: a candidate that fails rule 1 needs no further work.

### 3. Find each candidate's tables

Install the candidates on a throwaway WordPress site with a database of its own, and activate them one at a time with WP-CLI, comparing `SHOW TABLES` before and after each. Activation alone misses tables a plugin creates in its upgrade routine on `admin_init`, so run that hook after each activation, with the admin side of WordPress loaded:

```bash
wp plugin activate SLUG --user=admin
wp --exec='define("WP_ADMIN", true);' eval 'set_current_screen("dashboard"); do_action("admin_init"); echo "admin_init done\n";' --user=admin
wp plugin is-active SLUG && echo active
```

Things that went wrong before:

- Without `WP_ADMIN`, `admin_init` crashes in WooCommerce's admin code under WP-CLI (`wc_get_page_screen_id()` is undefined), so no plugin's upgrade routine runs after it.
- In one run, 24 of 46 plugins were left inactive although `wp plugin activate` exited with 0; check `wp plugin is-active` after each one.
- A plugin that redirects to a welcome page ends the `admin_init` run with "Some code is trying to do a URL redirect"; run the hook again until "admin_init done" is printed.
- Run in parallel, some `wp plugin install` commands failed with "Could not copy file" and left the plugin missing; install one at a time.
- Extensions of WooCommerce need WooCommerce active first.

Many plugins create a table only when a feature first needs it, so also search each plugin's code, bundled libraries included (Action Scheduler, the Jetpack Sync package, the Freemius SDK), and resolve every table name built from a variable or constant:

```bash
grep -rniE "create table|dbdelta\(|->create_table|createTable" PLUGIN-DIRECTORY --include=*.php
```

### 4. Find out who writes each table

For every table, find each line that writes it and each entry point that reaches that line:

- AJAX actions open to visitors: `wp_ajax_nopriv_…`.
- REST routes whose `permission_callback` is `__return_true`, or a callback that does not check a capability. Read what such a callback does check: a nonce, a token the server issued, a signed token from the vendor's service.
- Front-end hooks such as `init`, `template_redirect`, a 404 handler, `wp_login_failed` and `comment_post`.

Note what each write cleans: `sanitize_text_field()` strips tags and `%XX` escapes, `esc_url_raw()` drops disallowed schemes such as `javascript:`, while `parse_str()` decodes `%3C` into `<`. That decides how much attack text ends up in the log, and so how much skipping it saves.

### 5. Review every place that reads the table

Find every reader: search the plugin for the table name and for the class that models it, and ask whether anything outside the plugin reads it, such as a dashboard on another site the data is sent to. Code that is not public, such as a paid add-on, cannot be reviewed: a table only a paid add-on writes is not listed. For each reader:

- PHP output: every printed value goes through `esc_html()`, `esc_attr()` or `esc_url()`. Emails: whether they are sent as HTML or plain text. Exports: a CSV sent as an attachment is not rendered.
- JavaScript screens: search the built bundles for HTML sinks, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML` and jQuery's `.html(`. A Vue template's `v-html` compiles to an `innerHTML` property; text rendered through Vue's `toDisplayString()` or as a React child is escaped.
- Links: a stored value used as an `href` or `src` runs as script when it holds a `javascript:` address. WordPress 7.2 ships React 18.3.1 (`wp-includes/js/dist/vendor/react.min.js`), which renders such addresses, and WordPress's `ExternalLink` component passes `href` through unchecked; only a scheme check when the value was written, or when it is read, protects the link.
- Unserializing: read both ends of the data path. Values written with `maybe_serialize()` and read with `maybe_unserialize()` come back as the strings they were, because `maybe_serialize()` serializes again any string that already looks serialized; a column stored as received and then unserialized is object injection.
- Older versions: a migration that copies an earlier version's table into the current one carries values the earlier version stored, without the cleaning the current writer applies. 404 to 301 failed here: version 2.3.0 logged the raw Referer header, and version 4 copies those rows into a screen that makes the referrer a link.
- Running and including: no value from the table reaches `eval()`, `include`, `require`, `call_user_func()` or a template engine.

Before rejecting a plugin for a published vulnerability, diff the release that fixed it against the one before, to see which code the fix changed.

### 6. Update the list

For each table that passes both rules:

- Add it under the plugin's name to `SKIPPED_LOG_TABLES` in [`pressfence/databasescanning/scanner.py`](../../pressfence/databasescanning/scanner.py), and the plugin's wordpress.org slug to `SLUGS` in [`scripts/check-skipped-log-tables.py`](../../scripts/check-skipped-log-tables.py); a test fails while the two lists differ.
- Add a row with the version reviewed to the table in [Log tables that are not scanned](README.md#log-tables-that-are-not-scanned).
- Run the test suite.

Take a plugin off all three when a vulnerability of the kind rule 1 counts is published for it, and update [Last review](#last-review).

### Last review

21 December 2026, over the plugins logging visitor activity chosen in December 2026 and the first 100 of wordpress.org's popular list, with the feed rule's cutoff at 1 January 2020.

| Plugin | Decision |
|---|---|
| The plugins in the table of [Log tables that are not scanned](README.md#log-tables-that-are-not-scanned) | Listed. Loginizer's `loginizer_logs` and All in One SEO's `aioseo_crawl_cleanup_logs` were added in this review. |
| WP Statistics, Slimstat, Post SMTP, CleanTalk, WP Activity Log, Check & Log Email, FluentSMTP, All-In-One Security, Activity Log, Relevanssi, Independent Analytics, Rank Math, WPForms, Jetpack, WP Fastest Cache, WP-Optimize, Fluent Forms | Rule 1: unauthenticated stored cross-site scripting published since 2020. |
| WooCommerce | Rule 1: "Unauthenticated HTML Injection" up to 9.0.2, published 2024, renders anonymous visitors' HTML for administrators. |
| 404 to 301 | Rule 2: referrers logged by version 2.3.0 reach a link on version 4's Logs screen. |
| MainWP Child | Not listed: its activity log is printed by the MainWP Dashboard plugin on another site, and the visitor text reaching it is stripped of tags before it is stored, so skipping it would remove almost no findings. |
| Duplicator, SiteGround AI Studio | Not listed: their logs record only administrators' actions. |
| Really Simple Security | Not listed: its log tables are written only by the paid version. |
| Matomo | Not reviewed: its tables are read by the whole Matomo analytics application the plugin bundles. |

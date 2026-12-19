# Frequently Asked Questions

#### Do I need a license?

No. Licenses for the original Wordfence CLI are no longer available, and Pressfence CLI needs none. `vuln-scan` needs a Wordfence Intelligence API key instead, created under Account > Integrations on wordfence.com; `db-scan` and `count-sites` need neither.

#### What permissions are required to install/run CLI?

Pressfence CLI can be installed and run as any user, including `root`. When installing using `pip` as root, `pip` will return a warning about running as root. Using that installation method, we recommend installing using `pip` as a non-priveledged user. 

#### What the difference is between Pressfence CLI and WP-CLI?

Pressfence CLI is a stand-alone, command-line, vulnerability and malware scanner written in Python. WP-CLI is a WordPress command-line utility for managing a WordPress installation written in PHP. They are 2 separate and distinct pieces of software and are unrelated.

#### If I have Pressfence CLI, do I need the Wordfence plugin too?

If you are a WordPress site owner who is looking for a security solution, the Wordfence plugin offers comprehensive protection and intrusion detection. Pressfence CLI can be used alongside the Wordfence plugin. 

#### I got the error "Unable to locate content directory for site at /path/to/wordpress". What do I do?

This is likely from a WordPress installation using a [custom `wp-content` directory](https://developer.wordpress.org/plugins/plugin-basics/determining-plugin-and-content-directories/#constants "Determining Plugin and Content Directories"). There are a number of things CLI will check to determine where plugin and theme files are stored:

- We check if the relative path `wp-content/plugins` and `wp-content/themes` exists.
- We look in the wp-config.php file for the `WP_CONTENT_DIR` and/or `WP_PLUGIN_DIR` constants.

If we are unable to find a path from either of those checks, CLI will return this error. You can use one of the following command line parameters to tell CLI where to find plugins and themes:

- `-p`, `--plugin-directory`: Path to a directory containing WordPress plugins to scan for vulnerabilities.
- `-t`, `--theme-directory`: Path to a directory containing WordPress themes to scan for vulnerabilities.
- `-C`, `--relative-content-path`: Alternate path of the wp-content directory relative to the WordPress root.
- `-P`, `--relative-plugins-path`: Alternate path of the wp-content/plugins directory relative to the WordPress root.
- `-M`, `--relative-mu-plugins-path`: Alternate path of the wp-content/plugins directory relative to the WordPress root.

#### Why am I receiving a "Rate limit reached" error message?

Some Wordfence API endpoints used by CLI have rate limits in place to prevent abuse. CLI has a built-in caching mechanism that should avoid rate limits when using the default configuration.

If you encounter this error, ensure that caching is enabled.

#### Do I need to enable caching? How does it work?

Yes, caching is necessary to avoid API rate limits and ensure CLI performs as expected. It should only ever be disabled temporarily for debugging purposes.

The cache utilizes filesystem storage, saving data to a directory configurable via the `--cache-directory` option on the command line or the `cache_directory` directive in the INI file. By default, this is set to `~/.cache/pressfence`.

The Wordfence Intelligence API allows each key very few requests. If you use the same API key on several hosts, consider a shared cache on a network filesystem (it must support `flock`), so that the feed is downloaded once a day for all of them.

## Reviewing encoded markup db-scan decodes

`db-scan` matches its rules against decoded copies of a value as well as the stored value, as [Encoded markup that is decoded](README.md#encoded-markup-that-is-decoded) describes. This is the procedure for finding the places that need it, kept in [`pressfence/databasescanning/decoders.py`](../../pressfence/databasescanning/decoders.py), and for reviewing them again when plugins change.

- [What is decoded where](#what-is-decoded-where)
- [1. Collect the plugins](#1-collect-the-plugins)
- [2. List the decoding calls](#2-list-the-decoding-calls)
- [3. Trace each call that reads stored data](#3-trace-each-call-that-reads-stored-data)
- [4. Add the place](#4-add-the-place)
- [Last review](#last-review)

### What is decoded where

A place counts when a plugin reads a stored value, decodes it and prints the result as HTML or script without escaping or filtering it afterwards. An attacker who can write to the database can then store a script in that encoded form, and the rules, which match the stored text, would not see it.

Two kinds of decoding exist in `decoders.py`:

- `GENERIC_DECODINGS` apply to any value that contains their marker. JSON and JavaScript escapes qualify because decoding them only gives back the value as it was before it was stored, or as a browser reads a script, and the rules already judge that value wherever it is stored plainly. Base64 is decoded in every value, because plugins and malware alike store markup that way, and a run that decodes to binary data, such as an image or a key, is passed over. WPBakery's raw shortcodes qualify because a shortcode is expanded wherever the text holding it is printed through `do_shortcode()`, whatever column holds it. Tag attributes qualify because a browser decodes the entities in an attribute value, and rewrites an address, before using it, wherever the tag is printed.
- `DECODED_PLACES` apply only to the table, column and selecting key named. HTML entities outside tags belong here: in most places `&lt;script&gt;` is what escaping produces and is shown as text, so decoding entities everywhere would report harmless text.

### 1. Collect the plugins

Download the plugins to review into the plugins directory of a throwaway WordPress site: the most installed ones from the wordpress.org API, as in step 2 of [Reviewing the log tables db-scan skips](Skipped-log-tables.md#2-choose-candidates), installed one at a time with `wp plugin install SLUG`. Plugins only sold outside wordpress.org can be reviewed from a copy installed on a site.

### 2. List the decoding calls

From the plugins directory, list every call of a function that turns an encoded form back into markup:

```bash
grep -rnoE "\b(html_entity_decode|htmlspecialchars_decode|wp_specialchars_decode|rawurldecode|urldecode|base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|json_decode)\s*\(" --include=*.php .
```

`json_decode()` and `base64_decode()` calls need no tracing one by one, because JSON and JavaScript escapes and base64 are decoded in every value; a `base64_decode()` whose result is decoded again, as WPBakery's `rawurldecode( base64_decode() )`, still needs it. Set aside the calls that do not read stored data, or whose result is not printed as a page: decoding of API responses, request parameters, keys, archives, file contents, URLs and paths, email subjects and bodies, CSV exports and command-line output. A call in a bundled third-party library, such as phpseclib, the Symfony polyfills or mPDF, falls in that group too.

### 3. Trace each call that reads stored data

For every remaining call, read where its input comes from and where its result goes:

- Where the value is stored: the table, the column, and the key that selects the rows, such as an `option_name`, a `meta_key` or a `post_type`.
- What happens after decoding. `esc_html()`, `esc_attr()`, `wp_kses()`, `wp_kses_post()`, `wp_strip_all_tags()` and inserting the value as `textContent` all make the place harmless. `wp_kses()` before decoding does not: Cookie Notice runs `wp_kses()` and then `html_entity_decode()`, so an encoded `&lt;script&gt;` passes the filter as text and comes out as a tag.
- Where it is printed. A value encoded with `wp_json_encode()` inside a `<script>` block cannot end the block, because the encoder writes `</script>` as `<\/script>`. An XML page, such as a sitemap, runs a script in the XHTML namespace.
- Whether the feature is on by default: TablePress decodes its `datatables_custom_commands` shortcode parameter only when a filter enables it.

### 4. Add the place

Add an entry to `DECODED_PLACES` with the plugin, the table without its prefix, the column, the selecting key and its values, and the decoding, or a decoding to `GENERIC_DECODINGS` for a new shortcode or encoding that is decoded wherever it is printed. Add a test to [`pressfence/databasescanning/test_decoders.py`](../../pressfence/databasescanning/test_decoders.py), name the place in [Encoded markup that is decoded](README.md#encoded-markup-that-is-decoded), and update [Last review](#last-review).

### Last review

21 December 2026, over the first 100 plugins of wordpress.org's popular list, plus Header Footer Code Manager 1.1.47 and WPBakery Page Builder 9.0.1, which came up earlier. The Elementor element cache and Jetpack rows below were found by this review; base64 has since been decoded in every value, which covers them without entries of their own.

| Plugin | Version | Stored | Decoded and printed |
|---|---|---|---|
| Elementor | 4.4.4 | `_elementor_data` post meta, JSON | The HTML widget prints its `html` setting unescaped (`includes/widgets/html.php`) |
| Elementor | 4.4.4 | `[elementor-element k="…" data="…"]`, in the `_elementor_element_cache` post meta | The shortcode renders the base64-encoded widget (`modules/element-cache/module.php`) |
| OptinMonster | 2.18.0 | `post_content` of `omapi` posts, HTML entities | The campaign embed (`OMAPI/Output.php`) |
| All-In-One Security | 5.5.1 | `aiowps_site_lockout_msg` and `aiowps_http_authentication_failure_message` in the `aio_wp_security_configs` option, HTML entities | The site lockout page and the HTTP authentication failure message, to every visitor |
| Cookie Notice | 3.1.25 | `refuse_code` and `refuse_code_head` in the `cookie_notice_options` option, HTML entities | The scripts printed after consent, decoded after `wp_kses()` |
| Jetpack | 16.5 | `post_content` of its sitemap posts, base64 | Echoed unchanged as `text/xml` (`modules/sitemaps/sitemaps.php`); a `<script>` or an `onerror` handler in the XHTML namespace runs in such a document in Chrome, Firefox and WebKit |
| Header Footer Code Manager | 1.1.47 | `hfcm_scripts.snippet`, HTML entities | Every snippet, on every page |
| WPBakery Page Builder | 9.0.1 | `[vc_raw_html]` and `[vc_raw_js]` content, percent-encoded and base64 | The Raw HTML and Raw JS elements |

Complianz 7.5.10 prints the decoded custom CSS of its banner (`cmplz_cookiebanners.custom_css`) unescaped on AMP pages only, and is not listed.

The calls traced and found harmless: Jetpack's subscribe button, form fields and related posts, Click to Chat, Trustindex's Widgets for Google Reviews, Forminator, WooCommerce, Smart Slider 3, Popup Maker, LiteSpeed Cache, WP Fastest Cache, Kadence Blocks, TablePress and The Events Calendar. Not covered: about 1,400 calls set aside in step 2 by the names in their line without being read one by one, and every plugin outside the first 100.

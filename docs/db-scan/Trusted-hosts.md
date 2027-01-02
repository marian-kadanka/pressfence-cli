## Reviewing the hosts db-scan trusts

Four rules of `db-scan` report code that loads from another domain: `ishacked-untrusted-script` (a `<script src>` tag, or the `href` of a script in an SVG image), `pressfence-remote-import` (`import()`, an `import` statement or `export … from`), `pressfence-script-loader` (code that creates a script element) and `ishacked-untrusted-iframe` (an iframe). Each lets through the scanned site's own hosts and a list of trusted hosts, as [Trusted hosts](README.md#how-db-scan-works) describes. This is how those lists are built, the criteria a host has to meet, and the procedure for checking and adding one.

- [Where the lists come from](#where-the-lists-come-from)
- [Criteria](#criteria)
- [1. Find the provider's embed code](#1-find-the-providers-embed-code)
- [2. Read the host's headers](#2-read-the-hosts-headers)
- [3. Load the embed with an address outside the provider](#3-load-the-embed-with-an-address-outside-the-provider)
- [4. Add the host](#4-add-the-host)
- [Last review](#last-review)

### Where the lists come from

All lists are kept in [`scripts/build-db-scan-rules.py`](../../scripts/build-db-scan-rules.py), which writes them into the three rules at each build:

- IsHacked's `EMBED_SCRIPTS` and `EMBED_FRAMES`, read from its `includes/class-ishacked-probe.php` at each build: the embed providers IsHacked trusts for scripts and for iframes. They are used as IsHacked lists them, apart from the hosts in `UNTRUSTED_HOSTS` and, for iframes, `UNTRUSTED_FRAME_HOSTS`. Their review is recorded in [Last review](#last-review).
- `ANALYTICS_CONSENT_HOSTS`: analytics and consent hosts trusted for scripts, added by this project.
- `EMBED_PLAYER_HOSTS`: embed players trusted for iframes, added by this project.
- `UNTRUSTED_HOSTS`: hosts taken out of both of IsHacked's lists because they fail the first criterion below.
- `UNTRUSTED_FRAME_HOSTS`: hosts taken out of IsHacked's iframe list only, because they fail a criterion that concerns frames.
- `TRUSTED_FRAME_PATHS`: addresses trusted for iframes on a host that is not trusted as a whole: Google Maps embeds on `www.google.com/maps/embed`, My Maps on `www.google.com/maps/d`, and the older `maps.google.com/maps?…&output=embed`. A path below such an address may hold only letters, digits, `_` and `-`, because browsers resolve `/maps/embed/../../url`, and its `%2e%2e` form, to an address outside it.

A trusted host may be followed only by a port, never by `:` and a user name: `https://www.youtube.com:x@other.example/` loads `other.example` in Firefox and WebKit. A tab or line break does not end a host either, because browsers remove them from an address. `HOST_END` in the build script holds this ending, for the host lists and for the site's own hosts.

### Criteria

A host is trusted only when all of these hold:

1. No account can make it, on a plan anyone can buy online (see below): (a) run code of the account's own, meaning a script, or HTML whose event attributes or `javascript:` addresses run; (b) show a page at an address the account names, in a frame or through a redirect; or (c) show input fields whose look the account designs, as HTML forms it writes or as CSS it writes for the provider's own forms. Everything else an account puts on a host does not fail it: text, pictures, audio, video and links; documents laid out by the account in a format with no forms, scripts or frames, such as a Kindle book; and forms, surveys or buttons whose look the provider sets, holding the account's questions and labels, with at most the account's choice of colours, logo and fonts. Such a widget or document gives an attacker who can write to a site's database nothing a form or script of their own would not, and it cannot be made to look like the site's own sign-in. This is why `www.googletagmanager.com`, whose containers run the account's code, `consent.cookiebot.com`, whose banner templates hold the account's HTML and JavaScript, and `lookerstudio.google.com`, whose reports can show any address, are not trusted.
2. It is named host by host, or address by address where only part of a host meets these criteria. A whole domain or a wildcard, such as `*.amazon.com`, is never trusted, because it takes in hosts nobody has checked.
3. It redirects only to its provider's own hosts.
4. An embed address that takes another address as a parameter, such as Mixcloud's `feed`, shows nothing from an address outside the provider and loads nothing from it.
5. For iframe hosts: where the host has a sign-in page, that page refuses to be shown in another site's frame, through `X-Frame-Options` or the `frame-ancestors` directive of `Content-Security-Policy`, so a frame from the host cannot be used to collect a password.
6. For script hosts: no address on the host returns script that runs what the address says, such as a JSONP endpoint that wraps its answer in the function named by a `callback` parameter. A `<script src>` pointing at such an endpoint runs a function an attacker chooses; IsHacked states the same condition for its script hosts.

A host that fails a criterion only through a feature of a plan the provider sells only through its sales team, under a contract, stays trusted: to use it an attacker would have to sign that contract under a real identity, and an attacker who can write to a site's database can do the same harm with no account anywhere. A feature on a free plan, or on a paid plan anyone can buy online, counts, whatever it costs. Note in the results which plan a failing feature needs.

### 1. Find the provider's embed code

Take the embed code from the provider's own documentation or its share dialog, and note every host the code loads from. A provider with a site per country usually has an embed host per country: request the same embed on each candidate host and keep the ones that serve it, for example for Amazon Music:

	for t in com co.uk de fr it es co.jp in com.au ca com.mx com.br; do printf '%-8s ' $t; curl -s -o /dev/null -w '%{http_code}\n' "https://music.amazon.$t/embed/B0DQLJ7VZY/"; done

A host that answers 404 for one item may still serve others: try a second item before leaving it out.

For a provider WordPress embeds itself, the providers listed in `wp-includes/class-wp-oembed.php`, WordPress stores the HTML the provider's oEmbed endpoint returns. Ask that endpoint for a real item and read the `src` of the iframe it returns, on each regional endpoint WordPress lists, for example for a Kindle book:

	curl -s 'https://read.amazon.com/kp/api/oembed?url=https%3A%2F%2Fwww.amazon.com%2Fdp%2FB000FC0PDA'

### 2. Read the host's headers

Read the status, the redirect and the framing headers of the embed address, of the host's other pages and of its sign-in page:

	curl -s -o /dev/null -D - 'https://www.mixcloud.com/login/' | grep -i -E '^(HTTP|location|x-frame-options|content-security-policy)'

A redirect has to stay on the provider's hosts (criterion 3), and the sign-in page has to send `X-Frame-Options: SAMEORIGIN` or `DENY`, or a `frame-ancestors` that leaves out other sites (criterion 5).

For a script host, request its endpoints that answer with data, such as oEmbed, with a `callback` parameter, and check that no answer is script starting with that name (criterion 6):

	curl -s 'https://player.vimeo.com/video/76979871/config?callback=pfcb' | head -c 60

### 3. Load the embed with an address outside the provider

When an embed address takes another address as a parameter, load it with an address outside the provider, such as `https://example.invalid/`, in Chromium, Firefox and WebKit. Record every request the page makes to hosts outside the provider's, and read what the page shows: it has to show the provider's own error and request nothing from that address (criterion 4).

### 4. Add the host

1. Add the host to `EMBED_PLAYER_HOSTS` for iframes or to `ANALYTICS_CONSENT_HOSTS` for scripts, and say in the comment above the list what the host serves.
2. Add an embed from the host to `test_embed_players_trusted` in [`pressfence/databasescanning/test_default_rules.py`](../../pressfence/databasescanning/test_default_rules.py).
3. Rebuild the rules from the repository root with `python3 scripts/build-db-scan-rules.py`. The build stops and prints the new entry of the changed rule for `RULE_REGISTRY`: copy its fingerprint and keep its version. Trusting a host only takes matches away, so the baseline lines already accepted for the rule stay valid.
4. Run the tests and add the host to [Last review](#last-review).

### Last review

The hosts of `EMBED_PLAYER_HOSTS` were checked on 23 December 2026:

| Hosts | What they serve | Checks |
|---|---|---|
| `music.amazon.com`, `.co.uk`, `.de`, `.fr`, `.it`, `.es`, `.co.jp`, `.in`, `.com.au`, `.ca`, `.com.mx`, `.com.br` | Amazon Music's player, at `/embed/<id>/` | Each serves the embed page of an album, `music.amazon.ca` for a second album. The start page of each, and an album page on `music.amazon.com`, send `X-Frame-Options: SAMEORIGIN`. |
| `embed.music.apple.com` | Apple Music's player | Its start page is the player as well, titled "Apple Music Web Embed". |
| `read.amazon.com`, `read.amazon.co.uk`, `read.amazon.com.au`, `read.amazon.in` | Kindle book previews at `/kp/card?asin=<id>`, the iframe Amazon's oEmbed endpoints in WordPress core return | Each endpoint returns an iframe on its own host. A card for an item that does not exist answers 404 and allows framing only by Amazon's sites. The Kindle Cloud Reader's start page, `/landing`, can be framed; its sign-in link leads to `www.amazon.com/ap/signin`, which sends `X-Frame-Options: SAMEORIGIN`. `read.amazon.cn` is left out: its oEmbed endpoint returns an empty page. |
| `www.mixcloud.com`, `player-widget.mixcloud.com` | Mixcloud's player | `www.mixcloud.com/widget/iframe/` redirects to `player-widget.mixcloud.com`. Every other page of `www.mixcloud.com`, its sign-in page included, sends `frame-ancestors 'self'`. With a `feed` outside Mixcloud the player shows "Sorry we can't find that content" in Chromium, Firefox and WebKit, and requests nothing from that address; its only requests outside Mixcloud go to Cloudflare's analytics and to Sentry. |

The hosts IsHacked lists were checked on 23 December 2026, apart from `docs.google.com`, `drive.google.com`, `datastudio.google.com` and `lookerstudio.google.com`, which were then in `UNTRUSTED_HOSTS`. This review and the next one applied an earlier wording of criterion 1, under which any form or survey an account writes failed; where they differ from the review of 24 December 2026 below, which applied the present wording, the later one decides, and it brought back `player.vimeo.com` for iframes, Hotjar's hosts and `docs.google.com` and `drive.google.com`. Iframe hosts:

| Hosts | Result |
|---|---|
| `www.tiktok.com` | Fails criterion 5: its sign-in form, with a password field (`/login/phone-or-email/email`), shows inside another site's frame in Chromium, Firefox and WebKit. In `UNTRUSTED_FRAME_HOSTS`. |
| `fast.wistia.net` | Fails criterion 1: Wistia's "Call to action", on its Business plan and above, can be custom HTML the account writes, with forms, input fields and iframes, on its Business plan, which anyone can buy online, and above ([Wistia: Call to Action](https://support.wistia.com/en/articles/8283756-call-to-action)). Wistia's player, which the iframe embed loads, shows it in embeds: its Call to action plugin (`assets/external/postRoll-v2.js`) removes only `<script>` tags and stylesheets from the HTML and inserts the rest as it is, so an iframe in it can have any address. The same plugin runs the removed `<script>` tags, and keeps event attributes such as `onclick`, wherever the page's host does not match `wistia.(com\|st\|io)`, which includes the iframe embed's own `fast.wistia.net`; whether Wistia's server keeps such tags when a Call to action is saved was not checked. In `UNTRUSTED_HOSTS`. |
| `www.google.com`, `maps.google.com` | Fail criterion 3: `/url?q=<address>` shows Google's redirect notice for any address inside another site's frame, with a link to that address, and `www.google.com/amp/s/<address>` leads to the same notice. Security vendors document these redirects in phishing campaigns ([Cofense](https://cofense.com/blog/google-amp-the-newest-of-evasive-phishing-tactic/), [KnowBe4](https://blog.knowbe4.com/bypassing-the-gatekeepers-how-a-global-phishing-campaign-turns-googles-infrastructure-into-a-trust-proxy)). In `UNTRUSTED_FRAME_HOSTS`; their maps are trusted through `TRUSTED_FRAME_PATHS`. Under those addresses every page is a map, a 404, or a redirect to Google's sign-in or consent page, both of which refuse framing, and the embed ignores an address passed to it. |
| `player.vimeo.com` | Fails criterion 1: Vimeo's interactive videos, on its Enterprise plan, can hold an overlay with an iframe that shows "any URL-hosted content" ([Vimeo: Add iFrame to your interactive overlay](https://help.vimeo.com/hc/en-us/articles/12426923123345-Add-iFrame-to-your-interactive-overlay)), and Vimeo's blog describes copying the embed code of an interactive video ([Vimeo blog: interactive video 101](https://vimeo.com/blog/post/interactive-video-101)). An interactive video is embedded from the same address as any other, `player.vimeo.com/video/<id>`, so no address can tell them apart: an attacker who can write to a site's database and holds such an account could show a page of their own, a fake sign-in form for instance, inside a frame db-scan would take for an ordinary Vimeo video. Was in `UNTRUSTED_FRAME_HOSTS` until the review of 24 December 2026. The overlay iframe is on the Enterprise plan only, but Vimeo's in-player registration form, with up to 20 custom fields, free-text questions of up to 240 characters among them, is on its Professional and Studio plans too, which anyone can buy online ([Vimeo: How to add registration to your video](https://vimeo.zendesk.com/hc/en-us/articles/224819147-Email-capture)); the account decides where its videos may be embedded. The player shows both in embeds, checked in its code (`f.vimeocdn.com/p/4.47.0/js/player.js`, which every `player.vimeo.com` embed loads): a lead-capture gate before, during or after the video, listed under `access_gates` in the video's configuration, loads Vimeo's form for the video (`/leadcapture/video/<id>/form`); an interactive video loads WIREWAX's interactive SDK from `embedder-sdk.wirewax.video`, whose plugin for the newer editor draws an overlay iframe with the address the account gave, sandboxed with `allow-scripts allow-forms allow-same-origin` among others. Not checked in an Enterprise account. |
| `player.twitch.tv` | Passes: Twitch extensions, code third parties write, show only on twitch.tv itself; answers on Twitch's developer forums from 2017 to 2020 say the embedded player does not load them ([Extension in Embed](https://discuss.dev.twitch.com/t/extension-in-embed/17545), [Enabling Extensions via the iframe embed](https://discuss.dev.twitch.com/t/enabling-extensions-via-the-iframe-embed/27319)). The player can be framed only by the site its `parent` parameter names. |
| `www.youtube.com`, `youtube.com`, `www.youtube-nocookie.com` | Pass criteria 3 to 5: `youtube.com` redirects to `www.youtube.com`; the start page and `/redirect?q=<address>` refuse framing. |
| `www.facebook.com`, `www.instagram.com` | Pass criteria 3 to 5: the sign-in pages and Facebook's link redirect `/l.php` refuse framing; Facebook's post plugin given an address outside Facebook refuses framing; Instagram's pages, its embeds included, send `X-Frame-Options: DENY`. |
| `w.soundcloud.com` | Passes criteria 3 to 5: its player given an address outside SoundCloud answers 404. |
| `open.spotify.com`, `creators.spotify.com`, `podcasters.spotify.com`, `anchor.fm` | Pass criteria 3 to 5: `anchor.fm` and `podcasters.spotify.com` redirect to `creators.spotify.com`; its sign-in page only holds "Continue with Spotify", which leads to `accounts.spotify.com`, and that refuses framing. |
| `www.dailymotion.com`, `www.loom.com`, `embed.podcasts.apple.com`, `platform.twitter.com`, `calendar.google.com` | Pass criteria 3 to 5: Dailymotion's embed redirects to `geo.dailymotion.com` and its pages refuse framing; Loom's sign-in page refuses framing; Calendar's redirect `/url` refuses framing. |

Criterion 1 was checked by documentation for Wistia, Vimeo and Twitch, and in the player code for Wistia; for the other iframe hosts it rests on what each service is: players and posts whose content is shown as text, pictures, audio and video.

Script hosts: `platform.twitter.com`, `platform.instagram.com`, `www.instagram.com`, `connect.facebook.net`, `www.tiktok.com`, `player.vimeo.com`, `w.soundcloud.com` and Altmetric's `d1bxh8uas1mnw7.cloudfront.net` (its badge script, served from Amazon S3). None of their embed scripts, nor Vimeo's player config, TikTok's oEmbed, Instagram's oEmbed or Facebook's pixel config, wraps its answer in a `callback` given in the address (criterion 6). `www.instagram.com` and `www.tiktok.com` are whole sites, so this covers only the endpoints named here.

The analytics and consent hosts of `ANALYTICS_CONSENT_HOSTS` and criterion 1 of every other host were reviewed on 23 December 2026, from the providers' documentation and, where it says what an account can write, from the code the host serves:

| Hosts | Result |
|---|---|
| `cdn.cookielaw.org` (OneTrust) | Fails criterion 1: the banner code (`scripttemplates/202604.2.0/otBannerSdk.js`) sets the banner's notice and preference-center texts, which the account writes, as `innerHTML` of the site's own page, with no cleaning, so markup and event attributes in them run in the site's origin; whether OneTrust's admin cleans them on saving was not checked. The account's configuration also carries a `CustomJs` field. Whether OneTrust's admin cleans those texts on saving was not tested: OneTrust sells only through its sales team, a demo, then a trial, then an annual contract, so using this needs a signed contract under a real identity. Stays trusted. |
| `cdn-cookieyes.com`, `cookieyes.com` (CookieYes) | Fails criterion 1 for HTML, not for code: the banner (`client_data/<id>/banner.js`) inserts its HTML, which the account's banner texts fill, into the site's own page. Before that it removes `script`, `iframe`, `object`, `embed`, `base`, `meta`, `link`, `noscript`, `template` and `math` elements, `on…` attributes and `javascript:` addresses, but keeps forms with any `action` address, inputs and `<style>`. It creates script elements only for its own `banner.js` and for the site's own scripts it held back until consent, so an account cannot run code through it as a Tag Manager container can. Its loader runs only on the domain registered in the account, but adding a site asks only for the site's URL and name, with no check that the account controls the domain ([CookieYes: How to add a new site](https://www.cookieyes.com/documentation/how-to-add-a-new-site-to-cookieyes-account/)), so any account can register a victim's domain and show it a form. Removed from `ANALYTICS_CONSENT_HOSTS`. |
| `static.hotjar.com`, `script.hotjar.com` (Hotjar) | Fails criterion 1: a Hotjar account's surveys, with long-text, short-text and email questions, show on the page as popovers, full-screen or embedded in a page element the account picks, with its own colours, logo and button text, and the answers go to that account; the site's configuration (`static.hotjar.com/c/hotjar-<id>.js`) lists them under `polls`. Its script has no domain check, and its help center only asks that added sites be "owned by you" ([Hotjar: How to Add Organizations and Sites](https://help.hotjar.com/hc/en-us/articles/36819973997841-How-to-Add-Organizations-and-Sites)). Removed from `ANALYTICS_CONSENT_HOSTS`, and back since the review of 24 December 2026. Hotjar's own install code is inline and is reported anyway; the trust spares only a bare `<script src>` tag. |
| `www.clarity.ms` (Microsoft Clarity) | Passes criterion 1: a project's tag (`www.clarity.ms/tag/<id>`) is fixed Clarity code with the project's settings (its ID, upload address, cookie names and two flags), and Clarity shows nothing on the page. Its recordings capture what the page shows, masking numbers and email addresses by default and typed text always. |
| `www.googletagmanager.com` (Google Tag Manager, never trusted) | Fails criterion 1, checked again: a real container (`gtm.js?id=GTM-KXMLV58`, Okta's) holds 33 Custom HTML tags and 9 Custom JavaScript variables, code written in the account, and `gtag/js?id=<container ID>` serves the same container, so not even the address Google Analytics uses can be trusted. Sucuri found redirect malware stored in `wp_options` and `wp_posts` as a Tag Manager container ID ([Sucuri, July 2025](https://blog.sucuri.net/2025/07/wordpress-redirect-malware-hidden-in-google-tag-manager-code.html)). |
| `plausible.io` | Passes: one fixed script counting page views, which ignores a `callback` parameter. |
| `www.loom.com` | Passes criterion 1: its call to action is a button's text and a web address. |
| `read.amazon.com`, `.co.uk`, `.com.au`, `.in` | Pass criterion 1: the card shows a book's cover, buttons and the opening pages of its sample. |
| `calendar.google.com` | Passes criterion 1: an event's description is text with formatting and links. |
| The other iframe hosts: YouTube, SoundCloud, Spotify, Apple Podcasts, Twitter, Instagram, Facebook, Dailymotion, Amazon Music, Apple Music, Mixcloud, My Maps | Criterion 1 judged from what they show, posts and players with text, pictures, audio and video; their documentation was not searched host by host. |
| The script hosts IsHacked lists | Criterion 1 judged: each serves its provider's embed or player script; `connect.facebook.net` also serves Meta's pixel. |

An analytics script reports to whichever account its snippet names, so one stored by an attacker sends the attacker data about the site's visitors, Clarity's recordings for instance. This is not a criterion: an attacker who can write to the database can collect the same data with a script of their own, without an account anywhere.

Every service was reviewed again on 24 December 2026 under criterion 1 as worded above, settling each point where an account's content could fail it from the provider's documentation and, where noted, from the code the host serves:

| Service | What an account can put on the host | Result under criterion 1 |
|---|---|---|
| Google Tag Manager (`www.googletagmanager.com`) | Containers with Custom HTML tags and Custom JavaScript variables (Okta's holds 33 and 9); `gtag/js` serves containers too | Fails (a); free |
| Cookiebot (`consent.cookiebot.com`) | Banner templates with the account's HTML and JavaScript | Fails (a) |
| CookieYes (`cdn-cookieyes.com`, `cookieyes.com`) | Banner HTML that keeps forms (its code removes only scripts, event attributes and `javascript:` addresses), and custom CSS on its Basic plan, about $10 a month online ([CookieYes: custom CSS](https://www.cookieyes.com/documentation/how-to-add-custom-css-to-your-cookie-consent-banner/)) | Fails (c) |
| Wistia (`fast.wistia.net`) | Custom HTML calls to action with forms and iframes of any address, on its Business plan, bought online with a free trial ([Wistia pricing](https://wistia.com/pricing)) | Fails (b) and (c) |
| Looker Studio (`lookerstudio.google.com`, `datastudio.google.com`) | A "URL embed" component showing "virtually any content that is accessible using a URL" ([Looker Studio: embed external content](https://cloud.google.com/looker/docs/studio/embed-external-content-in-reports)); free | Fails (b) |
| OneTrust (`cdn.cookielaw.org`) | Banner texts set as `innerHTML` of the site's page, and a `CustomJs` field; sold only under a contract | Passes |
| Hotjar (`static.hotjar.com`, `script.hotjar.com`) | Surveys of Hotjar's design with the account's questions; colours, logo and branding on Contentsquare's Growth plan, bought online; custom CSS, which its survey code applies to the survey's parts, only on the Pro plan, priced on a sales call ([Hotjar pricing write-up](https://asked.io/blog/hotjar-pricing)); new Hotjar accounts are made at Contentsquare | Passes |
| Vimeo (`player.vimeo.com`) | A lead-capture form of Vimeo's design with the account's fields and logo (Professional and Studio plans, online); an overlay iframe of any address in interactive videos (Enterprise only); both shown by the player, checked in its code | Passes |
| Google Docs and Drive (`docs.google.com`, `drive.google.com`) | Forms of Google's design, with the account's header image, colours and fonts and no custom CSS ([Google: change the theme of your form](https://support.google.com/docs/answer/145737)); documents without input fields; Drive stopped rendering uploaded HTML on 31 August 2016 ([Google Workspace Updates](https://workspaceupdates.googleblog.com/2016/07/reminder-turn-down-of-google-drive-web.html)); neither has a redirect page | Passes |
| Twitch (`player.twitch.tv`) | Extensions, code third parties write: its player code enables them only when the player is not inside a frame (`window.self !== window.top`), so never in an embed | Passes |
| Twitter (`platform.twitter.com`) | Posts; a third-party "player card" iframe is drawn in embedded tweets as a static card, its embed code rendering a player only for Twitter's own broadcasts, poll videos and promoted-website videos | Passes |
| Meta (`connect.facebook.net`, `www.facebook.com`, Instagram's hosts) | Posts in embeds; a pixel's configuration is Meta's code with the account's settings as data (matching, cookies, event validation), read from a real pixel's `signals/config` | Passes |
| Dailymotion (`www.dailymotion.com`) | The account's colours and logo on the player; a partner's own ad tags are connected by Dailymotion's account managers, not by the account ([Dailymotion: custom config](https://developers.dailymotion.com/docs/custom-config)) | Passes |
| Kindle previews (`read.amazon.com` and its regional hosts) | A book's own layout, in a format whose publishing guidelines list `form`, `input`, `script`, `iframe`, `embed` and `object` as unsupported and strip scripts ([Amazon Kindle Publishing Guidelines](https://kindlegen.s3.amazonaws.com/AmazonKindlePublishingGuidelines.pdf)) | Passes |
| Loom, Clarity, Plausible | A call-to-action button of a label and an address; settings data in a fixed tag; one fixed script | Pass |
| YouTube, SoundCloud, Spotify (4 hosts), Apple Podcasts, Apple Music, Amazon Music, Mixcloud, Altmetric, TikTok's embed script, Google Calendar, Google Maps and My Maps | Posts, media, text, pictures and links of the provider's players and widgets | Pass, judged from what they show |

TikTok's iframes (criterion 5) and `www.google.com` and `maps.google.com` outside their maps (criterion 3) fail other criteria.


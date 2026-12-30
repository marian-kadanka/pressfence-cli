import hashlib
import os
import re
from collections import defaultdict, deque
from concurrent.futures import Future, ProcessPoolExecutor
from typing import Any, Callable, Deque, Dict, Generator, List, Optional, \
    Tuple, Union, TYPE_CHECKING
from urllib.parse import urlparse

from pressfence.intel.database_rules import DatabaseRuleSet, DatabaseRule
from pressfence.wordpress.database import WordpressDatabase, \
    WordpressDatabaseConnection
from pressfence.logging import log, VERBOSE
from pressfence.util.timing import Timer
from . import decoders, matching

if TYPE_CHECKING:
    from .baseline import DatabaseBaseline

# Built by scripts/build-db-scan-rules.py; NOTICE.md beside it lists the
# sources.
DEFAULT_RULES_FILE = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        'rules',
        'default-rules.json'
    )

# Rows sent to a worker process at a time, and batches kept waiting per
# worker, so that a table is never read into memory whole.
BATCH_SIZE = 200
BATCHES_PER_WORKER = 2

# MySQL column types read as text; binary ones are decoded as UTF-8.
TEXT_TYPES = {
        'char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext',
        'json', 'enum', 'set', 'binary', 'varbinary', 'tinyblob', 'blob',
        'mediumblob', 'longblob'
    }

# Columns that tell what a row holds or whom it belongs to, such as the
# meta_key of a wp_usermeta row and its user_id, printed beside the row's key
# in this order in every table that has them, compared ignoring case.
DESCRIBING_COLUMNS = [
        'option_name', 'post_id', 'user_id', 'term_id', 'comment_id',
        'blog_id', 'site_id', 'meta_key', 'post_type', 'post_status',
        'comment_post_ID', 'user_login'
    ]

# Log tables that are not scanned, by plugin, named without the table prefix
# and compared ignoring case. Each plugin writes what visitors send (request
# addresses, referrers, user agents, usernames, searches, emails) into them,
# so attacks it records would be reported as findings, and the plugin's own
# screens print these values escaped. A plugin is listed only if the
# Wordfence Intelligence vulnerability feed records no unauthenticated stored
# cross-site scripting in it published since 1 January 2020.
SKIPPED_LOG_TABLES = {
        'Wordfence': [
            'wfHits', 'wfLogins', 'wfAuditEvents', 'wfSecurityEvents'
        ],
        'Redirection': ['redirection_logs', 'redirection_404'],
        'Security Optimizer': ['sgs_log_events'],
        'Solid Security': ['itsec_logs', 'itsec_lockouts', 'itsec_temp'],
        'Statify': ['statify'],
        'Simple History': ['simple_history', 'simple_history_contexts'],
        'Stream': ['stream', 'stream_meta'],
        'Burst Statistics': [
            'burst_statistics', 'burst_sessions', 'burst_page_urls',
            'burst_referrers', 'burst_searches', 'burst_browsers',
            'burst_browser_versions', 'burst_platforms', 'burst_devices',
            'burst_report_logs', 'burst_gsc_diagnostic_logs'
        ],
        # koko_analytics_referrer_urls is the name before Koko Analytics 2.
        'Koko Analytics': [
            'koko_analytics_paths', 'koko_analytics_referrer_labels',
            'koko_analytics_referrer_urls'
        ],
        'CloudSecure WP Security': [
            'cloudsecurewp_login_log', 'cloudsecurewp_waf_log',
            'cloudsecurewp_server_error'
        ],
        'Defender': [
            'defender_lockout_log', 'defender_audit_log', 'defender_email_log'
        ],
        'Loginizer': ['loginizer_logs'],
        'Email Log': ['email_log'],
        'SureMail': ['suremails_email_log'],
        'WP Mail SMTP': ['wpmailsmtp_debug_events', 'wpmailsmtp_emails_queue'],
        'Easy WP SMTP': [
            'easywpsmtp_debug_events', 'easywpsmtp_emails_queue'
        ],
        'FiboSearch': ['dgwt_wcas_stats'],
        'Ajax Search Lite': ['asp_stat_searches'],
        'Redirect Redirection': ['irrp_redirection_logs'],
        'All in One SEO': ['aioseo_crawl_cleanup_logs']
    }

SKIPPED_TABLE_NAMES = {
        name.lower() for names in SKIPPED_LOG_TABLES.values() for name in names
    }


def describe_database(database: WordpressDatabase) -> str:
    """
    @return The database's server, port and name, such as
            'localhost:3306/wordpress'.
    """
    return f'{database.server.host}:{database.server.port}/{database.name}'


def quote(name: str) -> str:
    """@return A table or column name quoted for MySQL."""
    return '`' + name.replace('`', '``') + '`'


class DatabaseRuleMatch:

    def __init__(
                self,
                rule: DatabaseRule,
                column: str,
                start: int,
                end: int,
                accepted: bool = False,
                decoding: Optional[str] = None,
                decoded: Optional[Tuple[str, int, int]] = None,
                stopped: Optional[float] = None
            ):
        """
        @param column   The column the rule matched in.
        @param start    Where the matched text starts in the column's value.
        @param end      Where the matched text ends in the column's value.
        @param accepted True when the baseline accepts the rule in this row.
        @param decoding The decodings that turned the stored text into the
                        text the rule matched, such as 'JSON and
                        JavaScript escapes'; None when the rule matched the
                        stored text itself.
        @param decoded  For a match found by decoding base64, the decoded
                        text of the stored text from start to end, and where
                        the rule matched in it; None for any other match.
        @param stopped  For a rule whose time on the column's value ran out,
                        the CPU seconds it had taken, with start and end 0;
                        None for a match.
        """
        self.rule = rule
        self.column = column
        self.start = start
        self.end = end
        self.accepted = accepted
        self.decoding = decoding
        self.decoded_text, self.decoded_start, self.decoded_end = \
            decoded if decoded is not None else (None, None, None)
        self.stopped = stopped
        # A rule stopped on a value is reported as a warning whatever its own
        # severity: legitimate content can be slow too.
        self.severity = 'warning' if stopped is not None else rule.severity


class DatabaseScanResult:

    def __init__(
                self,
                rule: DatabaseRule,
                table: str,
                row: dict,
                match: Optional[Tuple[str, int, int]] = None,
                matches: Optional[List[DatabaseRuleMatch]] = None,
                database: Optional[WordpressDatabase] = None,
                key: Optional[str] = None,
                key_columns: Optional[List[str]] = None,
                name_columns: Optional[List[str]] = None
            ):
        """
        @param rule         The most severe rule that matches the row and is
                            not accepted in the baseline.
        @param table        The table's full name.
        @param match        The column that rule matched in, and the start
                            and end of the matched text in its value.
        @param matches      Every place each rule the baseline does not
                            accept in the row matches in it, rule by rule in
                            the order DatabaseRuleSet.get_rules() gives
                            them.
        @param database     The database the row was read from.
        @param key          What identifies the row: the values of
                            key_columns joined by commas, or a checksum of
                            the whole row when key_columns is empty.
        @param key_columns  The columns whose values make up the key: the
                            primary key's, else the first unique key's, else
                            the auto-increment column; empty for a table
                            with none of them.
        @param name_columns The columns whose values help find the row:
                            key_columns, or in a table without them every
                            column that is not text, such as numbers and
                            dates; then those of DESCRIBING_COLUMNS the
                            table has. Empty when there is none.
        """
        self.rule = rule
        self.table = table
        self.row = row
        self.match = match
        self.matches = matches if matches is not None else []
        self.database = database
        self.key = key
        self.key_columns = key_columns if key_columns is not None else []
        self.name_columns = name_columns if name_columns is not None \
            else self.key_columns
        # The severity of the match that heads the row: its rule's, or a
        # warning for a rule whose time on the value ran out.
        self.severity = rule.severity if rule is not None else None


def match_here(rows: List[matching.Row]) -> Future:
    """
    Matches a batch in this process, for a scan without worker processes.

    @return A future that already holds match_rows()'s result.
    """
    future = Future()
    future.set_result(matching.match_rows(rows))
    return future


class DatabaseScanner:

    def __init__(
                self,
                rule_set: DatabaseRuleSet,
                workers: int = 1,
                include_revisions: bool = False,
                baseline: Optional['DatabaseBaseline'] = None,
                include_log_tables: bool = False
            ):
        """
        @param baseline           The accepted rule matches: a row all of
                                  whose matches are accepted is not reported.
        @param include_log_tables True to scan the log tables of
                                  SKIPPED_LOG_TABLES too.
        """
        self.rule_set = rule_set
        self.workers = workers
        self.include_revisions = include_revisions
        self.baseline = baseline
        self.include_log_tables = include_log_tables
        # Rows left out because the baseline accepts all their matches.
        self.accepted_count = 0
        # Databases scanned, by describe_database(): a database several
        # sites share is scanned once.
        self.scanned_databases = set()
        self.scan_count = 0
        self.timer = Timer(start=False)
        # The CPU seconds per character the rules take on this computer,
        # which each rule's time limit on a value is based on, measured by
        # matching.calibrate() before the first database is scanned; None
        # until then, and where the system has no CPU-time timer.
        self.rate: Optional[float] = None

    def _get_site_hosts(
                self,
                connection: WordpressDatabaseConnection
            ) -> str:
        hosts = set()
        options = connection.prefix_table('options')
        for row in connection.query(
                    f'SELECT option_value FROM {options} '
                    "WHERE option_name IN ('home', 'siteurl')"
                ):
            hosts.add(urlparse(row['option_value']).hostname)
        # A multisite network lists the domain of every subsite.
        blogs = connection.prefix_table('blogs')
        if list(connection.query('SHOW TABLES LIKE %s', (blogs,))):
            for row in connection.query(f'SELECT domain FROM {blogs}'):
                hosts.add(row['domain'].lower())
        # Only plain host names go into the regular expression.
        alternatives = [
                re.escape(host)
                for host in sorted(hosts)
                if host and re.fullmatch(r'[a-z0-9.-]+', host)
            ]
        return '|'.join(alternatives) if alternatives else '(?!)'

    def _get_tables(
                self,
                connection: WordpressDatabaseConnection
            ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Lists every table of the database with its columns, apart from the
        log tables in SKIPPED_LOG_TABLES unless include_log_tables. A table
        is skipped when its name, ignoring case, is one of the database's
        WordPress table prefixes, optionally followed by a site number and an
        underscore as in a multisite network's wp_2_, and then a listed
        name: wp_wfhits and wp_2_statify are skipped, wp_livestream is not.
        A prefix is the name of any table that ends in "options" and has an
        option_name column, without that ending.

        @return Table name => its columns, in column order: name, type, key
                (COLUMN_KEY, 'PRI' for the primary key), whether it is
                auto-increment, and its position in the table's first unique
                key other than the primary key, or None.
        """
        tables = defaultdict(list)
        for row in connection.query(
                    'SELECT c.TABLE_NAME, c.COLUMN_NAME, c.DATA_TYPE, '
                    'c.COLUMN_KEY, c.EXTRA FROM information_schema.COLUMNS c '
                    'JOIN information_schema.TABLES t '
                    'ON t.TABLE_SCHEMA = c.TABLE_SCHEMA '
                    'AND t.TABLE_NAME = c.TABLE_NAME '
                    "WHERE c.TABLE_SCHEMA = DATABASE() "
                    "AND t.TABLE_TYPE = 'BASE TABLE' "
                    'ORDER BY c.TABLE_NAME, c.ORDINAL_POSITION'
                ):
            # MySQL 8 names these columns in capitals, MariaDB and MySQL 5
            # may not.
            row = {key.upper(): value for key, value in row.items()}
            tables[row['TABLE_NAME']].append({
                    'name': row['COLUMN_NAME'],
                    'type': row['DATA_TYPE'].lower(),
                    'key': row['COLUMN_KEY'],
                    'auto_increment': 'auto_increment' in (
                        row['EXTRA'] or ''
                    ).lower(),
                    'unique': None
                })
        # Table => index name => its columns in order, for every unique key
        # other than the primary key.
        unique_keys: Dict[str, Dict[str, List[str]]] = defaultdict(dict)
        for row in connection.query(
                    'SELECT TABLE_NAME, INDEX_NAME, COLUMN_NAME '
                    'FROM information_schema.STATISTICS '
                    'WHERE TABLE_SCHEMA = DATABASE() AND NON_UNIQUE = 0 '
                    "AND INDEX_NAME <> 'PRIMARY' "
                    'ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX'
                ):
            row = {key.upper(): value for key, value in row.items()}
            unique_keys[row['TABLE_NAME']].setdefault(
                    row['INDEX_NAME'], []
                ).append(row['COLUMN_NAME'])
        for table, indexes in unique_keys.items():
            # The one with the fewest columns, then by name, so that the
            # choice does not depend on the order MySQL lists them in.
            first = min(indexes.items(), key=lambda item: (len(item[1]), item))
            for column in tables.get(table, []):
                if column['name'] in first[1]:
                    column['unique'] = first[1].index(column['name'])
        prefixes = [
                table[:-len('options')].lower() for table, columns
                in tables.items()
                if table.lower().endswith('options')
                and any(column['name'] == 'option_name' for column in columns)
            ]
        if self.include_log_tables:
            return dict(tables)
        scanned = {}
        for table, columns in tables.items():
            lowered = table.lower()
            skipped = False
            for prefix in prefixes:
                if not lowered.startswith(prefix):
                    continue
                name = lowered[len(prefix):]
                if name in SKIPPED_TABLE_NAMES or re.sub(
                            r'^\d+_', '', name
                        ) in SKIPPED_TABLE_NAMES:
                    skipped = True
                    break
            if skipped:
                log.log(VERBOSE, f'Skipping log table {table}')
                continue
            scanned[table] = columns
        return scanned

    def _revision_filter(
                self,
                table: str,
                tables: Dict[str, List[Dict[str, Any]]]
            ) -> str:
        """
        @param table  The table about to be scanned.
        @param tables Every scanned table with its columns.
        @return The WHERE condition that leaves out post revisions, when the
                table is a posts table, one with WordPress's post_type and
                post_name columns, or the postmeta table beside one.
        """
        if self.include_revisions:
            return '1'

        def is_posts(name: str) -> bool:
            names = {column['name'] for column in tables.get(name, [])}
            return {'ID', 'post_type', 'post_name'} <= names

        # WordPress renders a post's latest autosave in its preview, but no
        # other revision on any page; their postmeta is left out with them.
        revision = "post_type = 'revision' " \
            "AND post_name NOT LIKE '%-autosave-v%'"
        if is_posts(table):
            log.log(VERBOSE, f'Skipping post revisions in {table}')
            return f'NOT ({revision})'
        posts = table[:-len('postmeta')] + 'posts'
        if table.lower().endswith('postmeta') and is_posts(posts) and any(
                    column['name'] == 'post_id' for column in tables[table]
                ):
            log.log(VERBOSE,
                    f'Skipping the postmeta of post revisions in {table}')
            return f'post_id NOT IN (SELECT ID FROM {quote(posts)} ' \
                f'WHERE {revision})'
        return '1'

    def _scan_table(
                self,
                connection: WordpressDatabaseConnection,
                table: str,
                tables: Dict[str, List[Dict[str, Any]]],
                submit: Callable[[List[matching.Row]], Future]
            ) -> Generator[DatabaseScanResult, None, None]:
        """
        Reads the table's rows from MySQL in batches and has submit match
        their text columns, keeping a few batches per worker waiting at a
        time; results come in the order MySQL returns the rows.

        @param table  The table's full name.
        @param tables Every scanned table with its columns.
        @param submit Sends a batch to be matched and returns the future of
                      match_rows()'s result.
        """
        columns = tables[table]
        text_columns = [
                column['name'] for column in columns
                if column['type'] in TEXT_TYPES
            ]
        if not text_columns:
            return
        # The columns that identify a row: the primary key's, else the first
        # unique key's, else the auto-increment column.
        key_columns = [
                column['name'] for column in columns if column['key'] == 'PRI'
            ] or [
                column['name'] for column in sorted(
                    (column for column in columns
                     if column['unique'] is not None),
                    key=lambda column: column['unique']
                )
            ] or [
                column['name'] for column in columns
                if column['auto_increment']
            ]
        # Without them, a row is identified by a checksum, which no other row
        # shares, and found by the values of its columns that are not text.
        name_columns = list(key_columns or [
                column['name'] for column in columns
                if column['type'] not in TEXT_TYPES
            ])
        names = {column['name'].lower(): column['name'] for column in columns}
        for describing in DESCRIBING_COLUMNS:
            name = names.get(describing.lower())
            if name is not None and name not in name_columns:
                name_columns.append(name)
        name_column = 'option_name' \
            if 'option_name' in text_columns else None
        places = decoders.table_places(table, text_columns)
        rows = connection.stream(
                f'SELECT * FROM {quote(table)} '
                f'WHERE {self._revision_filter(table, tables)}'
            )
        waiting: Deque[Tuple[List[Dict[str, Any]], Future]] = deque()

        def row_key(row: Dict[str, Any]) -> str:
            """
            @return The values of the row's key_columns joined by commas,
                    or without them a checksum of all its columns, which
                    changes when any of them does.
            """
            if key_columns:
                return ','.join(str(row.get(column)) for column in key_columns)
            digest = hashlib.sha1()
            for column in columns:
                digest.update(repr(row.get(column['name'])).encode())
            return 'sha1:' + digest.hexdigest()

        def send(batch: List[Dict[str, Any]]) -> None:
            waiting.append((batch, submit([
                    (
                        matching._text(row.get(name_column))
                        if name_column else None,
                        [row.get(column) for column in text_columns],
                        decoders.row_decodings(places, text_columns, row)
                        if places else None
                    )
                    for row in batch
                ])))

        def finish(batch: List[Dict[str, Any]], future: Future):
            for row, found in zip(batch, future.result()):
                if not found:
                    continue
                result = DatabaseScanResult(
                        rule=None,
                        table=table,
                        row=row,
                        database=connection.database,
                        key=row_key(row),
                        key_columns=key_columns,
                        name_columns=name_columns
                    )
                for identifier, column, start, end, decoding, decoded, \
                        stopped in found:
                    rule = self.rule_set.get_rule(identifier)
                    result.matches.append(DatabaseRuleMatch(
                            rule,
                            text_columns[column],
                            start,
                            end,
                            self.baseline is not None
                            and self.baseline.is_accepted(result, rule),
                            decoding,
                            decoded,
                            stopped
                        ))
                # Rules come failures first, and specific rules before
                # general ones, so the first match not accepted heads it;
                # a failure rule stopped on a value counts as a warning.
                waiting = [
                        match for match in result.matches if not match.accepted
                    ]
                primary = next(
                        (match for match in waiting
                         if match.severity == 'failure'),
                        waiting[0] if waiting else None
                    )
                if primary is None:
                    self.accepted_count += 1
                    continue
                result.rule = primary.rule
                result.severity = primary.severity
                result.match = (primary.column, primary.start, primary.end)
                # A rule accepted in the row is not reported again in it.
                result.matches = [
                        match for match in result.matches if not match.accepted
                    ]
                yield result

        batch = []
        try:
            for row in rows:
                batch.append(row)
                if len(batch) < BATCH_SIZE:
                    continue
                send(batch)
                batch = []
                while len(waiting) > self.workers * BATCHES_PER_WORKER:
                    yield from finish(*waiting.popleft())
            if batch:
                send(batch)
            while waiting:
                yield from finish(*waiting.popleft())
        finally:
            # A scan stopped early drops the batches no worker has started.
            for _, future in waiting:
                future.cancel()

    def _scan_connection(
                self,
                connection: WordpressDatabaseConnection
            ) -> Generator[DatabaseScanResult, None, None]:
        self.timer.resume()
        log.log(
                VERBOSE,
                f'Scanning database: {connection.database.debug_string}...'
            )
        site_hosts = self._get_site_hosts(connection)
        rules = [
                (rule.identifier, rule.match)
                for rule in self.rule_set.get_rules()
            ]
        if self.rate is None and matching.CPU_TIMER:
            matching.initialize(rules, site_hosts)
            self.rate = matching.calibrate()
            log.log(
                    VERBOSE,
                    'Rules calibrated: a rule may take '
                    f'{matching.LIMIT_MARGIN * self.rate * 1e6:.1f} '
                    'seconds of CPU time per million characters of a value, '
                    f'and at least {matching.LIMIT_FLOOR} seconds'
                )
        executor = None
        if self.workers > 1:
            # Each worker process compiles the rules once.
            executor = ProcessPoolExecutor(
                    self.workers,
                    initializer=matching.initialize,
                    initargs=(rules, site_hosts, self.rate)
                )

            def submit(rows: List[matching.Row]) -> Future:
                return executor.submit(matching.match_rows, rows)
        else:
            matching.initialize(rules, site_hosts, self.rate)
            submit = match_here
        try:
            tables = self._get_tables(connection)
            for table in tables:
                yield from self._scan_table(connection, table, tables, submit)
        finally:
            if executor is not None:
                executor.shutdown()
        log.log(
                VERBOSE,
                f'Scan completed for: {connection.database.debug_string}'
            )
        self.timer.stop()

    def scan(
                self,
                database: Union[WordpressDatabase, WordpressDatabaseConnection]
            ) -> Generator[DatabaseScanResult, None, None]:
        """
        Scans every table of the database, unless this scanner has already
        scanned it for another site that shares it.
        """
        described = describe_database(
                database.database
                if isinstance(database, WordpressDatabaseConnection)
                else database
            )
        if described in self.scanned_databases:
            log.info(f'Database {described} has already been scanned')
            return
        self.scanned_databases.add(described)
        self.scan_count += 1
        if isinstance(database, WordpressDatabaseConnection):
            yield from self._scan_connection(database)
        else:
            log.log(
                    VERBOSE,
                    f'Connecting to database: {database.debug_string}...'
                )
            with database.connect() as connection:
                log.log(
                        VERBOSE,
                        'Successfully connected to database: '
                        f'{database.debug_string}'
                    )
                yield from self._scan_connection(connection)

    def get_elapsed_time(self) -> int:
        return self.timer.get_elapsed()

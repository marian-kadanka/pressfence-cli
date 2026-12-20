import os
import re
from collections import deque
from concurrent.futures import Future, ProcessPoolExecutor
from typing import Any, Callable, Deque, Dict, Generator, List, Optional, \
    Tuple, Union
from urllib.parse import urlparse

from pressfence.intel.database_rules import DatabaseRuleSet, DatabaseRule
from pressfence.wordpress.database import WordpressDatabase, \
    WordpressDatabaseConnection
from pressfence.logging import log, VERBOSE
from pressfence.util.timing import Timer
from . import matching
from .matching import NAME_COLUMNS, TABLE_COLUMNS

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


class DatabaseScanResult:

    def __init__(
                self,
                rule: DatabaseRule,
                table: str,
                row: dict,
                match: Optional[Tuple[str, int, int]] = None
            ):
        """
        @param match The column the rule matched in, and the start and end
                     of the matched text in its value.
        """
        self.rule = rule
        self.table = table
        self.row = row
        self.match = match


def match_here(table: str, rows: List[matching.Row]) -> Future:
    """
    Matches a batch in this process, for a scan without worker processes.

    @return A future that already holds match_rows()'s result.
    """
    future = Future()
    future.set_result(matching.match_rows(table, rows))
    return future


class DatabaseScanner:

    def __init__(
                self,
                rule_set: DatabaseRuleSet,
                workers: int = 1,
                include_revisions: bool = False
            ):
        self.rule_set = rule_set
        self.workers = workers
        self.include_revisions = include_revisions
        # Prefixed table => the prefix of the site it belongs to.
        self.site_prefixes = {}
        self.scan_count = 0
        self.timer = Timer(start=False)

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

    def _table_exists(
                self,
                connection: WordpressDatabaseConnection,
                prefixed_table: str
            ) -> bool:
        """
        @param prefixed_table The table's full name.
        @return Whether the database has a table of exactly that name.
        """
        name = prefixed_table.replace('\\', '\\\\').replace('_', '\\_') \
            .replace('%', '\\%')
        return bool(list(connection.query('SHOW TABLES LIKE %s', (name,))))

    def _get_tables(
                self,
                connection: WordpressDatabaseConnection
            ) -> List[Tuple[str, str]]:
        """
        Lists the tables to scan, site by site. A multisite network keeps its
        main site's tables under the prefix and every other site's under the
        prefix and the site's number, such as wp_2_posts; tables the whole
        network shares, such as usermeta, and tables of a deleted site have
        no such copy and are passed over.

        @return (table without prefix, table's full name) pairs; also records
                each table's site prefix in site_prefixes.
        """
        prefix = connection.database.prefix
        prefixes = [prefix]
        blogs = connection.prefix_table('blogs')
        if self._table_exists(connection, blogs):
            for row in connection.query(
                        f'SELECT blog_id FROM {blogs} WHERE blog_id > 1 '
                        'ORDER BY blog_id'
                    ):
                prefixes.append(f"{prefix}{row['blog_id']}_")
        tables = []
        self.site_prefixes = {}
        for site_prefix in prefixes:
            for table in self.rule_set.get_targeted_tables():
                prefixed_table = site_prefix + table
                if site_prefix != prefix \
                        and not self._table_exists(connection, prefixed_table):
                    continue
                tables.append((table, prefixed_table))
                self.site_prefixes[prefixed_table] = site_prefix
        return tables

    def _revision_filter(
                self,
                connection: WordpressDatabaseConnection,
                prefixed_table: str
            ) -> str:
        if self.include_revisions:
            return '1'
        site_prefix = self.site_prefixes.get(
                prefixed_table, connection.database.prefix
            )
        posts = site_prefix + 'posts'
        # WordPress renders a post's latest autosave in its preview, but no
        # other revision on any page; their postmeta is left out with them.
        revision = "post_type = 'revision' " \
            "AND post_name NOT LIKE '%-autosave-v%'"
        if prefixed_table == posts:
            return f'NOT ({revision})'
        if prefixed_table == site_prefix + 'postmeta':
            return f'post_id NOT IN (SELECT ID FROM {posts} WHERE {revision})'
        return '1'

    def _scan_table(
                self,
                connection: WordpressDatabaseConnection,
                table: str,
                prefixed_table: str,
                submit: Callable[[str, List[matching.Row]], Future]
            ) -> Generator[DatabaseScanResult, None, None]:
        """
        Reads the table's rows from MySQL in batches and has submit match
        them, keeping a few batches per worker waiting at a time; results
        come in the order MySQL returns the rows.

        @param table          The table without the site's prefix.
        @param prefixed_table The table's full name.
        @param submit         Sends a batch to be matched and returns the
                              future of match_rows()'s result.
        """
        content_columns = TABLE_COLUMNS[table]
        name_column = NAME_COLUMNS.get(table)
        columns = connection.get_column_types(prefixed_table)
        rows = connection.stream(
                f'SELECT {", ".join(columns)} FROM {prefixed_table} '
                f'WHERE {self._revision_filter(connection, prefixed_table)}'
            )
        waiting: Deque[Tuple[List[Dict[str, Any]], Future]] = deque()

        def send(batch: List[Dict[str, Any]]) -> None:
            waiting.append((batch, submit(table, [
                    (
                        row.get(name_column) if name_column else None,
                        [row.get(column) for column in content_columns]
                    )
                    for row in batch
                ])))

        def finish(batch: List[Dict[str, Any]], future: Future):
            for row, match in zip(batch, future.result()):
                if match is not None:
                    identifier, column, start, end = match
                    yield DatabaseScanResult(
                            rule=self.rule_set.get_rule(identifier),
                            table=prefixed_table,
                            row=row,
                            match=(content_columns[column], start, end)
                        )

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
        rules = {
                table: [
                    (rule.identifier, rule.match)
                    for rule in self.rule_set.get_rules(table)
                ]
                for table in self.rule_set.get_targeted_tables()
            }
        executor = None
        if self.workers > 1:
            # Each worker process compiles the rules once.
            executor = ProcessPoolExecutor(
                    self.workers,
                    initializer=matching.initialize,
                    initargs=(rules, site_hosts)
                )

            def submit(table: str, rows: List[matching.Row]) -> Future:
                return executor.submit(matching.match_rows, table, rows)
        else:
            matching.initialize(rules, site_hosts)
            submit = match_here
        try:
            for table, prefixed_table in self._get_tables(connection):
                yield from self._scan_table(
                        connection, table, prefixed_table, submit
                    )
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

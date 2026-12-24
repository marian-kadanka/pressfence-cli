import logging
from enum import IntEnum
from dataclasses import dataclass

from .formatting import ConfigurableFormatter

DEFAULT_LOGGER_NAME = 'pressfence'
VERBOSE = 15


class LogLevel(IntEnum):
    DEBUG = logging.DEBUG
    VERBOSE = VERBOSE
    INFO = logging.INFO
    WARNING = logging.WARNING
    ERROR = logging.ERROR
    CRITICAL = logging.CRITICAL


logging.addLevelName(LogLevel.VERBOSE.value, LogLevel.VERBOSE.name)

logging.basicConfig(format='%(message)s')
log = logging.getLogger(DEFAULT_LOGGER_NAME)
root_log = logging.getLogger()


def set_log_format(colored: bool = False, prefixed: bool = False) -> None:
    for handler in root_log.handlers:
        handler.setFormatter(
                ConfigurableFormatter(colored, prefixed)
            )


@dataclass
class LogSettings:
    level: LogLevel = LogLevel.WARNING
    colored: bool = False
    prefixed: bool = False

    def apply(self) -> None:
        log.setLevel(self.level)
        set_log_format(
                colored=self.colored,
                prefixed=self.prefixed
            )

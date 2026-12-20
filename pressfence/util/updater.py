import requests
from packaging import version
from typing import Optional

from . import caching
from .caching import NoCachedValueException
from ..version import __version__
from ..logging import log
from ..api.user_agent import get_user_agent

API = (
    'https://api.github.com/repos/marian-kadanka/pressfence-cli/'
    'releases/latest'
)


class Version:

    @staticmethod
    def get_latest() -> Optional[str]:
        """
        Asks GitHub for the tag of the latest release.

        @return The version in the tag, '' when the repository has no
                release yet, or None when GitHub could not be asked.
        """
        try:
            headers = {
                'User-Agent': get_user_agent()
            }
            response = requests.get(API, headers=headers)
            # GitHub answers 404 when no release has been published.
            if response.status_code == 404:
                return ''
            response = response.json()
            if 'tag_name' in response.keys():
                latest = response['tag_name']
                if latest[0] == 'v':
                    latest = latest[1:]
                return latest
            else:
                return None
        except requests.exceptions.RequestException:
            return None

    @staticmethod
    def check(cache: caching.Cache):
        try:
            latest_version = caching.Cache.get(
                cache,
                'latest_version',
                86400  # Latest version is valid for 24 hours
            )
        except NoCachedValueException:
            latest_version = Version.get_latest()
            if latest_version is None:
                log.error('Unable to fetch the latest version. '
                          'The version you are using may be out of date!')
                return
            else:
                caching.Cache.put(cache, 'latest_version', latest_version)

        if not latest_version:
            return

        if version.parse(__version__) < version.parse(latest_version):
            log.warning('A newer version of Pressfence CLI is available! '
                        'Updating to ' + latest_version + ' is recommended.')

from ..version import __version__


def get_user_agent():
    return f"Pressfence-CLI/{__version__}"

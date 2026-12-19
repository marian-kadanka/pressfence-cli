from ..subcommands import SubcommandDefinition, UsageExample
from ..config.typing import ConfigDefinitions

config_definitions: ConfigDefinitions = {
    "overwrite": {
        "short_name": "o",
        "description": "Overwrite any existing configuration file without "
                       "prompting",
        "context": "CLI",
        "argument_type": "OPTIONAL_FLAG",
        "default": None
    },
    "default": {
        "short_name": "D",
        "description": "Automatically accept the default values for any "
                       "options that are not explicitly specified",
        "context": "CLI",
        "argument_type": "FLAG",
        "default": False
    }
}

cacheable_types = set()

examples = [
    UsageExample(
        'Interactively configure Wordfence CLI',
        'wordfence configure'
    ),
    UsageExample(
        'Non-interactively configure Wordfence CLI with the default values '
        'for all options, automatically accepting the terms and using an '
        'existing license',
        'wordfence configure --default --accept-terms '
        '--license {license}'
    )
]

definition = SubcommandDefinition(
    name='configure',
    usage='',
    description='Configure Wordfence CLI',
    config_definitions=config_definitions,
    config_section='DEFAULT',
    cacheable_types=cacheable_types,
    requires_config=False,
    examples=examples
)

# Autocomplete of CLI's Subcommands and Parameters

The source code for Pressfence CLI [comes with a script](../scripts/) that can be used to automatically suggest or fill in subcommands and command line parameters. To use these autocompletions from `bash`, you can run `source ./scripts/complete.bash` from the base of the source code directory. If you are using `zsh`, you can run the following prior to running `source` on the bash completion file:

	autoload -Uz +X compinit && compinit
	autoload -Uz +X bashcompinit && bashcompinit

Once this is done, you can use the `Tab` key to suggest subcommands or parameters when running `pressfence` from the command line.

## Examples

	$ source scripts/complete.bash
	$ pressfence vuln-scan -
	--allow-io-errors               --exclude-vulnerability         --no-check-for-update           --output-format                 -s
	--allow-nested                  -f                              --no-color                      --output-headers                --sendmail-path
	--api-key                       --feed                          --no-debug                      --output-path                   --smtp-host
	-c                              -h                              --no-help                       -p                              --smtp-password
	-C                              --help                          --no-informational              -P                              --smtp-port
	--cache                         -i                              --no-output                     --path-separator                --smtp-tls-mode
	--cache-directory               -I                              --no-output-headers             --plugin-directory              --smtp-user
	--check-for-update              --include-vulnerability         --no-prefix-log-levels          --prefix-log-levels             -t
	--color                         --informational                 --no-purge-cache                --purge-cache                   --theme-directory
	--configuration                 -L                              --no-quiet                      -q                              -v
	-d                              --log-level                     --no-read-stdin                 --quiet                         --verbose
	--debug                         -m                              --no-require-path               --read-stdin                    --version
	-e                              -M                              --no-verbose                    --relative-content-path         -w
	-E                              --no-allow-io-errors            --no-version                    --relative-mu-plugins-path      --wfi-url
	--email                         --no-allow-nested               --output                        --relative-plugins-path         --wordpress-path
	--email-from                    --no-cache                      --output-columns                --require-path

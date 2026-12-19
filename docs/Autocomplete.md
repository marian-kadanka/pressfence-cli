# Autocomplete of CLI's Subcommands and Parameters

The source code for Pressfence CLI [comes with a script](../scripts/) that can be used to automatically suggest or fill in subcommands and command line parameters. To use these autocompletions from `bash`, you can run `source ./scripts/complete.bash` from the base of the source code directory. If you are using `zsh`, you can run the following prior to running `source` on the bash completion file:

	autoload -Uz +X compinit && compinit
	autoload -Uz +X bashcompinit && bashcompinit

Once this is done, you can use the `Tab` key to suggest subcommands or parameters when running `pressfence` from the command line.

## Examples

	$ source scripts/complete.bash
	$ pressfence vuln-scan -
	--allow-io-errors               --email-from                    --no-cache                      --output-columns                -s
	--allow-nested                  --exclude-vulnerability         --no-check-for-update           --output-format                 --sendmail-path
	--api-key                       -f                              --no-color                      --output-headers                --smtp-host
	--baseline                      --feed                          --no-debug                      --output-path                   --smtp-password
	--baseline-path                 -h                              --no-help                       -p                              --smtp-port
	-c                              --help                          --no-informational              -P                              --smtp-tls-mode
	-C                              -i                              --no-output                     --path-separator                --smtp-user
	--cache                         -I                              --no-output-headers             --plugin-directory              -t
	--cache-directory               --include-vulnerability         --no-prefix-log-levels          --prefix-log-levels             --theme-directory
	--check-for-update              --informational                 --no-purge-cache                --purge-cache                   --update-baseline
	--color                         -L                              --no-quiet                      -q                              -v
	--configuration                 --log-level                     --no-read-stdin                 --quiet                         --verbose
	-d                              -m                              --no-require-path               --read-stdin                    --version
	--debug                         -M                              --no-update-baseline            --relative-content-path         -w
	-e                              --no-allow-io-errors            --no-verbose                    --relative-mu-plugins-path      --wfi-url
	-E                              --no-allow-nested               --no-version                    --relative-plugins-path         --wordpress-path
	--email                         --no-baseline                   --output                        --require-path

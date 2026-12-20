# Updating your Installation

Pressfence CLI checks once a day whether a newer release is on the [Releases page](https://github.com/marian-kadanka/pressfence-cli/releases), and if so prints "A newer version of Pressfence CLI is available!". Update the way you [installed it](Installation.md):

## Debian package

Download the new package and install it over the old one:

	wget https://github.com/marian-kadanka/pressfence-cli/releases/latest/download/pressfence.deb
	sudo apt install ./pressfence.deb

## RPM package

Download the new package and install it over the old one:

	wget https://github.com/marian-kadanka/pressfence-cli/releases/latest/download/pressfence-el9.rpm
	sudo dnf install ./pressfence-el9.rpm

## Standalone executable

Download and extract the new executable, and copy it over the old one:

	wget https://github.com/marian-kadanka/pressfence-cli/releases/latest/download/pressfence_amd64.tar.gz
	tar xzf pressfence_amd64.tar.gz
	sudo cp pressfence /usr/local/bin/

## From PyPI

With pipx:

	pipx upgrade pressfence

With pip, in the Python environment it was installed into:

	pip install --upgrade pressfence

## Python wheel with `pipx`

Copy the link of the new release's `.whl` file from the Releases page, and install it over the old one:

	pipx install --force <link of the .whl file>

## From GitHub with `pipx`

Install again over the old copy, with the same URL to get the latest `main` branch, or with the new release's tag at the end, for example `@v1.0.1`:

	pipx install --force git+https://github.com/marian-kadanka/pressfence-cli.git
	pipx install --force git+https://github.com/marian-kadanka/pressfence-cli.git@v1.0.1

## From a checkout of this repository

Run `git pull` in the checkout. An installation made with `pipx install --editable .` runs the code in the checkout, so nothing else is needed. After an installation made with `pip install .`, run that command again; after a [Docker](Installation.md#docker) build, build the image again.

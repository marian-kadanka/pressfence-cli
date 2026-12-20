# Installation

Each release of Pressfence CLI on the [Releases page](https://github.com/marian-kadanka/pressfence-cli/releases) carries a Debian package, an RPM package for Enterprise Linux 9, a standalone executable for 64-bit x86 Linux and a Python wheel, and is published on [PyPI](https://pypi.org/project/pressfence/) as `pressfence`. `pip install wordfence` and the packages of Wordfence CLI install the original Wordfence CLI, not this fork.

The links below download the files of the latest release. Once Pressfence CLI is installed, we recommend [reviewing the configuration](Configuration.md) to set your Wordfence Intelligence API key, followed by [running your first scan](vuln-scan/Examples.md).

## Debian package

For Debian, Ubuntu and distributions based on them, with Python 3.8 or later:

	wget https://github.com/marian-kadanka/pressfence-cli/releases/latest/download/pressfence.deb
	sudo apt install ./pressfence.deb

Verify the executable works correctly on your system:

	pressfence version

You should see output similar to this:

	Pressfence CLI 1.0.0

## RPM package

For Red Hat Enterprise Linux 9 and compatible distributions (AlmaLinux, Rocky Linux). The package needs Python packages from the CodeReady Linux Builder (CRB) repository, so enable it first. On RHEL, run:

	sudo subscription-manager repos --enable codeready-builder-for-rhel-9-$(arch)-rpms

On RHEL-compatible distributions, run (`dnf config-manager` comes with the `dnf-plugins-core` package):

	sudo dnf config-manager --set-enabled crb

Then download and install the package:

	wget https://github.com/marian-kadanka/pressfence-cli/releases/latest/download/pressfence-el9.rpm
	sudo dnf install ./pressfence-el9.rpm

Verify the executable works correctly on your system:

	pressfence version

## Standalone executable

The standalone executable carries its own Python and needs nothing else installed. Download and extract it:

	wget https://github.com/marian-kadanka/pressfence-cli/releases/latest/download/pressfence_amd64.tar.gz
	tar xzf pressfence_amd64.tar.gz

Verify the executable works correctly on your system:

	./pressfence version

Then copy it to a directory on your `PATH`, for example:

	sudo cp pressfence /usr/local/bin/

## From PyPI

Pressfence CLI is published on [PyPI](https://pypi.org/project/pressfence/) as `pressfence`, for any system with Python 3.8 or later. [pipx](https://pipx.pypa.io/) installs it into an environment of its own and puts the `pressfence` command into `~/.local/bin`:

	pipx install pressfence

To install a particular release instead, give its version:

	pipx install pressfence==1.4.0

pip installs it into the current Python environment, for example a virtual environment:

	pip install pressfence

## Python wheel with `pipx`

[pipx](https://pipx.pypa.io/) installs Pressfence CLI into an environment of its own and puts the `pressfence` command into `~/.local/bin`. The wheel's file name carries the version, for example `pressfence-1.0.0-py3-none-any.whl`: copy the link of the `.whl` file from the release on the Releases page, and give it to pipx:

	pipx install <link of the .whl file>

## From GitHub with `pipx`

pipx can also build and install Pressfence CLI straight from this repository on GitHub, without downloading anything first. This installs the `main` branch:

	pipx install git+https://github.com/marian-kadanka/pressfence-cli.git

To install a particular release instead, add its tag to the end of the URL, for example `@v1.0.0`:

	pipx install git+https://github.com/marian-kadanka/pressfence-cli.git@v1.0.0

## From a checkout of this repository

### With `pipx`

Run in the checkout's directory:

	pipx install --editable .

With `--editable`, the installed command runs the code in the checkout, so a `git pull` there updates it.

### With `pip`

Run in the checkout's directory:

	pip install .

This installs the `pressfence` command to `~/.local/bin/pressfence` when run as a user, or to `/usr/local/bin/pressfence` when run as root. You can also build the wheel archive and install that:

	pip install build~=0.10
	python -m build --wheel
	pip install dist/pressfence-*.whl

### Docker

To build a Docker image, run in the checkout's directory:

	docker build -t pressfence-cli:latest .

Once the Docker image is built, you can start the docker container with the volumes you wish to scan:

	docker run -v /var/www:/var/www pressfence-cli:latest version

You should see output similar to this:

	Pressfence CLI 1.0.0

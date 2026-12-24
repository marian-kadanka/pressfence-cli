%global python3_pkgversion 3.11

Name:           python-pressfence
Version:        %{pressfence_version}
Release:        1%{?dist}
Summary:        WordPress vulnerability and database malware scanner, a fork of Wordfence CLI

License:        GPLv3
URL:            https://github.com/marian-kadanka/pressfence-cli
Source0:        v%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  python%{python3_pkgversion}-devel
BuildRequires:  python%{python3_pkgversion}-setuptools
BuildRequires:  pyproject-rpm-macros

%global _description %{expand:
Pressfence CLI, a fork of Wordfence CLI, is an open source security scanner, written in Python, that detects WordPress vulnerabilities and malware stored in WordPress databases.}


%description %_description


%package -n python%{python3_pkgversion}-pressfence
Summary:        %{summary}
Requires:       python%{python3_pkgversion}-packaging python%{python3_pkgversion}-requests python%{python3_pkgversion}-PyMySQL


%description -n python%{python3_pkgversion}-pressfence %_description
# Don't build debuginfo package:
#   https://docs.fedoraproject.org/en-US/packaging-guidelines/Debuginfo/#_missing_debuginfo_packages
%global debug_package %{nil}


# Some build macros require https://src.fedoraproject.org/rpms/pyproject-rpm-macros
%prep
%setup -q -n pressfence-cli
%generate_buildrequires
%pyproject_buildrequires


%build
%pyproject_wheel


%install
%pyproject_install
%pyproject_save_files pressfence


# %check
# %{pytest}


%files -n python%{python3_pkgversion}-pressfence -f %{pyproject_files}
%doc README.md
%license LICENSE
%{_bindir}/pressfence

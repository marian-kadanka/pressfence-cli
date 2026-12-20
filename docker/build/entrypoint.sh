#!/bin/bash
set -e

cd /root/pressfence-cli

if [ "$PACKAGE_TYPE" = 'deb' ]; then

  # build deb package

  VERSION=$(python3 -c 'from pressfence import version; print(version.__version__)')

  # install build requirements
  python3 -m pip install --upgrade pip
  python3 -m pip install -r requirements.txt --force-reinstall

  export DEBFULLNAME='Marian Kadanka'
  export DEBEMAIL='marian@kadanka.net'
  echo 'Generating changelog'
  dch \
    --distribution unstable \
    --check-dirname-level 0 \
    --package pressfence \
    --newversion "$VERSION" \
    --create \
    "${VERSION} release."

  # build the package
  dpkg-buildpackage -us -uc -b -Zxz

  # copy to output volume
  pushd ..
  DEB_FILENAME="pressfence_${VERSION}_all"
  cp "${DEB_FILENAME}.deb" /root/output/pressfence.deb
  popd

fi

if [ "$PACKAGE_TYPE" = 'rpm' ]; then

  # build RPM package

  VERSION=$(python3 -c 'from pressfence import version; print(version.__version__)')
  SPECFILE="pressfence.spec"

  export PATH="${PATH}:/usr/local/bin"

  # setup directories for rpmbuild
  rpmdev-setuptree

  # create source archive for rpmbuild
  tar -C /root -czvf "/root/v${VERSION}.tar.gz" pressfence-cli
  cp "/root/v${VERSION}.tar.gz" /root/rpmbuild/SOURCES/
  cp "$SPECFILE" /root/rpmbuild/SPECS/

  # build RPM
  rpmbuild -bb \
    -D "pressfence_version ${VERSION}" \
    "/root/rpmbuild/SPECS/${SPECFILE}"

  # copy to output volume
  pushd /root/rpmbuild/RPMS/noarch/
  RPM_FILENAME="python3.11-pressfence-${VERSION}-1.el9.noarch"
  cp "${RPM_FILENAME}.rpm" /root/output/pressfence-el9.rpm
fi

if [ "$PACKAGE_TYPE" = 'standalone' ]; then

  # build standalone executable
  
  ARCHITECTURE=$(dpkg --print-architecture)
  VERSION=$(python3.8 -c 'from pressfence import version; print(version.__version__)')

  # install build requirements
  python3.8 -m pip install --upgrade pip
  python3.8 -m pip install -r requirements.txt --force-reinstall
  # Ubuntu 18.04 requires this additional package (as well as the OS package libffi-dev)
  python3.8 -m pip install cffi

  pyinstaller \
    --name pressfence \
    --onefile \
    --add-data pressfence/databasescanning/rules:pressfence/databasescanning/rules \
    --hidden-import pressfence.cli.vulnscan.vulnscan \
    --hidden-import pressfence.cli.vulnscan.definition \
    --hidden-import pressfence.cli.help.help \
    --hidden-import pressfence.cli.help.definition \
    --hidden-import pressfence.cli.version.version \
    --hidden-import pressfence.cli.version.definition \
    --hidden-import pressfence.cli.countsites.countsites \
    --hidden-import pressfence.cli.countsites.definition \
    --hidden-import pressfence.cli.dbscan.dbscan \
    --hidden-import pressfence.cli.dbscan.definition \
    main.py

  # compress and copy to output volume
  pushd /root/pressfence-cli/dist
  STANDALONE_FILENAME="pressfence_${VERSION}_${ARCHITECTURE}_linux_exec"
  tar -czvf "${STANDALONE_FILENAME}.tar.gz" pressfence
  cp "${STANDALONE_FILENAME}.tar.gz" "/root/output/pressfence_${ARCHITECTURE}.tar.gz"
  popd

fi

ls -lah /root/output

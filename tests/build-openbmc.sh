#!/bin/bash
# Build the OpenBMC (evb-ast2600) image used by test_takeoverd.py.
set -e

TESTS=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${BUILD_DIR:=$TESTS/build}"
BUILD_DIR=$(realpath "$BUILD_DIR")

git -C "$TESTS/.." submodule update --init tests/openbmc

[ -f "$BUILD_DIR/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -f "$BUILD_DIR/id_ed25519"

cd "$TESTS/openbmc"
. ./setup evb-ast2600 "$BUILD_DIR/openbmc" > /dev/null

grep -q meta-lacp-test conf/bblayers.conf ||
	echo "BBLAYERS += \"$TESTS/meta-lacp-test\"" >> conf/bblayers.conf
cat > conf/auto.conf <<EOC
IMAGE_INSTALL:append = " lacp-takeoverd lacp-test-config"
LACP_TEST_PUBKEY = "$(cat "$BUILD_DIR/id_ed25519.pub")"
EOC

bitbake obmc-phosphor-image

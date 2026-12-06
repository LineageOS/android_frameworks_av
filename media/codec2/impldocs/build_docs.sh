#!/bin/bash
# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

if [ -z "$ANDROID_BUILD_TOP" ]; then
  echo "error: Android build is not set up. Run this command after lunch." >&2
  exit 2
fi

OUT_DIR=$ANDROID_BUILD_TOP/out
C2_DOCS_ROOT=$OUT_DIR/target/common/docs/codec2/impldocs

# Detect doxygen
DOXY=$(which doxygen)
DOXY_MAC="/Applications/Doxygen.app/Contents/Resources/doxygen"
if [ -z "$DOXY" -a -x "$DOXY_MAC" ]; then
  DOXY=$DOXY_MAC
fi

if [ -z "$DOXY" ]; then
  echo "error: doxygen is not available" >&2
  exit 2
fi

echo "Building Android Codec2 Implementation docs in $C2_DOCS_ROOT"
rm -rf $C2_DOCS_ROOT
mkdir -p $C2_DOCS_ROOT

pushd $ANDROID_BUILD_TOP
$DOXY frameworks/av/media/codec2/impldocs/impldoxy.config
popd
echo "Done. Documentation available at: file://$C2_DOCS_ROOT/html/index.html"

#!/bin/bash
# Reproducible build of app/libs/libbox.aar (sing-box v1.14.7, arm64, unbraid patches applied).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WORK:-$HOME/.cache/unbraid-libbox}
mkdir -p "$WORK" && cd "$WORK"
[ -d sing-box ] || git clone -q --depth 1 --branch v1.14.7 https://github.com/SagerNet/sing-box.git
cd sing-box
# Pinned: v1.14.7 = 36c518d82febfc36a2ce65ab5557ab14948e9afa. A checkout left by an older pin moves to it.
PIN=36c518d82febfc36a2ce65ab5557ab14948e9afa
[ "$(git rev-parse HEAD)" = $PIN ] || git fetch -q --depth 1 origin tag v1.14.7
git checkout -q -f $PIN && git clean -qfd
[ "$(git rev-parse HEAD)" = $PIN ] || { echo "sing-box checkout is not v1.14.7"; exit 1; }
git apply "$ROOT"/tools/sing-box-*.patch
# go1.26.12: the latest Go 1.26 patch, with its security fixes (sing-box 1.14.7 is built with Go 1.26.11 upstream).
# The pinned gomobile and gobind are installed into a private folder that is first on PATH, so neither a custom
# GOBIN nor an older copy in GOPATH or elsewhere on PATH can be picked up instead.
BIN="$WORK/bin"
rm -rf "$BIN" && mkdir -p "$BIN"
export GOTOOLCHAIN=go1.26.12 GOBIN="$BIN" PATH="$BIN:$PATH"
# Use Proton's SRP implementation for the Android sign-in proof.
go mod edit -require github.com/ProtonMail/go-srp@v0.0.7
go mod download github.com/ProtonMail/go-srp@v0.0.7
# Modules with published security advisories, raised to releases that fix them. x/crypto and x/mod are higher than
# their own advisories need because the other releases require them.
BUMPS="github.com/andybalholm/brotli@v1.2.7 github.com/go-chi/chi/v5@v5.5.0 github.com/klauspost/compress@v1.20.2
github.com/pkg/sftp@v1.13.13 golang.org/x/crypto@v0.60.0 golang.org/x/mod@v0.42.0 golang.org/x/net@v0.64.0
google.golang.org/grpc@v1.83.2"
for m in $BUMPS; do go mod edit -require "$m"; done
go mod download $BUMPS
export GOFLAGS=-mod=mod
# Patch dependencies of this checkout only. Apply from the repository root so
# git cannot silently skip module-relative paths in a nested working directory.
patch_dependency() {
  local module="$1" name="$2" staging=".unbraid-src/$2" version source patch
  version=$(go list -m -f '{{.Version}}' "$module")
  source=$(go mod download -json "$module@$version" | python3 -c 'import json, sys; print(json.load(sys.stdin)["Dir"])')
  mkdir -p .unbraid-src
  cp -R "$source" "$staging"
  chmod -R u+w "$staging"
  # Verify each postimage before a later patch changes the same file.
  for patch in "$ROOT/tools/$name"-*.patch; do
    git apply --directory="$staging" "$patch"
    git apply --reverse --check --directory="$staging" "$patch"
  done
  go mod edit -replace "$module=./$staging"
}
# Files ignored by an upstream module can survive the ordinary checkout clean.
git clean -qfdx -- .unbraid-src
patch_dependency github.com/sagernet/sing-tun sing-tun
patch_dependency github.com/sagernet/gvisor gvisor
patch_dependency github.com/sagernet/wireguard-go wireguard-go
patch_dependency github.com/sagernet/tailscale tailscale
export ANDROID_HOME=${ANDROID_HOME:-$HOME/Library/Android/sdk} ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-$HOME/Library/Android/sdk/ndk/28.2.13676358}
# gomobile needs a JDK; Android Studio ships one.
export JAVA_HOME=${JAVA_HOME:-"/Applications/Android Studio.app/Contents/jbr/Contents/Home"}
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13 github.com/sagernet/gomobile/cmd/gobind@v0.1.13
for h in gomobile gobind; do
  go version -m "$BIN/$h" | grep -q "mod[[:space:]]*github.com/sagernet/gomobile[[:space:]]*v0.1.13" || { echo "$h in $BIN is not v0.1.13"; exit 1; }
done
# Build beside the real AAR and swap only on success: a failed bind truncates its output file.
OUT="$ROOT/app/libs/libbox.new.aar" # gomobile insists on the .aar suffix
# Go marks freed heap pages for lazy release on Android. Use madvdontneed=1 so Android
# stops counting them immediately instead of showing a huge app after heavy traffic until memory pressure.
"$BIN/gomobile" bind -o "$OUT" -target android/arm64 -androidapi 33 -javapkg=io.nekohasekai -libname=box -trimpath -buildvcs=false \
  -ldflags "-X github.com/sagernet/sing-box/constant.Version=1.14.7 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1,madvdontneed=1 -checklinkname=0 -s -w -buildid=" \
  -tags with_gvisor,with_wireguard,with_utls,with_tailscale,ts_omit_logtail,ts_omit_cachenetmap,ts_omit_ssh,ts_omit_drive,ts_omit_taildrop,ts_omit_webclient,ts_omit_doctor,ts_omit_capture,ts_omit_kube,ts_omit_aws,ts_omit_synology,ts_omit_bird,with_openvpn,badlinkname,tfogo_checklinkname0 \
  ./experimental/libbox
# The NDK's start-up object (crtbegin_so.o) carries the label of the compiler that built that NDK, and the macOS and
# Linux NDKs differ in it, so the same source gave a different libbox.so on each. Drop that label (.comment, unused at
# run time) and store the entries uncompressed, so the AAR is the same on every host.
python3 - "$OUT" "$(ls "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-objcopy)" <<'PY'
import os, subprocess, sys, tempfile, zipfile
aar, objcopy = sys.argv[1:]
with zipfile.ZipFile(aar) as z:
    items = [(i, z.read(i)) for i in z.infolist()]
with tempfile.TemporaryDirectory() as d, zipfile.ZipFile(aar + ".tmp", "w") as out:
    for info, data in items:
        if info.filename.endswith(".so"):
            p = os.path.join(d, "lib.so")
            open(p, "wb").write(data)
            subprocess.run([objcopy, "--remove-section=.comment", p], check=True)
            data = open(p, "rb").read()
        info.compress_type = zipfile.ZIP_STORED
        out.writestr(info, data)
os.replace(aar + ".tmp", aar)
PY
# The built engine must hold exactly the pinned toolchain and releases: another requirement can raise one, and a
# dependency change can drop one.
unzip -p "$OUT" jni/arm64-v8a/libbox.so > "$WORK/libbox.so"
built=$(go version -m "$WORK/libbox.so")
grep -q ": $GOTOOLCHAIN$" <<<"$built" || { echo "libbox was not built with $GOTOOLCHAIN"; exit 1; }
for m in $BUMPS; do
  grep -qF "$(printf 'dep\t%s\t%s\t' "${m%@*}" "${m#*@}")" <<<"$built" || { echo "libbox does not hold $m"; exit 1; }
done
mv "$OUT" "$ROOT/app/libs/libbox.aar"
# The app build checks this: commit it with the change that needs the new engine.
(cd "$ROOT/app/libs" && shasum -a 256 libbox.aar > libbox.aar.sha256)
"$ROOT/tools/notices.sh"

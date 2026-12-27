#!/bin/bash
# Reproducible build of app/libs/libbox.aar (sing-box v1.14.7, arm64, unbraid patches applied).
# With --check it installs the engine only if it is the committed one (libbox.aar.sha256), and never writes the checksum.
set -euo pipefail
export LC_ALL=C # one sort order on every host
CHECK=${1-}
case "$#$CHECK" in 0 | 1--check) ;; *) echo "usage: build-libbox.sh [--check]"; exit 1 ;; esac
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WORK:-$HOME/.cache/unbraid-libbox}
if [ "$CHECK" ]; then # read before any downloaded code runs
  want=$(cut -d' ' -f1 "$ROOT/app/libs/libbox.aar.sha256")
  [[ $want =~ ^[0-9a-f]{64}$ ]] || { echo "app/libs/libbox.aar.sha256 holds no checksum"; exit 1; }
fi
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
github.com/pion/dtls/v3@v3.1.14 github.com/pion/stun/v3@v3.1.5 github.com/pkg/sftp@v1.13.13 golang.org/x/crypto@v0.60.0 golang.org/x/mod@v0.42.0 golang.org/x/net@v0.64.0
google.golang.org/grpc@v1.85.0"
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
go mod verify # the downloaded sources, before they are patched
patch_dependency github.com/sagernet/sing-tun sing-tun
patch_dependency github.com/sagernet/gvisor gvisor
patch_dependency github.com/sagernet/wireguard-go wireguard-go
patch_dependency github.com/sagernet/tailscale tailscale
# NetBird's embeddable client for the NetBird endpoint: release v0.86.0 with unbraid's patches, used in place of the
# published module. Its own replaces don't carry over to a module that requires it, so they are repeated here;
# route53 1.6 is the release built for the libdns 1.x that sing-box uses.
NB_PIN=238c80ebf915cd3492dd06eac0d2db18592d8590
[ -d "$WORK/netbird" ] || git clone -q --depth 1 --branch v0.86.0 https://github.com/netbirdio/netbird.git "$WORK/netbird"
[ "$(git -C "$WORK/netbird" rev-parse HEAD)" = $NB_PIN ] || git -C "$WORK/netbird" fetch -q --depth 1 origin tag v0.86.0
git -C "$WORK/netbird" checkout -q -f $NB_PIN && git -C "$WORK/netbird" clean -qfd
[ "$(git -C "$WORK/netbird" rev-parse HEAD)" = $NB_PIN ] || { echo "netbird checkout is not v0.86.0"; exit 1; }
git -C "$WORK/netbird" apply "$ROOT/tools/netbird-embed.patch"
# NetBird's daemon.proto and sing-box's own protocol file are both proto package "daemon" and both define
# daemon.LogLevel: Go's protobuf stops the app as the library loads. NetBird's is renamed, to a name of the same length
# so the compiled-in description needs no other change. The service it describes is never run here.
python3 - "$WORK/netbird/client/proto" <<'PY'
import pathlib, sys
proto = pathlib.Path(sys.argv[1])
pb, grpc = proto / "daemon.pb.go", proto / "daemon_grpc.pb.go"
text, package = pb.read_text(), r"\x12\x06daemon\x1a"
if text.count(package) != 1:
    sys.exit("NetBird's daemon.proto no longer reads as expected: check the rename of its package")
pb.write_text(text.replace(package, r"\x12\x06netbrd\x1a").replace(".daemon.", ".netbrd."))
grpc.write_text(grpc.read_text().replace('"/daemon.', '"/netbrd.').replace('"daemon.DaemonService"', '"netbrd.DaemonService"'))
PY
# Relative: an absolute path would end up in the built engine and differ between machines.
# NetBird's Rosenpass needs an old fork of circl that would replace circl for the whole engine, IVPN's Kyber-1024 too.
# Nothing here turns Rosenpass on, so the patch leaves it out and circl stays sing-box's.
go mod edit -replace github.com/netbirdio/netbird=../netbird \
  -replace github.com/mailru/easyjson=github.com/netbirdio/easyjson@v0.9.0
go get github.com/netbirdio/netbird@v0.86.0 github.com/libdns/route53@v1.6.3
go mod verify # NetBird's too
# NetBird's own fork of wireguard-go, apart from sing-box's.
patch_dependency github.com/netbirdio/wireguard-go netbird-wireguard-go
# Imported AmneziaWG peers use their own device on sing-box's socket.
go mod edit -require github.com/amnezia-vpn/amneziawg-go/v3@v3.1.20261221
patch_dependency github.com/amnezia-vpn/amneziawg-go/v3 amneziawg-go
export ANDROID_HOME=${ANDROID_HOME:-$HOME/Library/Android/sdk} ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-$HOME/Library/Android/sdk/ndk/28.2.13676358}
# gomobile needs a JDK; Android Studio ships one.
export JAVA_HOME=${JAVA_HOME:-"/Applications/Android Studio.app/Contents/jbr/Contents/Home"}
export PATH="$JAVA_HOME/bin:$PATH" # gomobile runs the javac it finds there
# These shape the engine too, and gomobile takes whatever it finds (the highest android-N platform).
grep -Fqx 'Pkg.Revision = 28.2.13676358' "$ANDROID_NDK_HOME/source.properties" || { echo "$ANDROID_NDK_HOME is not NDK 28.2.13676358"; exit 1; }
[ "$(ls "$ANDROID_HOME/platforms" | sed -n 's/^android-\([0-9]*\)$/\1/p' | sort -n | tail -1)" = 36 ] || { echo "android-36 must be the highest whole-numbered platform in $ANDROID_HOME"; exit 1; }
[[ $(javac -version 2>&1) = "javac 21."* ]] || { echo "$JAVA_HOME is not a JDK 21"; exit 1; }
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13 github.com/sagernet/gomobile/cmd/gobind@v0.1.13
for h in gomobile gobind; do
  go version -m "$BIN/$h" | grep -q "mod[[:space:]]*github.com/sagernet/gomobile[[:space:]]*v0.1.13" || { echo "$h in $BIN is not v0.1.13"; exit 1; }
done
# Every other version follows from the pinned go.mod files; this lets the bind record their checksums.
export GOFLAGS=-mod=mod
TAGS=with_gvisor,with_wireguard,with_utls,with_tailscale,ts_omit_logtail,ts_omit_cachenetmap,ts_omit_ssh,ts_omit_drive,ts_omit_taildrop,ts_omit_webclient,ts_omit_doctor,ts_omit_capture,ts_omit_kube,ts_omit_aws,ts_omit_synology,ts_omit_bird,with_openvpn,badlinkname,tfogo_checklinkname0,unbraid
# The engine's packages initialised once on this host, as the phone does when it loads the library: a panic there (two
# protocol files with one name, say) stops the build here instead of on a phone. The environment's own protobuf policy
# could let such a clash pass: left out.
out=$(env -u GOLANG_PROTOBUF_REGISTRATION_CONFLICT go test -count=1 -run '^TestProtoNames$' -tags "$TAGS" -ldflags -checklinkname=0 ./experimental/libbox 2>&1) || { echo "$out"; echo "engine init failed"; exit 1; }
# That is this host's build of the engine: a protocol file that only Android's holds would be missed, so none may be.
protos() {
  local all
  all=$(go list -deps -tags "$TAGS" -f '{{$p := .ImportPath}}{{range .GoFiles}}{{$p}}/{{.}}{{"\n"}}{{end}}' ./experimental/libbox) || return
  grep '\.pb\.go$' <<<"$all" | sort || true
}
host=$(protos)
phone=$(GOOS=android GOARCH=arm64 CGO_ENABLED=1 protos)
only=$(comm -13 <(echo "$host") <(echo "$phone"))
[ -z "$only" ] || { echo "$only"; echo "protocol files only Android's build holds: their names are not checked"; exit 1; }
# Build beside the real AAR and swap only on success: a failed bind truncates its output file.
OUT="$ROOT/app/libs/libbox.new.aar" # gomobile insists on the .aar suffix
# Go marks freed heap pages for lazy release on Android. Use madvdontneed=1 so Android
# stops counting them immediately instead of showing a huge app after heavy traffic until memory pressure.
"$BIN/gomobile" bind -o "$OUT" -target android/arm64 -androidapi 33 -javapkg=io.nekohasekai -libname=box -trimpath -buildvcs=false \
  -ldflags "-X github.com/sagernet/sing-box/constant.Version=1.14.7 -X github.com/netbirdio/netbird/version.version=0.86.0 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1,madvdontneed=1 -checklinkname=0 -s -w -extldflags=-Wl,--pack-dyn-relocs=relr -buildid=" \
  -tags "$TAGS" ./experimental/libbox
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
if [ "$CHECK" ]; then
  got=$(shasum -a 256 "$OUT" | cut -d' ' -f1)
  [ "$got" = "$want" ] || { echo "the engine built here ($got, left in $OUT) is not the committed one ($want)"; exit 1; }
fi
mv "$OUT" "$ROOT/app/libs/libbox.aar"
# The app build checks this: commit it with the change that needs the new engine.
[ "$CHECK" ] || (cd "$ROOT/app/libs" && shasum -a 256 libbox.aar > libbox.aar.sha256)
"$ROOT/tools/notices.sh"

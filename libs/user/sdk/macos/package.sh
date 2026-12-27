#!/bin/bash
set -euo pipefail
umask 022

payload=$1
version=$2
output=$3
if [[ $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
    echo "Building the KernelName macOS installer requires an Apple Silicon Mac." >&2
    exit 1
fi
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([-][0-9A-Za-z.-]+)?$ ]]; then
    echo "Invalid SDK package version $version" >&2
    exit 1
fi

source_dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/kernelname-sdk.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
install_root=/Library/Developer/KernelName/SDKs
identifier=org.kernelname.sdk
major=${version%%.*}
for driver in kernelname-cc kernelname-c++; do
    if [[ ! -x "$payload/bin/$major/$driver" ]]; then
        echo "Missing executable SDK driver $driver" >&2
        exit 1
    fi
done

mkdir "$work/path" "$work/scripts" "$work/apps"
printf '%s/bin/%s\n' "$install_root" "$major" > "$work/path/kernelname-sdk-$major"

templates="$work/xcode/build/$major/Xcode"
mkdir -p "$work/xcode/bin/$major" "$templates/KernelName.xcodeproj"
install -m 755 "$source_dir/kernelname-xcode" "$work/xcode/bin/$major/kernelname-xcode"
install -m 755 "$source_dir/xcode-build.sh" "$templates/kernelname-build"
install -m 644 "$source_dir/project.pbxproj" "$templates/KernelName.xcodeproj/project.pbxproj"
install -m 644 "$source_dir/../user_main.in" "$source_dir/../user_library.in" \
    "$source_dir/CMakeLists.txt" "$source_dir/KernelNameReferences.cmake" "$templates/"
sed -e "s|@SDK_ROOT@|$install_root|g" -e "s/@MAJOR@/$major/g" \
    "$source_dir/KernelName.xcconfig" > "$templates/KernelName.xcconfig"

render() {
    sed -e "s/@VERSION@/$version/g" -e "s/@MAJOR@/$major/g" \
        -e "s/@IDENTIFIER@/$identifier/g" -e "s|@SDK_ROOT@|$install_root|g" "$source_dir/$1"
}

render manage.sh | sed 's/@MODE@/uninstall/g' > "$payload/build/$major/uninstall"
render manage.sh | sed 's/@MODE@/upgrade/g' > "$work/scripts/preinstall"
chmod 755 "$payload/build/$major/uninstall" "$work/scripts/preinstall"
(cd "$payload" && find . -print) | sed 's|^\./||' | LC_ALL=C sort > "$work/scripts/api-files"

app="$work/apps/Uninstall KernelName SDK $major.app"
render Uninstall.applescript | osacompile -o "$app"
for key in CFBundleIdentifier CFBundleVersion CFBundleShortVersionString; do
    case $key in
        CFBundleIdentifier) value="$identifier.uninstall.$major" ;;
        CFBundleVersion) value=${version%%-*} ;;
        CFBundleShortVersionString) value=$version ;;
    esac
    action=-insert
    if plutil -type "$key" "$app/Contents/Info.plist" >/dev/null; then action=-replace; fi
    plutil "$action" "$key" -string "$value" "$app/Contents/Info.plist"
done
codesign --force --sign - "$app"
pkgbuild --analyze --root "$work/apps" "$work/components.plist"
plutil -replace 0.BundleIsRelocatable -bool false "$work/components.plist"
plutil -replace 0.BundleIsVersionChecked -bool false "$work/components.plist"
plutil -replace 0.BundleOverwriteAction -string upgrade "$work/components.plist"

pkgbuild --identifier "$identifier.api.$major" --version "$version" \
    --install-location "$install_root" --scripts "$work/scripts" --root "$payload" "$work/api.pkg"
pkgbuild --identifier "$identifier.path.$major" --version "$version" \
    --install-location /private/etc/paths.d --root "$work/path" "$work/path.pkg"
pkgbuild --identifier "$identifier.xcode.$major" --version "$version" \
    --install-location "$install_root" --root "$work/xcode" "$work/xcode.pkg"
pkgbuild --identifier "$identifier.uninstall.$major" --version "$version" \
    --install-location /Applications --root "$work/apps" \
    --component-plist "$work/components.plist" "$work/uninstall.pkg"

render Distribution.xml > "$work/Distribution.xml"
productbuild --distribution "$work/Distribution.xml" --package-path "$work" "$work/KernelName.pkg"
install -m 644 "$work/KernelName.pkg" "$output"

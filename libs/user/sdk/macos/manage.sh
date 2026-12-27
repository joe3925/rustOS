#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C

if [[ $EUID != 0 || ( "@MODE@" == upgrade && ${3:-} != / ) ]]; then
    echo "KernelName SDK requires administrator access to the startup volume." >&2
    exit 1
fi

sdk=@SDK_ROOT@
app="Uninstall KernelName SDK @MAJOR@.app"
features=(path xcode api)
if [[ "@MODE@" == uninstall ]]; then
    features+=(uninstall)
fi

for feature in "${features[@]}"; do
    receipt="@IDENTIFIER@.$feature.@MAJOR@"
    if ! pkgutil --pkg-info "$receipt" >/dev/null 2>&1; then
        continue
    fi
    case $feature in
        path) root=/private/etc/paths.d ;;
        xcode|api) root=$sdk ;;
        uninstall) root=/Applications ;;
    esac

    keep=/dev/null
    if [[ "@MODE@" == upgrade && $feature == api ]]; then
        keep="$(dirname "$0")/api-files"
    fi
    pkgutil --files "$receipt" | sed 's|^\./||' | sort | comm -23 - "$keep" | sort -r | while IFS= read -r entry; do
        case "/$entry/" in
            */../*|*/./*|*//*) continue ;;
        esac
        case "$feature:$entry" in
            path:kernelname-sdk-@MAJOR@) ;;
            xcode:bin/@MAJOR@/kernelname-xcode|xcode:build/@MAJOR@/Xcode|xcode:build/@MAJOR@/Xcode/*) ;;
            api:Include/@MAJOR@/*|api:Lib/@MAJOR@/*|api:bin/@MAJOR@/*|api:build/@MAJOR@/*) ;;
            api:Include/@MAJOR@|api:Lib/@MAJOR@|api:bin/@MAJOR@|api:build/@MAJOR@) ;;
            uninstall:"$app"|uninstall:"$app"/*) ;;
            *) continue ;;
        esac

        target="$root/$entry"
        if [[ -L $target || ! -e $target ]]; then
            continue
        fi
        parent=${target%/*}
        if [[ $(cd -P "$parent" && pwd) != "$parent" ]]; then
            echo "Unexpected symbolic link in $parent" >&2
            exit 1
        fi
        if [[ -d $target ]]; then
            rmdir "$target" 2>/dev/null || true
        elif [[ -f $target && ( $feature != path || $(cat "$target") == "$sdk/bin/@MAJOR@" ) ]]; then
            rm -f "$target"
        fi
    done
    if [[ "@MODE@" == uninstall ]]; then
        pkgutil --forget "$receipt" >/dev/null
    fi
done

if [[ "@MODE@" == uninstall ]]; then
    rmdir "$sdk"/{Include,Lib,bin,build} "$sdk" "${sdk%/*}" 2>/dev/null || true
fi

#!/bin/bash
set -euo pipefail

export PATH="${PATH:-/usr/bin:/bin}:/opt/homebrew/bin:/usr/local/bin:/Applications/CMake.app/Contents/bin"
if ! command -v cmake >/dev/null || ! command -v ninja >/dev/null; then
    echo "error: KernelName Xcode projects require CMake and Ninja. Run brew install cmake ninja." >&2
    exit 1
fi

arch=$1
if [[ $arch != x64 && $arch != arm64 ]]; then
    echo "error: Select the arm64 or x64 build configuration." >&2
    exit 1
fi
build="build/$arch"
if [[ ${2:-build} == clean ]]; then
    if [[ -f "$build/build.ninja" ]]; then
        cmake --build "$build" --target clean
    fi
    exit 0
fi

sdk=$(cd "$(dirname "$0")/.." && pwd)
cmake -S . -B "$build" -G Ninja \
    --toolchain "$sdk/kernelname.cmake" \
    -DKERNELNAME_ARCH="$arch" \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build "$build"

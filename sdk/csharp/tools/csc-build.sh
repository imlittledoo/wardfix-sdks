#!/bin/bash
# Builds the SDK, its tests, the conformance driver and the example on Windows without the .NET SDK, with the C# 5 compiler that
# comes with .NET Framework. With the .NET SDK use `dotnet build src/Wardfix.csproj` instead.
#
#   tools/csc-build.sh <packages> <out>
#
# <packages>: a folder with the two NuGet packages unpacked as NuGet itself does it:
#   <packages>/netstandard.library/2.0.3/build/netstandard2.0/ref/netstandard.dll
#   <packages>/bouncycastle.cryptography/2.7.0/lib/netstandard2.0/BouncyCastle.Cryptography.dll
# <out>: where the programs go. Each runs on .NET Framework 4.7.2 or later directly, and on .NET 8 with
#   dotnet exec --runtimeconfig <out>/<program>.runtimeconfig.json <out>/<program>.exe
set -e
here="$(cd "$(dirname "$0")/.." && { pwd -W 2>/dev/null || pwd; })"
packages="$1"; out="$2"
[ -n "$packages" ] && [ -n "$out" ] || { echo "usage: $0 <packages> <out>" >&2; exit 2; }
mkdir -p "$out"
if command -v cygpath >/dev/null; then packages="$(cygpath -m "$packages")"; out="$(cygpath -m "$out")"; fi # csc reads C:/ paths only
csc="${CSC:-C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe}"
netstandard="$packages/netstandard.library/2.0.3/build/netstandard2.0/ref/netstandard.dll"
bouncy="$packages/bouncycastle.cryptography/2.7.0/lib/netstandard2.0/BouncyCastle.Cryptography.dll"
mkdir -p "$out"
cp "$bouncy" "$out/"
for name in WardfixTests WardfixDriver WardfixExample; do
    printf '%s' '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}' > "$out/$name.runtimeconfig.json"
done

# build <name> <library|exe> <sources...>: the response file keeps the paths with spaces whole
build() {
    local name="$1" target="$2"; shift 2
    local extension=exe; [ "$target" = library ] && extension=dll
    local rsp="$out/$name.rsp"
    {
        echo /nologo; echo /nostdlib+; echo /optimize+; echo /warn:4; echo /utf8output; echo "/target:$target"
        echo "/out:\"$out/$name.$extension\""
        [ "$target" = library ] && echo "/doc:\"$out/$name.xml\""
        echo "/r:\"$netstandard\""; echo "/r:\"$bouncy\""
        [ -n "$with" ] && echo "/r:\"$with\""
        for f in "$@"; do echo "\"${f//\//\\}\""; done
    } > "$rsp"
    MSYS2_ARG_CONV_EXCL='*' "$csc" /noconfig "@$rsp"
}

src=("$here"/src/*.cs)
build Wardfix library "${src[@]}"
build WardfixTests exe "${src[@]}" "$here/driver/Vectors.cs" "$here"/tests/*.cs
build WardfixDriver exe "${src[@]}" "$here"/driver/*.cs
# The example sees only what every program sees: the public part of Wardfix.dll.
[ -z "$(ls "$here"/example/*.cs 2>/dev/null)" ] || with="$out/Wardfix.dll" build WardfixExample exe "$here"/example/*.cs
echo "built in $out"

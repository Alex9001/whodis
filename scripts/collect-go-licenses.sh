#!/bin/sh

set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: collect-go-licenses.sh <output-directory>" >&2
    exit 2
fi

destination=$1
while [ "$destination" != / ] && [ "${destination%/}" != "$destination" ]; do
    destination=${destination%/}
done
case "$destination" in
    ''|/|.|..|*/.|*/..) echo "collect-go-licenses: expected a named output directory" >&2; exit 2 ;;
esac
mkdir -p -- "$(dirname -- "$destination")"
work_dir=$(mktemp -d "$(dirname -- "$destination")/.whodis-go-licenses.XXXXXX")
output_dir="$work_dir/licenses"
mkdir "$output_dir"
cleanup() {
    if [ -e "$work_dir/previous" ] && [ ! -e "$destination" ]; then
        mv -- "$work_dir/previous" "$destination" || return 1
    fi
    rm -rf -- "$work_dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd)
index_file="$output_dir/MODULES.txt"
missing_file="$output_dir/.missing"
rm -f "$missing_file"
tab=$(printf '\t')

printf '%s\n\n' \
    'Go module license material bundled with Whodis.' \
    'Exact dependency versions are recorded in v2/go.mod, v2/go.sum, and the release SBOM.' \
    > "$index_file"

go -C "$repo_root/v2" mod download
go -C "$repo_root/v2" list -buildvcs=false -deps -f '{{with .Module}}{{if and (not .Main) .Dir}}{{.Path}}{{"\t"}}{{.Dir}}{{end}}{{end}}' \
    ./cmd/whodis ./cmd/whodis-gui-engine > "$work_dir/modules"
sort -u "$work_dir/modules" > "$work_dir/sorted"
while IFS="$tab" read -r module module_dir; do
    [ -n "$module" ] && [ -d "$module_dir" ] || continue
    safe_module=$(printf '%s' "$module" | tr '/@:' '___')
    found=false
    copied=
    for source in \
        "$module_dir"/LICENSE "$module_dir"/LICENSE.* \
        "$module_dir"/LICENCE "$module_dir"/LICENCE.* \
        "$module_dir"/COPYING "$module_dir"/COPYING.* \
        "$module_dir"/NOTICE "$module_dir"/NOTICE.*; do
        [ -f "$source" ] || continue
        filename="${safe_module}-$(basename "$source")"
        cp -f "$source" "$output_dir/$filename"
        copied="${copied} ${filename}"
        found=true
    done
    if [ "$found" = true ]; then
        printf '%s:%s\n' "$module" "$copied" >> "$index_file"
    else
        printf '%s\n' "$module" >> "$missing_file"
    fi
done < "$work_dir/sorted"

if [ -f "$missing_file" ]; then
    echo "collect-go-licenses: no root license file found for:" >&2
    sed 's/^/  /' "$missing_file" >&2
    exit 1
fi

license_count=0
for license_file in "$output_dir"/*; do
    [ -f "$license_file" ] || continue
    [ "$license_file" = "$index_file" ] && continue
    license_count=$((license_count + 1))
done
[ "$license_count" -gt 0 ] || {
    echo "collect-go-licenses: no dependency licenses were collected" >&2
    exit 1
}

if [ -e "$destination" ]; then
    mv -- "$destination" "$work_dir/previous"
fi
mv -- "$output_dir" "$destination"
echo "Collected ${license_count} Go dependency license files in $destination"

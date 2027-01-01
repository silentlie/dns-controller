#!/bin/sh
set -eu
template=$(pwd)/sw.template.js
cd "${1:-dist}"
set -- pwa/globe.svg pwa/public-sans.woff2 pwa/obsidian-180.png pwa/obsidian-192.png pwa/obsidian-512.png pwa/manifest.webmanifest pwa/offline.html ./*.css ./*.js ./*.wasm
assets=''
for file do
    [ "$file" != ./sw.js ] || continue
    test -s "$file"
    assets="$assets\"/${file#./}\","
done
version=$(sha256sum "$template" index.html pwa/* ./*.css ./*.wasm $(find . -maxdepth 1 -name '*.js' ! -name sw.js | sort) | sha256sum | cut -d' ' -f1)
sed -e "s/__VERSION__/$version/" -e "s|__ASSETS__|[${assets%,}]|" "$template" > sw.js

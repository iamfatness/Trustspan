#!/usr/bin/env bash
set -euo pipefail

repository=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
goal=org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
command=(mvn -B -ntp -f "$repository/java/pom.xml")

# A restored Maven repository can supply the pinned dependencies without contacting Central.
if output=$("${command[@]}" -o "$goal" 2>&1); then
  printf '%s\n' "$output"
  exit 0
fi
echo "The local Maven repository could not resolve all dependencies offline. Resolving from Maven Central."

log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
for attempt in 1 2 3; do
  if "${command[@]}" -U "$goal" |& tee "$log"; then
    exit 0
  fi
  if [[ "$attempt" == 3 ]] || ! grep -Eq 'status code: 429|Too Many Requests' "$log"; then
    exit 1
  fi
  sleep "$((attempt * 15))"
done

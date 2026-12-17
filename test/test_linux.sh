#!/bin/sh
# Runs the Linux command on fake sysfs folders.
set -e
cd "$(dirname "$0")"
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir "$d/stick" "$d/combo" "$d/cut" "$d/second"

# Octal bytes: device descriptor (781:5567) up to bNumConfigurations, then that count.
dev='\022\001\000\002\000\000\000\100\201\007\147\125\000\001\001\002\003'
stor='\011\004\000\000\000\010\006\120\000'
kbd='\011\004\001\000\000\003\001\001\000'
cfg1='\011\002\022\000\001\001\000\200\144'  # 18 bytes, one interface
cfg2='\011\002\033\000\002\001\000\200\144'  # 27 bytes, two interfaces

printf "$dev\\001$cfg1$stor" > "$d/stick/descriptors"
printf 'San\033[2JDisk\n' > "$d/stick/manufacturer"
printf "$dev\\001$cfg2$stor$kbd" > "$d/combo/descriptors"
printf "$dev\\002$cfg1$stor" > "$d/cut/descriptors"
printf "$dev\\002$cfg1$stor$cfg1$kbd" > "$d/second/descriptors"

expect() {  # folder, text that must appear
    out=$(../linux/portsniff "$d/$1")
    case $out in *"$2"*) echo "ok   linux: $1: $2" ;; *) echo "FAIL linux: $1: $2"; echo "$out"; exit 1 ;; esac
}
expect stick 'device   0781:5567'
expect stick 'verdict  NOTE'
expect stick '[OK] plain mass storage only'
expect stick '"San?[2JDisk"'
expect combo 'verdict  DANGER'
expect second 'verdict  DANGER'
expect cut 'only 1 could be checked'
expect cut 'verdict  WARNING'
if ../linux/portsniff "$d/nothing" 2>/dev/null; then echo "FAIL linux: missing device"; exit 1; fi
echo "ok   linux: missing device is an error"

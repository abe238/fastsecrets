#!/bin/bash
# export: the gate refuses agents and non-terminals; the writer produces a CSV and an
# .xlsx that a real parser reads back value for value.
. "$(dirname "$0")/lib.sh"
mk_store
printf '%s' 'tricky,"quoted" <&> =1+1' | S set TRICKY --scope mac >/dev/null 2>&1
printf 'temp' | S set TEMP --scope mac --ttl 1h >/dev/null 2>&1
printf 'pw,with "quotes"' | S login set site.example --user 'u<ser>' --url https://x.example --note 'n&ote' >/dev/null 2>&1

# ---- the gate ----
rc "no file is a usage error" 2 S export
rc "an unknown extension is a usage error" 2 S export "$T/x.txt"
out="$(FASTSECRETS_AGENT=1 "$FS" export "$T/a.csv" 2>&1)"; r=$?
eq "an agent shell is refused" "$r" "1"
has "and told why" "$out" "AI agent"
no "and nothing was written" test -e "$T/a.csv"
out="$(S export "$T/b.csv" </dev/null 2>&1)"; r=$?
eq "no terminal is refused" "$r" "1"
has "and told why" "$out" "needs a terminal"
no "and nothing was written" test -e "$T/b.csv"
: >"$T/exists.csv"
no "an existing file is never overwritten" S export "$T/exists.csv"

# ---- the writer ----
W="$BIN/_fastsecrets-export-write"
yes "csv of secrets" "$W" "$T/s.csv"
yes "csv of logins" "$W" "$T/l.csv" --logins
yes "xlsx" "$W" "$T/all.xlsx"
eq "the csv is private" "$(ls -l "$T/s.csv" | cut -c1-10)" "-rw-------"
eq "the xlsx is private" "$(ls -l "$T/all.xlsx" | cut -c1-10)" "-rw-------"
no "the writer never overwrites either" "$W" "$T/s.csv"
eq "no partial file is left" "$(find "$T" -maxdepth 1 -name '*partial*' | wc -l | tr -d ' ')" "0"

cat >"$T/read.py" <<'PY'
import csv, sys, zipfile, xml.etree.ElementTree as ET
kind, path = sys.argv[1], sys.argv[2]
if kind == "csv":
    for row in csv.reader(open(path, newline="", encoding="utf-8")):
        print("\x1f".join(row))
else:
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    z = zipfile.ZipFile(path)
    assert z.testzip() is None
    assert z.namelist()[0] == "[Content_Types].xml"
    for part in ("[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels"):
        ET.fromstring(z.read(part))
    sheet = ET.fromstring(z.read("xl/worksheets/sheet%s.xml" % sys.argv[3]))
    for row in sheet.iter("{%s}row" % ns["m"]):
        print("\x1f".join((c.find("m:is/m:t", ns).text or "") for c in row.findall("m:c", ns)))
PY
us="$(printf '\037')"
rows="$(python3 -I "$T/read.py" csv "$T/s.csv")"
has "csv header" "$rows" "NAME${us}VALUE${us}SCOPE${us}EXPIRES"
has "csv carries a plain value" "$rows" "ALPHA${us}alpha-value-1${us}all${us}"
has "csv carries commas, quotes and markup exactly" "$rows" "TRICKY${us}tricky,\"quoted\" <&> =1+1${us}mac"
eq "csv has every secret" "$(printf '%s\n' "$rows" | tail -n +2 | wc -l | tr -d ' ')" "$(S list | tail -n +2 | wc -l | tr -d ' ')"
has "csv shows the time limit" "$(printf '%s\n' "$rows" | grep '^TEMP')" "20"
rows="$(python3 -I "$T/read.py" csv "$T/l.csv")"
has "logins csv" "$rows" "site.example${us}u<ser>${us}pw,with \"quotes\"${us}https://x.example${us}n&ote${us}mac"
rows="$(python3 -I "$T/read.py" xlsx "$T/all.xlsx" 1)"
has "xlsx secrets sheet header" "$rows" "NAME${us}VALUE${us}SCOPE${us}EXPIRES"
has "xlsx carries markup characters exactly" "$rows" "TRICKY${us}tricky,\"quoted\" <&> =1+1${us}mac"
eq "xlsx has every secret" "$(printf '%s\n' "$rows" | tail -n +2 | wc -l | tr -d ' ')" "$(S list | tail -n +2 | wc -l | tr -d ' ')"
rows="$(python3 -I "$T/read.py" xlsx "$T/all.xlsx" 2)"
has "xlsx logins sheet" "$rows" "site.example${us}u<ser>${us}pw,with \"quotes\"${us}https://x.example${us}n&ote${us}mac"
no "an export with nothing in it fails" "$W" "$T/none.csv" --scope nosuch
no "and writes no file" test -e "$T/none.csv"
yes "--scope limits it" "$W" "$T/only.csv" --scope all
hasnt "the other scope is left out" "$(cat "$T/only.csv")" "GAMMA"
has "an export is logged" "$(cat "$T/state/access.log")" "export"
if command -v unzip >/dev/null 2>&1; then yes "unzip accepts the workbook" unzip -tq "$T/all.xlsx"; fi

# A damaged scope this machine is listed for stops the export: a backup that leaves a scope
# out is a loss. No file is written.
cp "$FASTSECRETS_DIR/store/mac.env.age" "$T/mac.keep"
printf 'not a store file\n' >"$FASTSECRETS_DIR/store/mac.env.age"
for x in csv xlsx; do
  out="$("$W" "$T/damaged.$x" 2>&1 >"$T/damaged.out")"; r=$?
  eq "a damaged scope stops the $x export" "$r" "1"
  has "it says which file" "$out" "fastsecrets export: $FASTSECRETS_DIR/store/mac.env.age: not an age file"
  eq "nothing on standard output" "$(wc -c <"$T/damaged.out" | tr -d ' ')" "0"
  no "and writes no $x file" test -e "$T/damaged.$x"
done
cp "$T/mac.keep" "$FASTSECRETS_DIR/store/mac.env.age"
finish

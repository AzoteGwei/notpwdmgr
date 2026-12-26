#!/bin/bash
# The translations in po/: one <language>.po for each, UTF-8, made from the
# English sentences in tr() and trn() in src/.
#   tools/po.sh extract     prints every sentence, as a .pot file
#   tools/po.sh merge       brings all po/*.po up to date with src/, takes in
#                           po/parts/<name>.<language>.po and deletes those parts.
#                           An existing translation wins over one from a part
#   tools/po.sh check       fails when a sentence has no translation, when a
#                           translation cannot fit, or when src/ has Chinese in it
#   tools/po.sh languages   prints the codes; Meson asks for them
# A new language needs one file and no other change:
#   tools/po.sh extract > po/ja.po     then fill in its header and the translations
# Meson compiles po/*.po to .mo files. Its own targets notpwdmgr-pot and
# notpwdmgr-update-po do not know our options: use this script.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C.UTF-8

extract() {
    # Reads //TRANSLATORS: comments, and knows that wxString::Format gets the result.
    find src -name '*.[ch]pp' | sort |
        xgettext --files-from=- --from-code=UTF-8 --language=C++ --output=- --no-wrap --add-location=file \
            --keyword --keyword=tr --keyword=trn:1,2 --keyword=wxTRANSLATE --add-comments=TRANSLATORS: \
            --flag=wxString::Format:1:c-format --flag=tr:1:pass-c-format --flag=trn:1:pass-c-format --flag=trn:2:pass-c-format \
            --package-name=notpwdmgr |
        sed '/^"POT-Creation-Date:/d; s/^\("Content-Type: .*charset=\)CHARSET/\1UTF-8/' > "$work/src.pot"
    msgcat --use-first --no-wrap --add-location=file "$work/src.pot" po/toolkit.pot
}

merge() {
    local po lang part parts
    extract > "$work/all.pot"
    for po in po/*.po; do
        lang=$(basename "$po" .po)
        mapfile -t parts < <(find po/parts -name "*.$lang.po" 2>/dev/null | sort)
        for part in "${parts[@]}"; do with_header "$part" "$po" > "$work/$(basename "$part")"; done
        msgcat --use-first --no-wrap "$po" "${parts[@]/#*\//$work/}" > "$work/$lang.po"
        # Guesses from similar sentences would only have to be found and corrected.
        msgmerge --quiet --no-fuzzy-matching --no-wrap --add-location=file --sort-by-file "$work/$lang.po" "$work/all.pot" |
            msgattrib --no-obsolete --no-wrap | sed '/^"POT-Creation-Date:/d' > "$work/new.po"
        cat "$work/new.po" > "$po"
        [ ${#parts[@]} = 0 ] || rm "${parts[@]}"
        echo "$po: $(msgfmt --statistics -o /dev/null "$po" 2>&1)"
    done
}

# A part may come without a header, and then gettext would not know its encoding.
with_header() {
    if msgcat "$1" 2> /dev/null | grep -q '^"Content-Type:.*UTF-8'; then cat "$1"
    else msgattrib --only-translated --no-wrap "$2" | sed '/^$/,$d'; echo; cat "$1"; fi
}

check() {
    local po failed=0
    extract > "$work/all.pot"
    for po in po/*.po; do
        # msgcmp: every sentence is there, translated and not fuzzy.
        msgcmp "$po" "$work/all.pot" || failed=1
        # The warnings are about names and dates that Git knows better.
        msgfmt --check -o /dev/null "$po" 2> "$work/said" || failed=1
        grep -v 'warning: header field' "$work/said" >&2 || true
    done
    if compgen -G 'po/parts/*.po' > /dev/null; then
        echo "po/parts/ has translations that are not in the catalogue yet: run tools/po.sh merge" >&2; failed=1
    fi
    python3 tools/check_text.py src po/*.po || failed=1
    [ $failed = 0 ] && echo "$(grep -c '^msgid ' "$work/all.pot") sentences, languages: $(languages | xargs)"
    return $failed
}

languages() { find po -maxdepth 1 -name '*.po' -printf '%f\n' | sed 's/\.po$//' | sort; }

case ${1:-} in
extract|merge|check) work=$(mktemp -d); trap 'rm -rf "$work"' EXIT; "$1" ;;
languages) languages ;;
*) sed -n '2,17s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac

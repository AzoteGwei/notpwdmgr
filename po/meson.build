# Every .po file is a language. tools/po.sh says how to add one; run
# "meson setup --reconfigure" afterwards, because Meson looks for them only then.
languages = run_command(files('../tools/po.sh'), 'languages', check: true).stdout().split()
i18n = import('i18n')
# To <build folder>/po/<language>/LC_MESSAGES/notpwdmgr.mo; the program looks there too.
catalogues = i18n.gettext('notpwdmgr', languages: languages, install_dir: pkgdata / 'locale')[0]

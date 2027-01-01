project('notpwdmgr', 'cpp',
  version: '0.2.0-rc.2',
  license: 'BSD-3-Clause',
  meson_version: '>=1.3.0',
  default_options: ['cpp_std=c++23', 'warning_level=2', 'buildtype=release', 'b_pie=true', 'b_lto=false'])

cxx = meson.get_compiler('cpp')
static_deps = get_option('static_deps')
sanitizing = get_option('b_sanitize') != 'none'

# OpenSSF "Compiler Options Hardening Guide for C and C++". Meson adds
# -D_GLIBCXX_ASSERTIONS and -O itself, and -Wl,--as-needed.
hardening = ['-Wformat=2', '-Werror=switch', '-Wimplicit-fallthrough', '-Werror=format-security',
  '-fstack-protector-strong', '-fstack-clash-protection', '-fcf-protection=full',
  '-ftrivial-auto-var-init=zero', '-fno-delete-null-pointer-checks', '-fno-strict-overflow']
if get_option('buildtype') != 'debug' and not sanitizing
  hardening += ['-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=3']
endif
add_project_arguments(cxx.get_supported_arguments(hardening), language: 'cpp')
if get_option('fuzz')
  if cxx.get_id() != 'clang' or not sanitizing or get_option('allocator') != 'system'
    error('fuzz needs clang, -Db_sanitize=address,undefined and -Dallocator=system')
  endif
  add_project_arguments('-fsanitize=fuzzer-no-link', '-fno-sanitize-recover=all', language: 'cpp')
endif
add_project_link_arguments('-Wl,-z,relro,-z,now,-z,noexecstack', language: 'cpp')

wx = dependency('wxwidgets', version: '>=3.2', modules: ['core', 'base'], static: static_deps)
gtk = dependency('gtk+-3.0')
fontconfig = dependency('fontconfig')
pangoft2 = dependency('pangoft2')      # part of Pango: tells it which fontconfig to use
# SQLCipher contains SQLite. Always this copy, because distributions have old
# versions, and one that cannot encrypt would only show when it is too late.
sqlcipher = subproject('sqlcipher', default_options: {'static_crypto': static_deps})
sqlite = sqlcipher.get_variable('sqlcipher_dep')
crypto = sqlcipher.get_variable('crypto')   # libcrypto, which SQLCipher needs
if static_deps
  # From subprojects/zlib.wrap, never the distribution's copy: same version everywhere.
  zlib = subproject('zlib').get_variable('zlib_dep')
  add_project_link_arguments('-static-libstdc++', '-static-libgcc', language: 'cpp')
else
  zlib = dependency('zlib')
endif
libm = cxx.find_library('m', required: false)

# Icons without wx: the packs that come with the program, and those of the user.
icons = static_library('npwicons', 'src/icon_name.cpp', 'src/icon_pack.cpp', 'src/svg_check.cpp', dependencies: [sqlite, zlib])
icons_dep = declare_dependency(link_with: icons, include_directories: 'src', dependencies: [sqlite, zlib])

# Our own code wipes its secrets itself, in every build. An allocator that wipes
# is a second layer, for the copies inside GTK and other libraries.
allocator_name = get_option('allocator')
if sanitizing and allocator_name != 'system'
  error('The sanitizers bring their own malloc: use -Dallocator=system with -Db_sanitize')
endif
if allocator_name == 'mimalloc'
  mimalloc = dependency('mimalloc')
  # link_whole: nothing refers to malloc by a name the linker would look up here.
  # no-builtin: the compiler must not reason about malloc inside malloc.
  wipe = static_library('alloc_wipe', 'src/alloc_wipe.cpp', dependencies: mimalloc, pic: true,
    cpp_args: ['-fno-builtin', '-fvisibility=default'])
  # The linker exports malloc because libc.so has one too. These two are only in
  # newer C libraries than the one we build with.
  allocator = declare_dependency(link_whole: wipe, dependencies: mimalloc,
    link_args: ['-Wl,--export-dynamic-symbol=free_sized', '-Wl,--export-dynamic-symbol=free_aligned_sized'])
  allocator_text = 'mimalloc ' + mimalloc.version()
elif allocator_name == 'hardened_malloc'
  allocator = dependency('hardened_malloc')
  allocator_text = 'hardened_malloc ' + allocator.version()
else
  allocator = dependency('', required: false)
  allocator_text = 'the malloc of the C library'
endif

core = static_library('npwcore', 'src/vault.cpp', 'src/vault_crypt.cpp', 'src/guard.cpp', 'src/save.cpp', 'src/wiped_memory.cpp', dependencies: [sqlite, zlib, libm])
core_dep = declare_dependency(link_with: core, include_directories: 'src', dependencies: [sqlite, zlib, libm])
otp_dep = declare_dependency(link_with: static_library('npwotp', 'src/otp.cpp'), include_directories: 'src')
otp_session_dep = declare_dependency(sources: files('src/otp_session.cpp'), dependencies: [otp_dep, core_dep])

# age runs as a separate program; see tools/fetch_programs.py.
age_lib = static_library('npwage', 'src/age.cpp', 'src/pipe.cpp')
age_dep = declare_dependency(link_with: age_lib, include_directories: 'src')

# sq runs as a separate program too, see tools/build-sq.sh; so does the
# ssh-keygen of the system.
pgp_dep = declare_dependency(link_with: static_library('npwpgp', 'src/pgp.cpp', 'src/sq_output.cpp', 'src/sq_process.cpp', 'src/pgp_packet.cpp', 'src/ssh_key.cpp', 'src/ssh_sig.cpp', link_with: [age_lib, core]),
  include_directories: 'src')
# What the nodes with keys contain, on top of both.
keys_dep = declare_dependency(link_with: static_library('npwkeys', 'src/keys.cpp', 'src/key_change.cpp', dependencies: [core_dep, pgp_dep]), dependencies: [core_dep, age_dep, pgp_dep])

# The Notepad without its window.
notepad_dep = declare_dependency(link_with: static_library('npwnotepad', 'src/notepad_keys.cpp', 'src/notepad_work.cpp', dependencies: [core_dep, keys_dep]), dependencies: [core_dep, keys_dep])

# The check of the program's own cosign signature. Without an identity the
# program gets a stub.
fs = import('fs')
identity = get_option('signing_identity')
issuer = get_option('signing_issuer')
if (identity == '') != (issuer == '')
  error('Set both signing_identity and signing_issuer, or neither. See DEVELOPMENT_SIGNING.md.')
endif
foreach line : fs.read('tools/trusted_root.lock').split('\n')
  if line.startswith('trusted_root.json ') and line.split(' ')[1] != fs.hash('src/trusted_root.json', 'sha256')
    error('src/trusted_root.json is not the file in tools/trusted_root.lock')
  endif
  if line.startswith('trusted_root.json ')
    trusted_root_commit = line.split('root-signing/')[1].substring(0, 12)
  endif
endforeach
signature_config = configure_file(input: 'src/signature_config.hpp.in', output: 'signature_config.hpp',
  configuration: {'TRUSTED_ROOT': fs.read('src/trusted_root.json')})
verify = static_library('npwverify', 'src/signature_verify.cpp', dependencies: [crypto, sqlite, libm])
verify_dep = declare_dependency(link_with: verify, include_directories: 'src', dependencies: [crypto, sqlite, libm])
if identity == ''
  signature = static_library('npwsignature', 'src/signature.cpp')
  signature_dep = declare_dependency(link_with: signature, include_directories: 'src')
else
  summary({'identity': identity, 'issuer': issuer}, section: 'Signature check')
  signature = static_library('npwsignature', 'src/signature.cpp', signature_config,
    cpp_args: ['-DNPW_SIGNING_IDENTITY="@0@"'.format(identity), '-DNPW_SIGNING_ISSUER="@0@"'.format(issuer)])
  signature_dep = declare_dependency(link_with: signature, dependencies: verify_dep)
endif

assets = get_option('assets')
programs = get_option('programs')
has_assets = fs.exists(assets / 'icons.db')
has_age = fs.exists(programs / 'age') and fs.exists(programs / 'age-keygen')
has_sq = fs.exists(programs / 'sq')
if static_deps and wx.version() != '3.2.12'
  error('Look up the versions of libpng, expat and PCRE2 in this wxWidgets, write them to src/components.hpp.in, then change this line')
endif
components = configure_file(input: 'src/components.hpp.in', output: 'components.hpp', configuration: {
  'VERSION': meson.project_version(),
  'WX': wx.version(),
  'OPENSSL': dependency('libcrypto', static: static_deps).version(),
  'ZLIB': zlib.version(),
  'MIMALLOC': allocator_name == 'mimalloc' ? allocator_text.split(' ')[1] : '',
  'HARDENED_MALLOC': allocator_name == 'hardened_malloc' ? allocator_text.split(' ')[1] : '',
  'GCC': cxx.version(),
  'TRUSTED_ROOT': trusted_root_commit,
  'HAS_MIMALLOC': (allocator_name == 'mimalloc').to_string(),
  'HAS_HARDENED_MALLOC': (allocator_name == 'hardened_malloc').to_string(),
  'STATIC': static_deps.to_string(),
  'CHECKS_ITSELF': (identity != '').to_string(),
  'HAS_ASSETS': has_assets.to_string(),
  'HAS_AGE': has_age.to_string(),
  'HAS_SQ': has_sq.to_string(),
})
# The texts for the About window, for a program that is started from here.
subdir('licenses')
pkgdata = get_option('datadir') / 'notpwdmgr'
notpwdmgr = executable('notpwdmgr',
  'src/app.cpp', 'src/assets.cpp', 'src/main_frame.cpp', 'src/tree_pane.cpp', 'src/page.cpp', 'src/node_page.cpp', 'src/notepad_page.cpp', 'src/notepad_people.cpp', 'src/notepad_store.cpp', 'src/edit_dialog.cpp', 'src/ui_common.cpp', 'src/gtk.cpp', 'src/fonts.cpp', 'src/messages.cpp', 'src/language.cpp',
  'src/session.cpp', 'src/vault_dialogs.cpp', 'src/lock_page.cpp', 'src/about.cpp', components,
  'src/otp_view.cpp', 'src/otp_editor.cpp', 'src/icon_catalogue.cpp', 'src/icon_picker.cpp',
  'src/key_words.cpp', 'src/key_panel.cpp', 'src/subkey_dialog.cpp', 'src/key_change_dialog.cpp', 'src/key_dialogs.cpp', 'src/keys_page.cpp', 'src/main_frame_keys.cpp',
  cpp_args: ['-DNPW_VERSION="@0@"'.format(meson.project_version())],
  dependencies: [allocator, core_dep, keys_dep, notepad_dep, age_dep, otp_dep, otp_session_dep, icons_dep, signature_dep, wx, gtk, fontconfig, pangoft2],
  install: true)

subdir('po')

# Fonts and icons. The program looks for them in ../share/notpwdmgr, then in ./data.
if has_assets
  foreach f : ['icons.db', 'NotoSans.ttf', 'NotoSansMono.ttf', 'NotoSansCJK-VF.ttc', 'TwemojiMozilla.ttf']
    install_data(assets / f, install_dir: pkgdata)
    fs.copyfile(assets / f)
  endforeach
else
  warning('No assets folder: run tools/fetch_assets.py. This build uses the system fonts.')
endif

# Separate programs, shipped as they are. This one looks for them in
# ../libexec/notpwdmgr, then for bundled-* beside itself.
bundled = []
if has_age
  foreach f : ['age', 'age-keygen']
    install_data(programs / f, install_dir: 'libexec/notpwdmgr', install_mode: 'rwxr-xr-x')
    bundled += fs.copyfile(programs / f, 'bundled-' + f)
  endforeach
else
  warning('No programs folder: run tools/fetch_programs.py. This build cannot use age.')
endif

bundled_sq = []
if has_sq
  install_data(programs / 'sq', install_dir: 'libexec/notpwdmgr', install_mode: 'rwxr-xr-x')
  bundled_sq += fs.copyfile(programs / 'sq', 'bundled-sq')
else
  warning('No sq in the programs folder: run tools/build-sq.sh. This build cannot use PGP.')
endif

test('cli-version', notpwdmgr, args: '--version')
test('cli-network', notpwdmgr, args: '--network-test')
test_age = executable('test_age', 'tests/test_age.cpp', dependencies: [core_dep, age_dep])
# Meson makes glibc overwrite freed memory, which would hide what we forgot to wipe.
test('age', test_age, depends: bundled, env: {'MALLOC_PERTURB_': '0'}, timeout: 120)
benchmark('age-500MB', test_age, args: '--large', depends: bundled, timeout: 600)
test_pgp = executable('test_pgp', 'tests/test_pgp.cpp', dependencies: [core_dep, pgp_dep])
test('pgp', test_pgp, depends: bundled_sq, env: {'MALLOC_PERTURB_': '0'}, timeout: 180)
benchmark('pgp-500MB', test_pgp, args: '--large', depends: bundled_sq, timeout: 600)
test('sq-output', executable('test_sq_output', 'tests/test_sq_output.cpp', dependencies: pgp_dep))
test('key-status', executable('test_key_status', 'tests/test_key_status.cpp', dependencies: notepad_dep))
test('keys', executable('test_keys', 'tests/test_keys.cpp', dependencies: [allocator, keys_dep]), depends: [bundled, bundled_sq], env: {'MALLOC_PERTURB_': '0'}, timeout: 180)
test('ssh-sig', executable('test_ssh_sig', 'tests/test_ssh_sig.cpp', dependencies: [core_dep, pgp_dep]), depends: bundled_sq, env: {'MALLOC_PERTURB_': '0'}, timeout: 60)
test_notepad = executable('test_notepad', 'tests/test_notepad.cpp', dependencies: notepad_dep)
test('notepad', test_notepad, args: meson.current_source_dir() / 'tests/data/pgp', depends: bundled + bundled_sq, env: {'MALLOC_PERTURB_': '0'}, timeout: 180)
benchmark('notepad-500MB', test_notepad, args: '--large', depends: bundled + bundled_sq, timeout: 600)
test('icons', executable('test_icons', 'tests/test_icons.cpp', dependencies: icons_dep), timeout: 120)
test('assets', executable('test_assets', 'tests/test_assets.cpp', 'src/assets.cpp', dependencies: [icons_dep, core_dep]), timeout: 120)
if get_option('fuzz')
  subdir('tests/fuzz')
endif
test('components', executable('test_components', 'tests/test_components.cpp', components, include_directories: 'src',
  cpp_args: '-DNPW_STATIC=' + (static_deps ? '1' : '0'), dependencies: [sqlite, crypto, zlib, wx]), args: meson.current_source_dir())
test('signature_off', executable('test_signature_off', 'tests/test_signature_off.cpp', 'src/signature.cpp', include_directories: 'src'))
# Built for an identity that has signed the small file in tests/data/sigstore.
beacon = 'https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main'
test('signature', executable('test_signature', 'tests/test_signature.cpp', 'src/signature.cpp', signature_config,
  cpp_args: ['-DNPW_SIGNING_IDENTITY="@0@"'.format(beacon), '-DNPW_SIGNING_ISSUER="https://token.actions.githubusercontent.com"'],
  dependencies: verify_dep), args: meson.current_source_dir() / 'tests/data/sigstore', timeout: 300)
executable('verify_bundle', 'tests/verify_bundle.cpp', 'src/signature.cpp', signature_config, dependencies: verify_dep, build_by_default: false)
test('vault', executable('test_vault', 'tests/test_vault.cpp', dependencies: [allocator, core_dep]), timeout: 120)
# Meson makes glibc fill freed blocks with a pattern, which would hide what our
# own code forgot to wipe.
test('wipe', executable('test_wipe', 'tests/test_wipe.cpp', dependencies: [allocator, core_dep]), timeout: 120,
  env: ['MALLOC_PERTURB_=0'])
test('crypt', executable('test_crypt', 'tests/test_crypt.cpp', dependencies: [allocator, core_dep]),
  args: sqlcipher.get_variable('command'), timeout: 300)
test('crypt_memory', executable('test_crypt_memory', 'tests/test_crypt_memory.cpp', dependencies: [allocator, core_dep, crypto]), timeout: 300,
  env: ['MALLOC_PERTURB_=0'])
if not sanitizing      # they replace the functions this tests
  test('alloc', executable('test_alloc', 'tests/test_alloc.cpp', dependencies: allocator,
    cpp_args: {'mimalloc': ['-DNPW_ALLOCATOR_WIPES', '-DNPW_REALLOC_WIPES'], 'hardened_malloc': ['-DNPW_ALLOCATOR_WIPES'], 'system': []}[allocator_name]),
    timeout: 120)
endif
test('messages', executable('test_messages', 'tests/test_messages.cpp', 'src/messages.cpp', 'src/language.cpp', dependencies: [core_dep, keys_dep, age_dep, pgp_dep, otp_dep, icons_dep, signature_dep, wx]),
  args: languages, depends: catalogues)
test('language', executable('test_language', 'tests/test_language.cpp', 'src/language.cpp', dependencies: wx), args: languages, depends: catalogues)
test('translations', files('tools/po.sh'), args: 'check')
test('otp', executable('test_otp', 'tests/test_otp.cpp', dependencies: otp_dep), timeout: 120)
test('otp_session', executable('test_otp_session', 'tests/test_otp_session.cpp', dependencies: otp_session_dep), timeout: 60)
test('icon_catalogue', executable('test_icon_catalogue', 'tests/test_icon_catalogue.cpp', 'src/icon_catalogue.cpp', 'src/assets.cpp',
  dependencies: [icons_dep, core_dep]), timeout: 60)
test('hostile', executable('test_hostile', 'tests/test_hostile.cpp', dependencies: core_dep), timeout: 300)
executable('make_demo', 'tests/make_demo.cpp', dependencies: core_dep, build_by_default: false)
executable('make_scan_vault', 'tests/make_scan_vault.cpp', dependencies: core_dep, build_by_default: false)
executable('make_keys_demo', 'tests/make_keys_demo.cpp', dependencies: notepad_dep, build_by_default: false)

install_data('packaging/notpwdmgr.desktop', install_dir: get_option('datadir') / 'applications')
install_data('packaging/notpwdmgr.png', install_dir: get_option('datadir') / 'icons/hicolor/256x256/apps')
install_data('LICENSE', install_dir: get_option('datadir') / 'licenses/notpwdmgr')
install_subdir('licenses', install_dir: get_option('datadir') / 'licenses/notpwdmgr/third-party', strip_directory: true, exclude_files: 'meson.build')

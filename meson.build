project('notpwdmgr', 'cpp',
  version: '0.2.0-dev',
  license: 'BSD-3-Clause',
  meson_version: '>=1.3.0',
  default_options: ['cpp_std=c++23', 'warning_level=2', 'buildtype=release', 'b_pie=true', 'b_lto=false'])

cxx = meson.get_compiler('cpp')
static_deps = get_option('static_deps')
sanitizing = get_option('b_sanitize') != 'none'

# OpenSSF "Compiler Options Hardening Guide for C and C++". Meson adds
# -D_GLIBCXX_ASSERTIONS and -O itself, and -Wl,--as-needed.
hardening = ['-Wformat=2', '-Wimplicit-fallthrough', '-Werror=format-security',
  '-fstack-protector-strong', '-fstack-clash-protection', '-fcf-protection=full',
  '-ftrivial-auto-var-init=zero', '-fno-delete-null-pointer-checks', '-fno-strict-overflow']
if get_option('buildtype') != 'debug' and not sanitizing
  hardening += ['-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=3']
endif
add_project_arguments(cxx.get_supported_arguments(hardening), language: 'cpp')
add_project_link_arguments('-Wl,-z,relro,-z,now,-z,noexecstack', language: 'cpp')

wx = dependency('wxwidgets', version: '>=3.2', modules: ['core', 'base'], static: static_deps)
gtk = dependency('gtk+-3.0')
fontconfig = dependency('fontconfig')
if static_deps
  sqlite = cxx.find_library('sqlite3', static: true)
  zlib = cxx.find_library('z', static: true)
  add_project_link_arguments('-static-libstdc++', '-static-libgcc', language: 'cpp')
else
  sqlite = dependency('sqlite3')
  zlib = dependency('zlib')
endif
libm = cxx.find_library('m', required: false)
allocator = get_option('allocator') == 'hardened_malloc' ? dependency('hardened_malloc') : dependency('', required: false)

# Icons without wx: the packs that come with the program, and those of the user.
icons = static_library('npwicons', 'src/icon_name.cpp', 'src/icon_pack.cpp', 'src/svg_check.cpp', dependencies: [sqlite, zlib])
icons_dep = declare_dependency(link_with: icons, include_directories: 'src', dependencies: [sqlite, zlib])

core = static_library('npwcore', 'src/vault.cpp', 'src/guard.cpp', dependencies: [sqlite, zlib, libm])
core_dep = declare_dependency(link_with: core, include_directories: 'src', dependencies: [sqlite, zlib, libm])

# age runs as a separate program; see tools/fetch_programs.py.
age_lib = static_library('npwage', 'src/age.cpp', 'src/pipe.cpp')
age_dep = declare_dependency(link_with: age_lib, include_directories: 'src')

# sq runs as a separate program too, see tools/build-sq.sh; so does the
# ssh-keygen of the system.
pgp_dep = declare_dependency(link_with: static_library('npwpgp', 'src/pgp.cpp', 'src/pgp_packet.cpp', 'src/ssh_sig.cpp', link_with: age_lib),
  include_directories: 'src')

pkgdata = get_option('datadir') / 'notpwdmgr'
executable('notpwdmgr',
  'src/app.cpp', 'src/assets.cpp', 'src/main_frame.cpp', 'src/edit_dialog.cpp', 'src/ui_common.cpp', 'src/gtk.cpp',
  cpp_args: '-DNPW_VERSION="@0@"'.format(meson.project_version()),
  dependencies: [allocator, core_dep, icons_dep, wx, gtk, fontconfig],
  install: true)

# Fonts and icons. The program looks for them in ../share/notpwdmgr, then in ./data.
assets = get_option('assets')
fs = import('fs')
if fs.exists(assets / 'icons.db')
  foreach f : ['icons.db', 'NotoSans.ttf', 'NotoSansMono.ttf', 'NotoSansCJK-VF.ttc', 'TwemojiMozilla.ttf']
    install_data(assets / f, install_dir: pkgdata)
    fs.copyfile(assets / f)
  endforeach
else
  warning('No assets folder: run tools/fetch_assets.py. This build uses the system fonts.')
endif

# Separate programs, shipped as they are. This one looks for them in
# ../libexec/notpwdmgr, then for bundled-* beside itself.
programs = get_option('programs')
bundled = []
if fs.exists(programs / 'age') and fs.exists(programs / 'age-keygen')
  foreach f : ['age', 'age-keygen']
    install_data(programs / f, install_dir: 'libexec/notpwdmgr', install_mode: 'rwxr-xr-x')
    bundled += fs.copyfile(programs / f, 'bundled-' + f)
  endforeach
else
  warning('No programs folder: run tools/fetch_programs.py. This build cannot use age.')
endif

bundled_sq = []
if fs.exists(programs / 'sq')
  install_data(programs / 'sq', install_dir: 'libexec/notpwdmgr', install_mode: 'rwxr-xr-x')
  bundled_sq += fs.copyfile(programs / 'sq', 'bundled-sq')
else
  warning('No sq in the programs folder: run tools/build-sq.sh. This build cannot use PGP.')
endif

test('vault', executable('test_vault', 'tests/test_vault.cpp', dependencies: core_dep), timeout: 120)
test_age = executable('test_age', 'tests/test_age.cpp', dependencies: [core_dep, age_dep])
# Meson makes glibc overwrite freed memory, which would hide what we forgot to wipe.
test('age', test_age, depends: bundled, env: {'MALLOC_PERTURB_': '0'}, timeout: 120)
benchmark('age-500MB', test_age, args: '--large', depends: bundled, timeout: 600)
test_pgp = executable('test_pgp', 'tests/test_pgp.cpp', dependencies: [core_dep, pgp_dep])
test('pgp', test_pgp, depends: bundled_sq, env: {'MALLOC_PERTURB_': '0'}, timeout: 180)
benchmark('pgp-500MB', test_pgp, args: '--large', depends: bundled_sq, timeout: 600)
test('ssh-sig', executable('test_ssh_sig', 'tests/test_ssh_sig.cpp', dependencies: [core_dep, pgp_dep]), timeout: 60)
test('icons', executable('test_icons', 'tests/test_icons.cpp', dependencies: icons_dep), timeout: 120)
test('assets', executable('test_assets', 'tests/test_assets.cpp', 'src/assets.cpp', dependencies: icons_dep), timeout: 120)
if get_option('fuzz')
  subdir('tests/fuzz')
endif
executable('make_demo', 'tests/make_demo.cpp', dependencies: core_dep, build_by_default: false)

install_data('packaging/notpwdmgr.desktop', install_dir: get_option('datadir') / 'applications')
install_data('packaging/notpwdmgr.png', install_dir: get_option('datadir') / 'icons/hicolor/256x256/apps')
install_data('LICENSE', install_dir: get_option('datadir') / 'licenses/notpwdmgr')
install_subdir('licenses', install_dir: get_option('datadir') / 'licenses/notpwdmgr/third-party', strip_directory: true)

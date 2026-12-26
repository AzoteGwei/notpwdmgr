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
  allocator_text = 'C 庫自帶的 malloc'
endif

core = static_library('npwcore', 'src/vault.cpp', 'src/guard.cpp', 'src/wiped_memory.cpp', dependencies: [sqlite, zlib, libm])
core_dep = declare_dependency(link_with: core, include_directories: 'src', dependencies: [sqlite, zlib, libm])

pkgdata = get_option('datadir') / 'notpwdmgr'
executable('notpwdmgr',
  'src/app.cpp', 'src/assets.cpp', 'src/main_frame.cpp', 'src/edit_dialog.cpp', 'src/ui_common.cpp', 'src/gtk.cpp',
  cpp_args: ['-DNPW_VERSION="@0@"'.format(meson.project_version()), '-DNPW_ALLOCATOR="@0@"'.format(allocator_text)],
  dependencies: [allocator, core_dep, wx, gtk, fontconfig],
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

test('vault', executable('test_vault', 'tests/test_vault.cpp', dependencies: [allocator, core_dep]), timeout: 120)
# Meson makes glibc fill freed blocks with a pattern, which would hide what our
# own code forgot to wipe.
test('wipe', executable('test_wipe', 'tests/test_wipe.cpp', dependencies: [allocator, core_dep]), timeout: 120,
  env: ['MALLOC_PERTURB_=0'])
if not sanitizing      # they replace the functions this tests
  test('alloc', executable('test_alloc', 'tests/test_alloc.cpp', dependencies: allocator,
    cpp_args: {'mimalloc': ['-DNPW_ALLOCATOR_WIPES', '-DNPW_REALLOC_WIPES'], 'hardened_malloc': ['-DNPW_ALLOCATOR_WIPES'], 'system': []}[allocator_name]),
    timeout: 120)
endif
executable('make_demo', 'tests/make_demo.cpp', dependencies: core_dep, build_by_default: false)

install_data('packaging/notpwdmgr.desktop', install_dir: get_option('datadir') / 'applications')
install_data('packaging/notpwdmgr.png', install_dir: get_option('datadir') / 'icons/hicolor/256x256/apps')
install_data('LICENSE', install_dir: get_option('datadir') / 'licenses/notpwdmgr')
install_subdir('licenses', install_dir: get_option('datadir') / 'licenses/notpwdmgr/third-party', strip_directory: true)

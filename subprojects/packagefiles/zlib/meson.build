# zlib as one static library, without the gz* functions: they do file I/O,
# which the program has no use for.
project('zlib', 'c', version: '1.4', license: 'Zlib', meson_version: '>=1.3.0',
  default_options: ['warning_level=0'])

cc = meson.get_compiler('c')
# Hidden: GTK loads the system's libz for PNG files. Its calls must not end up
# in this copy, nor ours in that one.
args = ['-fvisibility=hidden', '-DHAVE_UNISTD_H', '-DHAVE_STDARG_H']
hardening = ['-fstack-protector-strong', '-fstack-clash-protection', '-fcf-protection=full',
  '-ftrivial-auto-var-init=zero', '-fno-delete-null-pointer-checks', '-fno-strict-overflow']
if get_option('buildtype') != 'debug' and get_option('b_sanitize') == 'none'
  hardening += ['-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=3']
endif

lib = static_library('z', 'adler32.c', 'compress.c', 'crc32.c', 'deflate.c', 'inffast.c',
  'inflate.c', 'inftrees.c', 'trees.c', 'uncompr.c', 'zutil.c',
  c_args: args + cc.get_supported_arguments(hardening), pic: true)
zlib_dep = declare_dependency(link_with: lib, include_directories: '.')

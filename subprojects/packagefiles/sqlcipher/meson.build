# SQLCipher as one static library. Options: https://sqlite.org/compile.html and
# the checks at the top of src/sqlcipher.c.
project('sqlcipher', 'c', version: '4.22.0', license: 'BSD-3-Clause AND blessing', meson_version: '>=1.3.0',
  default_options: ['warning_level=0'])

cc = meson.get_compiler('c')
crypto = dependency('libcrypto', version: '>=3.0', static: get_option('static_crypto'))
if get_option('static_crypto')
  # GTK may load the system's libcrypto into the same process: keep them apart.
  crypto = declare_dependency(dependencies: crypto, link_args: '-Wl,--exclude-libs,libcrypto.a')
endif

# What SQLCipher asks for. The MUTEXED form runs before any connection exists.
codec_args = ['-DSQLITE_HAS_CODEC', '-DSQLCIPHER_CRYPTO_OPENSSL', '-DSQLITE_THREADSAFE=1',
  '-DSQLITE_EXTRA_INIT=sqlcipher_extra_init', '-DSQLITE_EXTRA_INIT_MUTEXED=sqlcipher_extra_init',
  '-DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown']

args = codec_args + [
  '-DSQLCIPHER_OMIT_LOG',             # it logs to stderr, and to a file on request

  # Hidden: GTK's own libraries may load the system's libsqlite3. Their calls
  # must not end up in this copy, nor ours in theirs.
  '-fvisibility=hidden',

  # Defence against a library file made by an attacker, and against leftovers.
  '-DSQLITE_SECURE_DELETE',           # overwrite deleted content, also before any PRAGMA runs
  '-DSQLITE_TEMP_STORE=3',            # temporary tables never reach the disk, whatever a PRAGMA says
  '-DSQLITE_TRUSTED_SCHEMA=0',
  '-DSQLITE_DQS=0',                   # "x" is a name, never a string
  '-DSQLITE_OMIT_LOAD_EXTENSION',

  # The rest of the list SQLite recommends. Left out on purpose: THREADSAFE=0
  # (a wrong guess would corrupt data, and SQLCipher refuses it), OMIT_AUTOINIT
  # (needs a call to sqlite3_initialize) and USE_ALLOCA (would put content on
  # the stack, where the page cache's allocator cannot wipe it).
  '-DSQLITE_DEFAULT_MEMSTATUS=0',
  '-DSQLITE_LIKE_DOESNT_MATCH_BLOBS',
  '-DSQLITE_MAX_EXPR_DEPTH=0',
  '-DSQLITE_OMIT_DEPRECATED',
  '-DSQLITE_OMIT_PROGRESS_CALLBACK',
  '-DSQLITE_OMIT_SHARED_CACHE',
  '-DSQLITE_STRICT_SUBTYPE=1',

  '-DHAVE_FDATASYNC', '-DHAVE_ISNAN', '-DHAVE_LOCALTIME_R', '-DHAVE_USLEEP',
]
hardening = ['-fstack-protector-strong', '-fstack-clash-protection', '-fcf-protection=full',
  '-ftrivial-auto-var-init=zero', '-fno-delete-null-pointer-checks', '-fno-strict-overflow']
if get_option('buildtype') != 'debug' and get_option('b_sanitize') == 'none'
  hardening += ['-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=3']
endif

amalgamation = custom_target('amalgamation', output: ['sqlite3.c', 'sqlite3.h', 'shell.c'],
  input: 'amalgamate.sh', depend_files: 'VERSION',
  command: [find_program('sh'), '@INPUT@', meson.current_source_dir(), '@OUTDIR@', cc.cmd_array()])

deps = [crypto, cc.find_library('m', required: false), dependency('threads')]
lib = static_library('sqlcipher', amalgamation[0], amalgamation[1], c_args: args + cc.get_supported_arguments(hardening),
  dependencies: deps, pic: true)
sqlcipher_dep = declare_dependency(link_with: lib, sources: amalgamation[1], include_directories: '.',
  dependencies: deps, compile_args: '-DSQLITE_HAS_CODEC')   # declares sqlite3_key_v2

# The project's own command, for the tests. Not shipped. It calls functions that
# the library above leaves out, so it is a complete build of its own.
zlib = dependency('zlib', static: get_option('static_crypto'))      # for sqlar_uncompress
command = executable('sqlcipher', amalgamation, dependencies: [deps, zlib], build_by_default: false,
  c_args: codec_args + ['-DSQLITE_TEMP_STORE=2', '-DSQLITE_HAVE_ZLIB=1'])

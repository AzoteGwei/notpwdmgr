# SQLite as one static library. Options: https://sqlite.org/compile.html
project('sqlite3', 'c', version: '3.54.1', license: 'blessing', meson_version: '>=1.3.0',
  default_options: ['warning_level=0'])

cc = meson.get_compiler('c')
args = [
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
  # (a wrong guess would corrupt data, and the locks cost nothing here),
  # OMIT_AUTOINIT (needs a call to sqlite3_initialize) and USE_ALLOCA (would
  # put content on the stack, where the page cache's allocator cannot wipe it).
  '-DSQLITE_THREADSAFE=1',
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

lib = static_library('sqlite3', 'sqlite3.c', c_args: args + cc.get_supported_arguments(hardening),
  dependencies: [cc.find_library('m', required: false), dependency('threads')], pic: true)
sqlite3_dep = declare_dependency(link_with: lib, include_directories: '.',
  dependencies: [cc.find_library('m', required: false), dependency('threads')])

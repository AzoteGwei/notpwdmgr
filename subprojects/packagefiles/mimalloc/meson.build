# The upstream project builds with CMake. These are its flags for a release
# build of the static library as of v3.7.3, except:
#   no MI_MALLOC_OVERRIDE: src/alloc_wipe.cpp of the main project defines malloc
#     and free, so that it can wipe a block before mimalloc sees it;
#   no architecture flags, so that builds do not depend on the CPU;
#   no heap profiler.
project('mimalloc', 'c', version: '3.7.3', license: 'MIT',
  default_options: ['c_std=gnu11', 'warning_level=1', 'buildtype=release'])

lib = static_library('mimalloc', 'src/static.c',
  c_args: ['-DNDEBUG=1', '-DMI_DEBUG=0', '-DMI_STATIC_LIB', '-DMI_BUILD_RELEASE', '-DMI_CMAKE_BUILD_TYPE=release',
    '-DMI_HAS_UNISTDH=1', '-DMI_GUARDED=0', '-DMI_PROFILE=0',
    '-DMI_SECURE=@0@'.format(get_option('secure')),
    '-fvisibility=hidden', '-ftls-model=initial-exec', '-fno-builtin-malloc', '-Wno-unknown-pragmas'],
  include_directories: 'include', dependencies: dependency('threads'), pic: true)
mimalloc_dep = declare_dependency(link_with: lib, include_directories: 'include', dependencies: dependency('threads'))

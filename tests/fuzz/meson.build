# Every fuzzer is its own program: <name> <corpus folder> -max_total_time=60
if cxx.get_id() != 'clang'
  error('-Dfuzz=true needs clang: CC=clang CXX=clang++ meson setup ...')
endif
fuzz_args = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all', '-O1', '-g']

executable('fuzz_icon_pack', 'fuzz_icon_pack.cpp', '../../src/icon_pack.cpp', '../../src/icon_name.cpp', '../../src/svg_check.cpp',
  include_directories: '../../src', dependencies: [sqlite, zlib], cpp_args: fuzz_args, link_args: fuzz_args)

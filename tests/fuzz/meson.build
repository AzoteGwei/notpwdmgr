# Every fuzzer is its own program: <name> <corpus folder> -max_total_time=60
# meson.build of the project checks the compiler and instruments all code.
executable('fuzz_icon_pack', 'fuzz_icon_pack.cpp', dependencies: icons_dep, link_args: '-fsanitize=fuzzer', build_by_default: false)
executable('fuzz_vault', 'fuzz_vault.cpp', dependencies: core_dep, link_args: '-fsanitize=fuzzer', build_by_default: false)

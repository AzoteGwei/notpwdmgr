# The upstream project builds with make. This is config/light.mk as of
# 2026121600, with CONFIG_NATIVE off so that builds do not depend on the CPU.
project('hardened_malloc', 'c', 'cpp', version: '2026121600',
  default_options: ['c_std=c2x', 'cpp_std=c++17', 'warning_level=1'])

config = {
  'CONFIG_SEAL_METADATA': 'false',
  'ZERO_ON_FREE': 'true',
  'WRITE_AFTER_FREE_CHECK': 'false',
  'SLOT_RANDOMIZE': 'false',
  'SLAB_CANARY': 'true',
  'SLAB_QUARANTINE_RANDOM_LENGTH': '0',
  'SLAB_QUARANTINE_QUEUE_LENGTH': '0',
  'CONFIG_EXTENDED_SIZE_CLASSES': 'true',
  'CONFIG_LARGE_SIZE_CLASSES': 'true',
  'GUARD_SLABS_INTERVAL': '8',
  'GUARD_SIZE_DIVISOR': '2',
  'REGION_QUARANTINE_RANDOM_LENGTH': '256',
  'REGION_QUARANTINE_QUEUE_LENGTH': '1024',
  'REGION_QUARANTINE_SKIP_THRESHOLD': '33554432',
  'FREE_SLABS_QUARANTINE_RANDOM_LENGTH': '32',
  'CONFIG_CLASS_REGION_SIZE': '34359738368',
  'N_ARENA': '4',
  'CONFIG_STATS': 'false',
  'CONFIG_SELF_INIT': 'true',
  'CONFIG_LABEL_MEMORY': 'false',
}
args = ['-D_GNU_SOURCE', '-fno-plt', '-fvisibility=hidden']
foreach name, value : config
  args += '-D@0@=@1@'.format(name, value)
endforeach

lib = static_library('hardened_malloc',
  'chacha.c', 'h_malloc.c', 'memory.c', 'pages.c', 'random.c', 'util.c', 'new.cc',
  c_args: args, cpp_args: args + ['-fsized-deallocation'],
  include_directories: 'include', pic: true)
# link_whole: nothing refers to malloc by a name the linker would look up here.
hardened_malloc_dep = declare_dependency(link_whole: lib)

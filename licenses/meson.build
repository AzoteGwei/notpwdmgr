# Copies for a program that is started from the build folder.
fs.copyfile('../LICENSE', 'LICENSE')
foreach f : run_command('ls', check: true).stdout().split()
  if f.endswith('.txt')
    fs.copyfile(f)
  endif
endforeach

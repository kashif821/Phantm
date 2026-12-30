require 'digest'

def run(cmd, url)
  # system("comment")
  text = 'eval("string")'
  system "ls #{cmd}"
  Kernel.exec(cmd)
  result = `ls #{cmd}`
  percent = %x(ls #{cmd})
  Digest::MD5.hexdigest(text)
  eval(cmd)
  File.delete(path)
  IO.popen(cmd)
end

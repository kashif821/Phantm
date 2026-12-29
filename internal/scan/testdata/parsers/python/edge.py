import os, subprocess as sp
import hashlib
from urllib.request import (
    urlopen as fetch,
)
from os import (
    system as shell_out,
)
from . import relative_only
from .localmod import helper as local_helper

def run(cmd, url):
    # os.system("comment")
    text = "os.system('string')"
    os.system(cmd)
    sp.run(cmd, shell=True)
    shell_out(cmd)
    fetch(url)
    cursor.execute("select " + cmd)
    hashlib.md5(b"x")
    eval_sink = lambda x: eval(x)
    open("/etc/passwd")
    local_helper(cmd)

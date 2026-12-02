import argparse,getpass,secrets
from .main import db,digest
p=argparse.ArgumentParser();p.add_argument('username');p.add_argument('--role',choices=['admin','analyst','viewer'],default='analyst');a=p.parse_args()
pw=getpass.getpass('Password (12+ characters): ')
if len(pw)<12 or len(pw)>256: raise SystemExit('Invalid password length')
if pw!=getpass.getpass('Confirm password: '): raise SystemExit('Passwords differ')
salt=secrets.token_hex(16)
with db() as c: c.execute('INSERT INTO users VALUES(?,?,?,?)',(a.username,salt,digest(pw,salt),a.role))
print('User created')

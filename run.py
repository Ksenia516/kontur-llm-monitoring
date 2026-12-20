"""Изолированный учебный кластер. Не подключается к системному экземпляру."""
import os,sys,subprocess,shutil,secrets,webbrowser,threading,socket
from pathlib import Path
import psycopg2
from app.web import app
from app.db import USERS, PORT

base=Path(__file__).resolve().parent
root=Path(os.environ.get('LLM_HOME',base/'runtime')).resolve()
data=root/'data'
def binary(name):
    exe=name+('.exe' if os.name=='nt' else '')
    for folder in (os.getenv('PG_BIN'),r'C:\Program Files\PostgreSQL\16\bin','/usr/lib/postgresql/16/bin'):
        if folder and (Path(folder)/exe).is_file():
            return str(Path(folder)/exe)
    if shutil.which(exe): return exe
    sys.exit('Не найден PostgreSQL 16. Укажите PG_BIN по инструкции README.md.')

def run(name,*args,**kw):
    subprocess.run([binary(name),*map(str,args)],check=True,**kw)

def main():
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    fresh=not (data/'PG_VERSION').exists()
    if not fresh and not (root/'ready').exists():
        sys.exit('Незавершённая установка. См. README.md.')
    for port in (PORT,5080):
        with socket.socket() as s:
            try: s.bind(('127.0.0.1',port))
            except OSError:sys.exit(f'Порт {port} занят. См. README.md.')
    admin=secrets.token_urlsafe(24)
    if fresh:
        tmp=root/'init.pw'
        try:
            tmp.write_text(admin+'\n',encoding='ascii')
            run('initdb','-D',data,'-U','pr10_setup','-A','scram-sha-256','-E','UTF8','--locale=C','--pwfile='+str(tmp))
        finally: tmp.unlink(missing_ok=True)
    options=f"-h 127.0.0.1 -p {PORT} -c unix_socket_directories='' -c timezone=UTC -c password_encryption=scram-sha-256"
    run('pg_ctl','-D',data,'-l',root/'postgres.log','-o',options,'-w','start')
    try:
        if fresh:
            cfg=dict(host='127.0.0.1',port=PORT,user='pr10_setup',password=admin)
            setup=psycopg2.connect(dbname='postgres',**cfg)
            setup.autocommit=True
            setup.cursor().execute('CREATE DATABASE pr10')
            setup.close()
            env=dict(os.environ,PGPASSWORD=admin,PGCLIENTENCODING='UTF8')
            with (root/'install.log').open('wb') as log:
                for f in [*sorted((base/'sql').glob('0*.sql')),base/'checks/verify.sql']:
                    print(f.name,flush=True)
                    run('psql','-X','-v','ON_ERROR_STOP=1','-h','127.0.0.1','-p',PORT,'-U','pr10_setup','-d','pr10','-f',f,env=env,stdout=log,stderr=log)
            conn=psycopg2.connect(dbname='pr10',**cfg)
            creds={u:secrets.token_hex(5) for u in USERS}
            with conn:
                with conn.cursor() as cur:
                    from psycopg2 import sql
                    for u,p in creds.items():
                        cur.execute(sql.SQL("ALTER ROLE {} PASSWORD %s").format(sql.Identifier(u)),(p,))
            conn.close()
            (root/'accounts.txt').write_text(''.join(f'{u}  {p}\n' for u,p in creds.items()),encoding='ascii')
            (root/'admin.txt').write_text(admin,encoding='ascii')
            (root/'ready').touch()
        print('http://127.0.0.1:5080   |   Ctrl+C\n'+(root/'accounts.txt').read_text(),flush=True)
        if not os.getenv('NO_BROWSER'):threading.Timer(1.2,webbrowser.open,args=['http://127.0.0.1:5080']).start()
        app.run('127.0.0.1',5080,debug=False,use_reloader=False)
    finally:run('pg_ctl','-D',data,'-m','fast','-w','stop')
if __name__=='__main__':main()

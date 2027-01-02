"""Headless ATS queries and backup operations; returns JSON-serializable data."""
import contextlib
import hmac
import collections
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import zipfile
import ats_apps
import ats_background
import ats_gate
import ats_manage_runtime as runtime

LIMITS={'workers':[1,32],'max_memory_mb':[64,65536],'cpu_quota':[5,800]}

def service(a,args):
    return runtime.row(a,args.get('name',''))


def webhook_host(a):
    """The host an older setup's primary Local receives pushes at; '' everywhere else, where the Monitor receives them."""
    import ats_old_receiver
    node = ats_old_receiver.local()
    return node['webhook'] if node else ''


def settings(a):
    cfg=a._ats_load_config_file()
    main=cfg.get('main_domain',a.MAIN_DOMAIN)
    defaults=dict(runtime='python',branch='main',workers=min((os.cpu_count() or 1)*2+1,8),max_memory_mb=512,cpu_quota=50,container_port=8000)
    defaults.update(cfg.get('defaults') or {})
    return dict(storage_root=cfg.get('default_storage',a.DEFAULT_STORAGE),domains=cfg.get('domains') or [main],main_domain=main,
                defaults=defaults,cloudflare_config=cfg.get('cloudflare_config',a.CLOUDFLARE_CONFIG),cloudflared_service=cfg.get('cloudflared_service',a.CLOUDFLARED_SERVICE),
                service_user=a.SERVICE_USER,ats_home=a.ATS_HOME,webhook={'domain':webhook_host(a),'port':9999 if webhook_host(a) else None},gdrive={'remote':a.GDRIVE_REMOTE,'retention_days':a.GDRIVE_RETENTION_DAYS},limits=LIMITS)


def set_settings(a,args):
    if set(args)-{'storage_root','domains','main_domain','defaults','cloudflare_config','cloudflared_service'}:raise ValueError('Unknown settings field')
    with runtime.global_lock(a):
        old=settings(a);new=dict(old,**args);defaults=dict(old['defaults'],**args.get('defaults',{}));new['defaults']=defaults
        domains=new['domains']
        if not isinstance(domains,list) or not 1<=len(domains)<=50:raise ValueError('Save between 1 and 50 domains')
        domains=list(dict.fromkeys(a._check_domain_format(d) for d in domains))
        if new['main_domain'] not in domains:raise ValueError('main_domain must be one of the saved domains')
        new['storage_root']=runtime.safe_path(a.validate_storage(new['storage_root']))
        if set(defaults)-{'runtime','branch','workers','max_memory_mb','cpu_quota','container_port'}:raise ValueError('Unknown default field')
        if defaults['runtime'] not in ats_apps.RUNTIMES+('auto',):raise ValueError('Invalid default runtime')
        a.validate_branch(defaults['branch']);a.validate_workers(defaults['workers']);a.validate_memory(defaults['max_memory_mb']);a.validate_cpu(defaults['cpu_quota'])
        cp=defaults['container_port']
        if isinstance(cp,bool) or not isinstance(cp,int) or not 1<=cp<=65535:raise ValueError('Invalid container port')
        runtime.safe_path(new['cloudflare_config'])
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}',new['cloudflared_service']):raise ValueError('Invalid cloudflared service name')
        cfg=a._ats_load_config_file();cfg.update(default_storage=new['storage_root'],domains=domains,main_domain=new['main_domain'],defaults=defaults,cloudflare_config=new['cloudflare_config'],cloudflared_service=new['cloudflared_service'])
        if isinstance(cfg.get('tunnels'),list):
            # Settings' one config file and unit are the default tunnel's: keep the tunnel list saying the same.
            import ats_tunnels
            wanted=ats_tunnels.default_id(a,cfg)
            for t in cfg['tunnels']:
                if isinstance(t,dict) and t.get('id')==wanted:t.update(config=new['cloudflare_config'],service=new['cloudflared_service'])
        runtime.atomic(a.CONFIG_FILE,a.yaml.safe_dump(cfg,sort_keys=False))
        a.DEFAULT_STORAGE=new['storage_root'];a.BACKUP_DIR=os.path.join(a.DEFAULT_STORAGE,'backups');a.MAIN_DOMAIN=new['main_domain'];a.CLOUDFLARE_CONFIG=new['cloudflare_config'];a.CLOUDFLARED_SERVICE=new['cloudflared_service'];a.cloudflare=a.CloudflareManager(a.CLOUDFLARE_CONFIG)
        a.audit_log('SETTINGS_UPDATE','SYSTEM',{'fields':sorted(args)})
        return settings(a)


def command(argv,timeout=20):
    return subprocess.run(argv,capture_output=True,text=True,timeout=timeout,stdin=subprocess.DEVNULL)


def routes(a):
    try:
        with open(a.CLOUDFLARE_CONFIG) as f:value=a.yaml.safe_load(f) or {}
        return value.get('ingress',[])
    except (OSError,ValueError):return []


def states(names):
    """What systemd says of each service, in one question: one program for each of thirty made the list take seconds on a small server."""
    def ask(units):
        try:return [x.strip() for x in command(['systemctl','is-active',*units]).stdout.splitlines()]
        except (OSError,subprocess.SubprocessError):return []
    names=list(names);said=ask(names) if names else []
    if len(said)!=len(names):said=[(ask([n]) or [''])[0] for n in names]       # it refuses the whole question for one name it cannot read
    return dict(zip(names,said))


def summary(a,s,status=None):
    result={k:v for k,v in s.items() if k not in ('webhook_secret','private')}
    result['repo_url']=a.redact_repo_url(s['repo_url'])
    result['path']=a.get_service_path(s['storage_path'],s['name'])
    # The app's own gunicorn.conf.py decides its workers (see generate_systemd_service): the Workers setting does not apply then.
    result['own_gunicorn_config']=s.get('runtime')=='python' and os.path.isfile(os.path.join(result['path'],'gunicorn.conf.py'))
    if status is None:status=states([s['name']])[s['name']]
    result.update(status=status or 'unknown',healthy=status=='active',auto_update=bool(s.get('auto_update',1)),webhook_configured=bool(s.get('webhook_secret')),private=bool(ats_gate.known(s)))
    last=a.db.query('SELECT * FROM deployments WHERE service_name=? ORDER BY id DESC LIMIT 1',(s['name'],),fetch_one=True)
    result['last_deploy']=dict(last) if last else None
    return result


def read_env(a,s):
    directory,_=runtime.paths(a,s);path=Path(directory)/'.ats.docker.env'
    if not path.is_file() or path.is_symlink():return {}
    with path.open() as f:return dict(line.rstrip('\n').split('=',1) for line in f if '=' in line)


def detail(a,s):
    # "dirty" is about files of the repository that were changed here. What ATS and the app put beside them (venv, logs, .ats.env) is
    # not: an update keeps it, and counting it called every service changed.
    result=summary(a,s);directory,_=runtime.paths(a,s)
    def git(args):
        try:return runtime.user(a,['git']+args,directory,timeout=10)
        except Exception:return ''
    counts=git(['rev-list','--left-right','--count','HEAD...@{upstream}']).split()
    result['git']={'commit':git(['rev-parse','--short','HEAD']),'subject':git(['log','-1','--format=%s']),'branch':s.get('branch') or 'main','dirty':bool(git(['status','--porcelain','--untracked-files=no'])),'ahead':int(counts[0]) if counts and counts[0].isdigit() else 0,'behind':int(counts[1]) if len(counts)>1 and counts[1].isdigit() else 0}
    import ats_tunnels
    try:
        cf=ats_tunnels.for_service(a,s);own=ats_tunnels.routes_of(cf.config_path)
        t=getattr(cf,'tunnel',None);result['tunnel']={'id':t['id'],'name':t['name']} if t else None
    except ats_tunnels.TunnelError as error:
        own=[];result['tunnel']={'id':s.get('tunnel'),'name':None,'error':str(error)}
    found=next((r for r in own if r.get('hostname')==s['domain']),{})
    result['cloudflare']={'route_present':bool(found),'correct':ats_gate.right(a,s,found.get('service'))}
    backup=a.db.query('SELECT COUNT(*) AS n,MAX(timestamp) AS last FROM backups WHERE service_name=?',(s['name'],),fetch_one=True)
    result['backups']={'count':backup['n'],'last':backup['last']}
    mode=s.get('database_mode') or 'local'
    result['database']={'mode':mode,'path':runtime.paths(a,s)[1] if mode=='local' else None}
    import ats_old_receiver
    result['webhook']={**pushes(a,s),'url':'','secret':'',**ats_old_receiver.info(a,s['name'])}
    result['env']=read_env(a,s)
    result['docker']={'image':'ats-'+s['name']+':latest','container':'ats-'+s['name'],'container_port':s.get('container_port') or 8000} if s['runtime']=='docker' else None
    import ats_previews,ats_store
    result['app']=(ats_store.about(s) or {}).get('name')
    copy=ats_previews.find(a,s['name']) or {}
    result.update(test_copy_of=copy.get('parent'),expires=copy.get('expires'))
    if s['runtime']=='compose':
        import ats_compose
        result['compose']=ats_compose.containers(a,s)
    cfg=settings(a);result['defaults']=cfg['defaults'];result['limits']=LIMITS
    try:
        with open(a._unit_path(s['name'])) as f:result['unit_file']=f.read(262144)
    except OSError:result['unit_file']=''
    return result


def pushes(a,s):
    """What pushes did to a service here: the last ones, and whether they update it."""
    return {'name':s['name'],'branch':s.get('branch') or 'main','auto_update':bool(s.get('auto_update',1)),'last_events':a.list_webhook_events(s['name'],20)}


def webhook(a,args):
    import ats_old_receiver as old
    node=old.local();s=service(a,args) if args.get('name') else None
    if not node:
        # The Monitor receives the pushes; it knows the address, the secret and the mapping.
        result={'listener':{'url':'','port':None,'bind':'','active':False,'route_present':False,'centralized':True}}
        if s:result['service']=dict(pushes(a,s),url='',secret='')
        return result
    host=node['webhook'];result={'listener':{'url':'https://'+host,'port':old.PORT,'bind':old.bind_address(),'active':a.check_port_listening(old.PORT),'route_present':any(r.get('hostname')==host for r in routes(a))}}
    if s:
        result['service']=dict(pushes(a,s),**old.info(a,s['name']))
        # The central receiver only accepts deliveries for an explicit mapping; say whether this service has one.
        try:
            import ats_cluster
            store=ats_cluster.Store()
            with store.db() as db:
                row=db.execute('SELECT repository,secret FROM routes WHERE server_id=? AND service=?',(node['id'],s['name'])).fetchone()
            result['service'].update(mapped=bool(row),mapped_repository=row['repository'] if row else None)
            # Deliveries are verified against the MAPPING's secret. The registry's secret is never reported, so when it differs from the
            # service's own copy (a mapping made with its own fresh secret) the service's copy would be a wrong answer: report none, and why.
            if row:
                in_sync=hmac.compare_digest(row['secret'],result['service'].get('secret') or '')
                result['service']['secret_in_sync']=in_sync
                if not in_sync: result['service']['secret']=''
        except Exception:
            result['service'].update(mapped=None,mapped_repository=None)
    return result


def logs(a,args,clear=False):
    s=service(a,args);source=args.get('source','stdout');name=s['name']
    job=source[4:] if isinstance(source,str) and source.startswith('job:') and ats_background.JOB_RE.fullmatch(source[4:]) else None
    if source not in ('stdout','stderr','access','error','journal') and not job:raise ValueError('Invalid log source')
    count=args.get('lines',300)
    if isinstance(count,bool) or not isinstance(count,int) or not 1<=count<=5000:raise ValueError('lines must be between 1 and 5000')
    grep=args.get('grep','')
    if not isinstance(grep,str) or len(grep)>200:raise ValueError('Invalid log filter')
    directory,_=runtime.paths(a,s);root=Path(directory)/'logs'
    if root.is_symlink():raise ValueError('Logs directory cannot be a symlink')
    sources=[]
    for key in ('stdout','stderr','access','error'):
        p=root/(key+'.log');exists=p.is_file() and not p.is_symlink()
        sources.append({'id':key,'label':key.title(),'exists':exists,'size_bytes':p.stat().st_size if exists else 0})
    for j in ats_background.jobs(a,name):
        p=root/ats_background.log_name(j['name']);exists=p.is_file() and not p.is_symlink()
        sources.append({'id':'job:'+j['name'],'label':j['name'],'exists':exists,'size_bytes':p.stat().st_size if exists else 0})
    file=root/(ats_background.log_name(job) if job else source+'.log')
    sources.append({'id':'journal','label':'Journal','exists':True,'size_bytes':0})
    if clear:
        if source=='journal':raise ValueError('Per-service journal cannot be cleared')
        with a.service_lock(name):
            p=file
            if p.exists():
                fd=os.open(p,os.O_WRONLY|os.O_TRUNC|os.O_NOFOLLOW);os.close(fd)
            a.audit_log('LOGS_CLEAR',name,{'source':source})
        return {'cleared':True}
    # The filter applies to the last 4 MB (20,000 journal lines), then the newest `count` matches are returned: filtering only the
    # last `count` lines missed every match that was a little older.
    matching=lambda lines:([line for line in lines if grep.casefold() in line.casefold()] if grep else lines)[-count:]
    if source=='journal':
        r=command(['journalctl','-u',name,'-n',str(max(count,20000) if grep else count),'--no-pager','-o','short-iso'])
        if r.returncode:raise a.ServiceOpError(r.stderr[-500:])
        lines=matching(r.stdout.splitlines());size=len(r.stdout.encode())
    else:
        p=file;size=p.stat().st_size if p.exists() else 0;lines=[]
        if p.exists():
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'rb') as f:
                f.seek(max(0,size-4*1024*1024))
                if f.tell():f.readline(4*1024*1024)
                lines=matching(f.read(4*1024*1024).decode('utf-8','replace').splitlines())
    return {'source':source,'lines':lines,'size_bytes':size,'sources':sources}


def dependencies(a):
    result={}
    def found(key):
        good=bool(shutil.which(key));version=''
        if good:
            try:
                r=command([key,'version' if key=='openssl' else '--version'],timeout=10);good=r.returncode==0;version=(r.stdout or r.stderr).splitlines()[0][:200]
            except (OSError,subprocess.SubprocessError,IndexError):good=False
        return good,version
    tools=('git','python3','node','npm','docker','cloudflared','rclone','openssl')
    with ThreadPoolExecutor(4) as pool:answers=list(pool.map(found,tools))       # side by side: each only waits for its own program
    for key,(good,version) in zip(tools,answers):
        result[key]={'ok':good,'version':version,'hint':'' if good else 'Install '+key+' on the host'}
        if not good and key in runtime.INSTALLABLE:
            manager=runtime.package_manager()
            result[key].update(installable=bool(manager),package_manager=manager,hint='Install '+key+' on this server from the '+manager+' packages' if manager else result[key]['hint'])
    own=ats_apps.installed_nodes()              # Node.js that ATS installed beside the server's own
    result['nodejs-lts']={'ok':bool(own),'version':', '.join(own.values()),'optional':True,'installable':ats_apps.node_major() and str(ats_apps.node_major()) not in own,'label':'Node.js '+str(ats_apps.node_major())+' for newer apps',
                          'hint':'' if own else 'Only needed when an app asks for a newer Node.js than this server has. It comes from nodejs.org and leaves the server\'s own alone.'}
    try:result['venv']={'ok':command(['python3','-m','venv','--help']).returncode==0}
    except (OSError,subprocess.SubprocessError):result['venv']={'ok':False}
    try:
        # A question, asked each time the page opens: "no" is an answer and not a failed command, so it does not go into ATS's log as one.
        rc,_,_=a.run_as_gaia(['docker','info','--format','{{.ServerVersion}}'],capture=True,timeout=10,quiet=True)
        compose=runtime.installed_program('docker-compose')
        result['docker-compose']={'ok':bool(compose),'version':subprocess.run([compose,'compose','version','--short'],capture_output=True,text=True,timeout=10).stdout.strip() if compose else '',
                                  'optional':True,'installable':not compose and result['docker']['ok'],'label':'Docker Compose','hint':'' if compose else 'Only needed for apps with a Compose file: several containers that run as one service.'}
        result['docker_access']={'ok':rc==0,'hint':'' if rc==0 else 'The service user needs access to the Docker daemon'}
    except Exception:result['docker_access']={'ok':False,'hint':'Docker is unavailable to the configured service user'}
    return result


def filename(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}',value):raise ValueError('Invalid backup filename')
    return value


def backup_path(a,name):
    name=filename(name)
    record=a.db.query("SELECT local_path FROM backups WHERE filename=? AND location='local' ORDER BY id DESC LIMIT 1",(name,),fetch_one=True)
    p=Path(record['local_path']) if record and record['local_path'] else Path(a.BACKUP_DIR)/name
    if p.is_symlink():raise ValueError('Backup cannot be a symlink')
    if not p.is_file():raise a.ServiceOpError('Backup not found','notfound')
    return p


def remote(a,name,file=None):
    a.validate_service_name(name)
    return a.GDRIVE_FOLDER+'/'+name+('/'+filename(file) if file else '')


def sync_drive_inventory(a,name):
    """Cache legacy Drive inventory from this service's own remote directory."""
    if not shutil.which('rclone'): return
    try:
        response=command(['rclone','lsjson',remote(a,name),'--files-only'],timeout=15)
        if response.returncode: return
        entries=json.loads(response.stdout)
        if not isinstance(entries,list): return
        # Files removed on the Drive (by its retention, or by hand) can no longer be restored: stop listing them. Rows of the last
        # hour stay, because a file that was just uploaded can take a moment to show up in the listing.
        present={str(e.get('Name','')) for e in entries if isinstance(e,dict)}
        for row in a.db.query("SELECT id,filename FROM backups WHERE service_name=? AND location='gdrive' AND datetime(timestamp)<datetime('now','-1 hour')",(name,),fetch_all=True) or []:
            if row['filename'] not in present:runtime.sql(a,'DELETE FROM backups WHERE id=?',(row['id'],))
        for entry in entries:
            leaf=filename(entry.get('Name',''))
            if entry.get('IsDir') or not leaf.endswith(('.zip','.zip.enc')): continue
            existing=a.db.query("SELECT id FROM backups WHERE service_name=? AND filename=? AND location='gdrive'",(name,leaf),fetch_one=True)
            if not existing:
                size=entry.get('Size',0)
                if not isinstance(size,int) or size<0: continue
                runtime.sql(a,'INSERT INTO backups(service_name,filename,size_bytes,checksum,location,encrypted,timestamp) VALUES (?,?,?,?,?,?,?)',(name,leaf,size,None,'gdrive',int(leaf.endswith('.enc')),entry.get('ModTime') or ''))
    except (ValueError,TypeError,OSError,subprocess.SubprocessError):
        # An unavailable optional remote must not hide local backups.
        return


def backup_list(a,args):
    params=(args['name'],) if args.get('name') else ()
    if params:
        service(a,args)
        sync_drive_inventory(a,params[0])
    values=[dict(r) for r in a.db.query('SELECT * FROM backups'+(' WHERE service_name=?' if params else '')+' ORDER BY timestamp DESC',params,fetch_all=True)]
    for value in values:value['encrypted']=bool(value.get('encrypted'))
    return {'backups':values}


def backup_create(a,args,scheduled=False):
    s=service(a,args);gd=args.get('gdrive',False)
    if (s.get('database_mode') or 'local')=='remote':
        raise a.ServiceOpError(f"{s['name']} keeps its database on another host, so ATS does not back it up. Back it up where it runs.",'unsupported')
    if not isinstance(gd,bool):raise ValueError('gdrive must be boolean')
    with a.service_lock(s['name']):
        output=a.create_local_backup(s,retain_legacy=False) if scheduled else a.create_local_backup(s)
        if not output:raise a.ServiceOpError('No database files were backed up')
        path=backup_path(a,Path(output).name)
        if not gd:return {'filename':path.name,'size_bytes':path.stat().st_size,'location':'local'}
        with tempfile.TemporaryDirectory(prefix='ats-backup-') as temp:
            enc=Path(temp)/(path.name+'.enc')
            if not a._encrypt_file(str(path),str(enc)) or not enc.is_file() or not enc.stat().st_size:raise a.ServiceOpError('Encryption failed; nothing was uploaded')
            r=command(['rclone','copy',str(enc),remote(a,s['name']),'--bwlimit',a.RCLONE_BWLIMIT],timeout=3600)
            if r.returncode:raise a.ServiceOpError('Drive upload failed: '+r.stderr[-500:])
            runtime.sql(a,'INSERT INTO backups(service_name,filename,size_bytes,checksum,location,encrypted) VALUES (?,?,?,?,?,?)',(s['name'],enc.name,enc.stat().st_size,a.calculate_file_hash(str(enc)),'gdrive',1))
            a.audit_log('BACKUP_UPLOAD',s['name'],{'filename':enc.name})
            return {'filename':enc.name,'size_bytes':enc.stat().st_size,'location':'gdrive'}


PART_BYTES=2*1024*1024


def backup_read(a,args):
    """One 2 MiB part of a local backup, base64-encoded, so the Monitor can copy it off the server through the signed
    channel (backups through the Monitor). Only files recorded as this server's local backups can be read."""
    import base64,hashlib
    name=filename(args.get('filename'))
    if not a.db.query("SELECT id FROM backups WHERE filename=? AND location='local'",(name,),fetch_one=True):
        raise a.ServiceOpError('Backup not found','notfound')
    path=backup_path(a,name)
    index=args.get('index',0)
    if isinstance(index,bool) or not isinstance(index,int) or index<0:raise ValueError('index must be a whole number')
    size=path.stat().st_size;parts=max(1,(size+PART_BYTES-1)//PART_BYTES)
    if index>=parts:raise ValueError('index is past the end of the backup')
    with path.open('rb') as f:
        f.seek(index*PART_BYTES);chunk=f.read(PART_BYTES)
        if index==0:
            digest=hashlib.sha256()
            f.seek(0)
            for block in iter(lambda:f.read(1024*1024),b''):digest.update(block)
            sha=digest.hexdigest()
        else:sha=None
    return {'filename':name,'size':size,'parts':parts,'index':index,'sha256':sha,'data':base64.b64encode(chunk).decode()}


def find_backup(a,args):
    if 'id' in args:
        try:bid=int(args['id'])
        except (ValueError,TypeError):raise ValueError('Invalid backup id')
        value=a.db.query('SELECT * FROM backups WHERE id=?',(bid,),fetch_one=True)
    else:value=a.db.query('SELECT * FROM backups WHERE filename=? AND location=?',(filename(args.get('filename')),args.get('source','local')),fetch_one=True)
    if not value:raise a.ServiceOpError('Backup not found','notfound')
    return dict(value)


def _carry_over(previous,stage):
    """Keep what the archive does not hold when a restore replaces the whole folder: top-level folders missing from it (older
    backups held only the files at the top, and very large folders are left out) and links, which are never archived.
    Moves folders from `previous` into `stage`; returns [(kept at, came from)] so a failed restore can move them back."""
    moved=[]
    for root,dirs,files in os.walk(previous):
        relative=Path(root).relative_to(previous);target=Path(stage)/relative
        for leaf in list(dirs)+files:
            source=Path(root)/leaf;kept=target/leaf
            if kept.exists() or kept.is_symlink() or not target.is_dir():continue
            if source.is_symlink():
                kept.symlink_to(os.readlink(source));os.lchown(kept,source.lstat().st_uid,source.lstat().st_gid)
            elif relative==Path('.') and source.is_dir():
                source.rename(kept);moved.append((kept,source));dirs.remove(leaf)
    return moved


def restore_archive(a,s,archive,label,keep_previous=False):
    """Replace a service's database folder with a (decrypted) backup archive; the caller holds the service lock.

    Everything is checked and unpacked beside the folder first, the service is stopped only for the swap, and any failure puts
    the previous folder back. Returns {'kept': top-level folders the archive did not hold and that were kept}."""
    name=s['name'];_,database=runtime.paths(a,s);destination=Path(database)
    if destination.is_symlink():raise ValueError('Database path cannot be a symlink')
    destination.parent.mkdir(parents=True,exist_ok=True)
    stage=Path(tempfile.mkdtemp(prefix='.ats-restore-',dir=destination.parent));previous=Path(str(stage)+'-previous');was_active=a.check_systemd_active(name);swapped=False;moved=[]
    app_stage,app_undo,folder_too=Path(str(stage)+'-app'),[],True
    try:
        with zipfile.ZipFile(archive) as zf:a._plan_zip_extraction(zf,str(stage))
        a._safe_extract_zip(str(archive),str(stage))
        import ats_compose
        for root,dirs,files in () if ats_compose.unpack(stage) else os.walk(stage):
            shutil.chown(root,user=a.SERVICE_USER,group=a.SERVICE_GROUP);os.chmod(root,0o750)
            for leaf in files:
                p=Path(root)/leaf;shutil.chown(p,user=a.SERVICE_USER,group=a.SERVICE_GROUP);p.chmod(0o660)
        if (stage/a.APP_FOLDER).is_dir():
            # Database files the app keeps in its own code folder go back there, one by one. A backup of nothing else leaves the database folder alone.
            (stage/a.APP_FOLDER).rename(app_stage);folder_too=any(stage.iterdir())
        if was_active:a._systemctl('stop',name)
        if app_stage.exists():_put_app_files(app_stage,Path(runtime.paths(a,s)[0]),app_undo)
        if folder_too:
            if destination.exists():
                destination.rename(previous)
                moved=_carry_over(previous,stage)
            stage.rename(destination);swapped=True
        if was_active:a._systemctl_and_verify('start',name)
        kept=sorted(x[0].name for x in moved)
        a.audit_log('RESTORE_SUCCESS',name,dict({'filename':label},**({'kept_folders':kept} if kept else {})))
        if previous.exists():
            if keep_previous:previous.rename(destination.with_name(destination.name+'_pre_restore_'+time.strftime('%Y%m%d_%H%M%S')))
            else:shutil.rmtree(previous)
        return {'kept':kept}
    except Exception:
        current=destination if swapped else stage
        for kept,source in moved:
            here=current/kept.name
            if here.exists():here.rename(source)
        if swapped and destination.exists():shutil.rmtree(destination)
        if previous.exists():previous.rename(destination)
        for target,saved in reversed(app_undo):
            if target.exists():target.unlink()
            if saved:shutil.move(str(saved),str(target))
        if was_active:
            try:a._systemctl_and_verify('start',name)
            except Exception:pass
        a.audit_log('RESTORE_FAILED',name,{'filename':label})
        raise
    finally:
        for folder in (stage,app_stage,Path(str(app_stage)+'-previous')):
            if folder.exists():shutil.rmtree(folder)


def _put_app_files(source,directory,undo):
    """Put database files back into the app's code folder. What was there, with its journal files, moves aside; `undo` gets
    [(target, where the old file is or None)] as it happens, so a failure can be undone."""
    aside=Path(str(source)+'-previous');aside.mkdir(mode=0o700)
    if not directory.is_dir():raise ValueError("The app's folder is missing. Redeploy the service first, then restore")
    for root,_,files in os.walk(source):
        for leaf in files:
            relative=(Path(root)/leaf).relative_to(source);target=directory/relative
            for parent in [target]+list(target.parents):
                if parent==directory:break
                if parent.is_symlink():raise ValueError('Refusing to restore through a link: '+str(relative))
            missing=[p for p in relative.parents if not (directory/p).exists()]
            target.parent.mkdir(parents=True,exist_ok=True)
            owner=directory.stat()
            for p in missing:os.chown(directory/p,owner.st_uid,owner.st_gid)
            for suffix in ('','-wal','-shm','-journal'):
                old=Path(str(target)+suffix)
                if old.exists():
                    saved=aside/str(len(undo));shutil.move(str(old),str(saved));undo.append((old,saved))
            undo.append((target,None))
            shutil.move(str(Path(root)/leaf),str(target))


def backup_restore(a,args,keep_previous=False):
    s=service(a,args);b=find_backup(a,args);name=s['name']
    if b['service_name']!=name:raise ValueError('Backup belongs to a different service')
    source=args.get('source','local')
    if source not in ('local','gdrive') or b['location']!=source:raise ValueError('Backup source does not match its record')
    with a.service_lock(name),tempfile.TemporaryDirectory(prefix='ats-restore-') as temp:
        archive=backup_path(a,b['filename']) if source=='local' else Path(temp)/filename(b['filename'])
        if source=='gdrive':
            r=command(['rclone','copy',remote(a,name,b['filename']),temp,'--bwlimit',a.RCLONE_BWLIMIT],timeout=3600)
            if r.returncode:raise a.ServiceOpError('Drive download failed: '+r.stderr[-500:])
        if b.get('checksum') and a.calculate_file_hash(str(archive))!=b['checksum']:raise a.ServiceOpError('Backup checksum mismatch')
        if b['encrypted']:
            decrypted=Path(temp)/'backup.zip'
            if not a._decrypt_file(str(archive),str(decrypted)):raise a.ServiceOpError('Decryption failed')
            archive=decrypted
        return dict(restore_archive(a,s,archive,b['filename'],keep_previous),restored=True)


def backup_delete(a,args):
    b=find_backup(a,args);name=a.validate_service_name(b['service_name'])
    with a.service_lock(name):
        if b['location']=='local':
            # A record whose file is already gone (deleted by hand, disk replaced) must still be removable.
            p=Path(b['local_path']) if b.get('local_path') else Path(a.BACKUP_DIR)/filename(b['filename'])
            if p.is_symlink():raise ValueError('Backup cannot be a symlink')
            if p.is_file():p.unlink()
        else:
            r=command(['rclone','deletefile',remote(a,name,b['filename'])],timeout=120)
            if r.returncode:raise a.ServiceOpError('Drive deletion failed: '+r.stderr[-500:])
        runtime.sql(a,'DELETE FROM backups WHERE id=?',(b['id'],));a.audit_log('BACKUP_DELETE',name,{'filename':b['filename']})
        return {'deleted':True}


def run(a,op,args):
    import ats_copies
    import ats_move
    if op in ats_move.OPS:return ats_move.run(a,op,args)
    if op in ats_copies.OPS:return ats_copies.run(a,op,args)
    ats_move.guard(a,op,args)
    if op.startswith('log.'):
        import ats_oplog
        return ats_oplog.run(a,op,args)
    if op=='ats.update.server':
        # A server that joined a Monitor updates itself, as a job: outside the daemon, which systemd restarts at the end.
        import ats_update
        if not isinstance(args.get('back',False),bool):raise ValueError('back must be true or false')
        try:return ats_update.server_update(args.get('targets','both'),back=args.get('back',False))
        except ats_update.NotUnderSystemd as error:          # the Monitor then asks the daemon itself, as before
            raise a.ServiceOpError(str(error),'unsupported') from None
        except ats_update.UpdateError as error:
            raise a.ServiceOpError(str(error),'conflict') from None
    if op in ('ats.update','ats.local_state'):
        # The Local Monitor's Update button: pull this checkout, then systemd restarts ATS and the Monitor a few seconds later.
        import ats_update
        try:
            if op=='ats.local_state':return ats_update.local_state()
            also=args.get('also_restart') or []
            if not isinstance(also,list) or len(also)>4:raise ValueError('also_restart must be a short list of units')
            return ats_update.local_update(also,back=args.get('back') is True)
        except ats_update.UpdateError as error:
            raise a.ServiceOpError(str(error),'conflict') from None
    if op in ('ai.start','ai.stop','ai.send','ai.adopt'):
        # The Local Monitor starts, closes, answers and adopts AI sessions through this root-only CLI, so they belong to ATS.
        import ats_ai_launch, ats_oplog
        asked=ats_oplog.default_actor()
        by=asked['name'] if asked['kind'] in ('person','key') else None
        try:
            if op=='ai.start':return ats_ai_launch.start(args.get('tool'),args.get('cwd'),args.get('resume'),args.get('rows',40),args.get('cols',120),by)
            if op=='ai.send':return ats_ai_launch.send(args.get('name'),args.get('text'))
            if op=='ai.adopt':return ats_ai_launch.adopt(args.get('pid'),args.get('resume'),args.get('cwd'),args.get('tool'),args.get('rows',40),args.get('cols',120),by)
            return ats_ai_launch.stop(args.get('name'))
        except ats_ai_launch.LaunchError as error:
            raise a.ServiceOpError(str(error),'validation') from None
    if op in ('operations.get','operations.set','operations.collect','deployments.rollback','backups.verify','alerts.ack'):
        import ats_operations
        return ats_operations.run(a,op,args)
    if op in ats_background.OPS:return ats_background.run(a,op,args)
    if op.startswith('preview.'):
        import ats_previews
        if op in ats_previews.OPS:return ats_previews.run(a,op,args)
    if op in ('backups.key','backups.key.add','backups.fetch'):
        import ats_offsite
        return ats_offsite.OPS[op](a,args)
    if op in ('backups.tests.list','backups.tests.set'):
        import ats_restore_test
        return ats_restore_test.overview(a,args) if op=='backups.tests.list' else ats_restore_test.set_settings(a,args)
    if op in ('docker.space.get','docker.tidy','docker.tidy.set'):
        import ats_docker
        return ats_docker.run(a,op,args)
    if op in ('soon.get','soon.set'):
        import ats_soon
        return ats_soon.run(a,op,args)
    if op in ats_gate.OPS:return ats_gate.run(a,op,args)
    if op.startswith('store.'):
        import ats_store
        if op in ats_store.OPS:return ats_store.run(a,op,args)
    if op.startswith('linux.updates.'):
        import ats_patches
        if op in ats_patches.OPS:return ats_patches.run(a,op,args)
    if op in ('tables.list','tables.rows'):
        import ats_tables
        return ats_tables.run(a,op,args)
    if op.startswith('databases.'):
        import ats_databases
        if op in ats_databases.OPS:return ats_databases.run(a,op,args)
    if op=='settings.get':return settings(a)
    if op=='settings.set':return set_settings(a,args)
    if op=='services.list':
        import ats_previews
        copies=ats_previews.copies(a)
        rows=[dict(s) for s in a.db.query('SELECT * FROM services ORDER BY name',fetch_all=True)];now=states(s['name'] for s in rows)
        return {'services':[dict(summary(a,s,now[s['name']]),test_copy_of=(copies.get(s['name']) or {}).get('parent'),expires=(copies.get(s['name']) or {}).get('expires')) for s in rows]}
    if op=='services.get':return detail(a,service(a,args))
    if op=='services.status_text':return {'text':a.service_systemd_status(service(a,args)['name'])}
    if op in ('services.logs','services.logs.clear'):return logs(a,args,op.endswith('.clear'))
    if op in ('system.dependencies','docker.info'):
        deps=dependencies(a)
        return deps if op=='system.dependencies' else {'available':deps['docker']['ok'],'version':deps['docker']['version'],'access':deps['docker_access']['ok'],'hint':deps['docker_access'].get('hint')}
    if op=='domains.check':
        domain=a._check_domain_format(args.get('domain',''))
        import ats_tunnels
        routed=ats_tunnels.routed_by(a,domain)
        if not ats_tunnels.tunnels(a):routed=[({'name':None},r.get('service')) for r in routes(a) if r.get('hostname')==domain]
        return {'valid':True,'taken_by':a.domain_in_use(domain),'in_cloudflare':bool(routed),'tunnel':routed[0][0]['name'] if routed else None}
    if op=='ports.suggest':
        used={s['port'] for s in a.db.query('SELECT port FROM services',fetch_all=True)}
        for port in range(8000,65536):
            if port in used:continue
            with socket.socket() as sock:
                try:sock.bind(('0.0.0.0',port))
                except OSError:continue
                return {'port':port}
        raise a.ServiceOpError('No available port')
    if op in ('webhook.get','webhook.set'):
        if op=='webhook.set':
            s=service(a,args)
            with a.service_lock(s['name']):
                for key in ('auto_update','rotate_secret'):
                    if key in args and not isinstance(args[key],bool):raise ValueError(key+' must be boolean')
                if 'auto_update' in args:a.set_auto_update(s['name'],args['auto_update'])
                if args.get('rotate_secret'):
                    import ats_old_receiver
                    ats_old_receiver.rotate_secret(a,s['name'])
        return webhook(a,args)
    if op=='push.heads':
        import ats_pushes
        return ats_pushes.heads(a,args)
    if op=='repo.inspect':
        import ats_inspect
        name=a.validate_service_name(args['name']) if args.get('name') else None
        storage=args.get('storage_root') or settings(a)['storage_root']
        return ats_inspect.inspect_repo(a,args.get('repo_url',''),args.get('branch') or 'main',name,storage,
                                        clone=lambda argv,cwd:runtime.git_remote(a,argv,cwd,args.get('repo_url',''),timeout=180,stream=False))
    if op=='backups.read':return backup_read(a,args)
    if op=='backups.list':return backup_list(a,args)
    if op=='backups.create':return backup_create(a,args)
    if op=='backups.restore':return backup_restore(a,args)
    if op=='backups.delete':return backup_delete(a,args)
    return runtime.run(a,op,args)

"""Real ATS --api through the Flask bridge against a disposable fake host."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import unittest
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parent))
import harness
ROOT=Path(__file__).resolve().parents[1]

class HostAPI(unittest.TestCase):
    def setUp(self):
        self.env=harness.load_app();self.a=self.env.app
        root=Path(self.env.root);self.systemd=root/'systemd';self.systemd.mkdir();self.rotate=root/'rotate';self.rotate.mkdir()
        self.units=root/'lib-systemd';self.units.mkdir();self.initd=root/'init.d';self.initd.mkdir()
        self.a.SYSTEMD_DIR=str(self.systemd);self.a.LOGROTATE_DIR=str(self.rotate)
        self.fake('git', '''#!/usr/bin/env python3
import os,sys
from pathlib import Path
args=sys.argv[1:]
with open(os.environ['FAKE_STATE']+'/calls.log','a') as f:f.write('git '+' '.join(args)+'\\n')
if os.getenv('FAIL_CLONE') and args[0]=='clone':sys.exit(1)
if args[0]=='clone':
 sys.stderr.write("Cloning into 'demo'...\\rReceiving objects:  50%\\rReceiving objects: 100% (12/12), done.\\nremote: fetched from https://token@github.com/o/r.git\\n")
 p=Path(args[-1]);p.mkdir(exist_ok=True);(p/'package.json').write_text('{}');(p/'Dockerfile').write_text('FROM scratch');(p/'app.py').write_text('app=None')
if args[0]=='rev-parse':print('abc1234')
if args[0]=='rev-list':print('0 0')
if args[0]=='log':print('fixture commit')
if args[0]=='pull':print('Updating abc..def')
''')
        self.fake('docker', '''#!/bin/sh
echo "docker $*" >> "$FAKE_STATE/calls.log"
if [ "$FAIL_BUILD" = 1 ] && [ "$1" = build ]; then exit 1; fi
if [ "$1" = info ]; then echo 27.0; fi
exit 0
''')
        self.fake('systemctl', '''#!/bin/sh
echo "systemctl $*" >> "$FAKE_STATE/calls.log"
if [ "$FAIL_ACTION" = "$1" ]; then echo "injected failure" >&2; exit 1; fi
case "$1" in
stop) echo inactive > "$FAKE_STATE/active_$2";;
start|restart) echo active > "$FAKE_STATE/active_$2";;
is-active) if [ -f "$FAKE_STATE/active_$2" ]; then cat "$FAKE_STATE/active_$2"; else echo inactive; fi;;
show) echo 0;;
status) echo "Active: active (running)";;
esac
exit 0
''')
        fixture=root/'fixture.py'
        fixture.write_text('import os\nos.geteuid=lambda:0\nexec(compile(open('+repr(str(ROOT/'app.py'))+').read(),'+repr(str(ROOT/'app.py'))+',"exec"),globals())\nSYSTEMD_DIR='+repr(str(self.systemd))+'\nLOGROTATE_DIR='+repr(str(self.rotate))+'\nSYSTEM_UNIT_DIRS=('+repr(str(self.units))+',)\nSYSV_INIT_DIR='+repr(str(self.initd))+'\nhealth_check_deployment=lambda *a,**k:True\nRESTART_SETTLE_SECONDS=0\n')
        launcher=root/'launch.py'
        launcher.write_text('import sys\nsys.path.insert(0,'+repr(str(ROOT))+')\nfrom ats_headless import main\nsys.exit(main('+repr(str(fixture))+'))\n')
        self.cli=[sys.executable,str(launcher)]
        self.envvar=mock.patch.dict(os.environ,{'ATS_CLI':shlex.join(self.cli),'ATS_MONITOR_JOBS_DIR':str(root/'jobs')});self.envvar.start()
    def tearDown(self):self.envvar.stop();self.env.close()
    def fake(self,name,body):
        p=Path(self.env.bin)/name;p.write_text(body);p.chmod(0o755)
    def api(self,op,args=None,ok=True):
        r=subprocess.run(self.cli+['--api',op],input=json.dumps(args or {}),text=True,capture_output=True,timeout=30)
        records=[json.loads(l) for l in r.stdout.splitlines()]
        self.assertEqual(sum(x['t']=='result' for x in records),1,(r.stdout,r.stderr))
        result=records[-1];self.assertEqual(result['ok'],ok,(result,r.stderr));self.assertEqual(r.returncode,0 if ok else 1)
        return result['data'] if ok else result
    def deploy(self,name='demo',runtime='node',ok=True):
        return self.api('services.deploy',dict(name=name,domain=name+'.example.com',repo_url='https://token@github.com/o/r.git',runtime=runtime,env={'TOKEN':'private-value'}),ok=ok)
    def events(self,op,args=None):
        r=subprocess.run(self.cli+['--api',op],input=json.dumps(args or {}),text=True,capture_output=True,timeout=30)
        return [json.loads(l) for l in r.stdout.splitlines()]
    def test_a_hand_edited_docker_unit_keeps_its_edits_when_settings_change(self):
        self.deploy('box', runtime='docker')
        unit = self.systemd / 'box.service'
        edited = unit.read_text().replace('NoNewPrivileges=true', 'NoNewPrivileges=true\nEnvironment="HAND=1"')
        unit.write_text(edited)
        port = self.api('ports.suggest')['port']
        self.api('services.config.set', {'name': 'box', 'max_memory_mb': 768, 'cpu_quota': 75, 'port': port, 'container_port': 9000})
        text = unit.read_text()
        self.assertIn('Environment="HAND=1"', text)
        for expected in (f'--publish 127.0.0.1:{port}:9000', '--memory 768m', '--cpus 0.75'):
            self.assertIn(expected, text)
    def test_job_logs_show_progress_and_live_command_output_without_credentials(self):
        records=self.events('services.deploy',dict(name='demo',domain='demo.example.com',repo_url='https://token@github.com/o/r.git',runtime='node'))
        self.assertTrue(records[-1]['ok'],records[-1])
        lines=[r['m'] for r in records if r['t']=='log']
        self.assertIn('▸ Getting the code...',lines)
        self.assertIn('Receiving objects: 100% (12/12), done.',lines)            # git's own output, one line per progress state
        self.assertIn('▸ Starting the service...',lines)
        self.assertFalse([l for l in lines if 'token@' in l],lines)              # the clone URL's credential never reaches the log
        self.assertTrue([l for l in lines if '***@github.com' in l])
        update=[r['m'] for r in self.events('services.action',{'name':'demo','action':'update'}) if r['t']=='log']
        self.assertTrue(any('Pulling the latest code' in l for l in update),update)
        self.assertIn('Updating abc..def',update)
    def test_a_forwarded_webhook_delivery_is_recorded_on_this_server_with_its_outcome(self):
        self.deploy()
        records=self.events('webhook.deliver',{'name':'demo','delivery':'gh-1','commit':'b'*40,'ref':'refs/heads/main'})
        self.assertTrue(records[-1]['ok'],records[-1])
        self.assertTrue(any('Pulling the latest code' in r.get('m','') for r in records))
        events=self.api('webhook.get',{'name':'demo'})['service']['last_events']
        self.assertEqual((events[0]['result'],events[0]['commit'],events[0]['delivery']),('updated','b'*40,'gh-1'))
        self.api('webhook.set',{'name':'demo','auto_update':False})
        self.assertTrue(self.api('webhook.deliver',{'name':'demo','delivery':'gh-2'})['skipped'])
        self.assertEqual(self.api('webhook.get',{'name':'demo'})['service']['last_events'][0]['result'],'skipped')
        self.assertEqual(self.api('webhook.deliver',{'name':'demo','commit':'not-a-sha'},ok=False)['code'],'validation')
    def test_a_node_service_cannot_take_over_its_port_through_an_environment_variable(self):
        # Environment-file values override the unit's Environment= lines: PORT would move the app off the port its route uses.
        refused=self.api('services.deploy',dict(name='web',domain='web.example.com',repo_url='https://github.com/o/r.git',runtime='node',env={'PORT':'3000'}),ok=False)
        self.assertEqual(refused['code'],'validation');self.assertIn('PORT is set by ATS for Node services',refused['error'])
        self.assertFalse((self.systemd/'web.service').exists())
        self.deploy('web')                                                            # node, without PORT
        refused=self.api('services.config.set',{'name':'web','env':{'PORT':'3000','OTHER':'x'}},ok=False)
        self.assertEqual(refused['code'],'validation')
        self.assertNotIn('OTHER',self.api('services.get',{'name':'web'})['env'])
        self.assertIn('EnvironmentFile=-',(self.systemd/'web.service').read_text())  # the unit really loads the file
        py=self.api('services.deploy',dict(name='py',domain='py.example.com',repo_url='https://github.com/o/r.git',runtime='python',env={'PORT':'3000'}))
        self.assertEqual(self.api('services.get',{'name':'py'})['env'],{'PORT':'3000'})   # Python does not use PORT: allowed
    def test_a_name_that_is_already_a_system_unit_is_refused_and_the_unit_is_never_touched(self):
        (self.units/'ssh.service').write_text('[Service]\nExecStart=/usr/sbin/sshd\n')
        result=self.deploy('ssh',ok=False)
        self.assertEqual(result['code'],'conflict');self.assertIn('already a system service',result['error'])
        self.assertFalse((self.systemd/'ssh.service').exists())
        self.assertNotIn('systemctl stop ssh',self.env.calls());self.assertNotIn('systemctl disable ssh',self.env.calls())
        (self.initd/'legacy').write_text('#!/bin/sh\n')
        self.assertEqual(self.deploy('legacy',ok=False)['code'],'conflict')
    def test_a_hostname_the_tunnel_already_routes_elsewhere_is_not_taken_over(self):
        cf=Path(self.env.cf_config)
        cf.write_text('tunnel: test\ningress:\n  - hostname: demo.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n')
        result=self.deploy(ok=False)
        self.assertEqual(result['code'],'conflict');self.assertIn('already routed',result['error'])
        self.assertIn('http://localhost:3000',cf.read_text());self.assertFalse((self.systemd/'demo.service').exists())
    def test_a_backup_record_whose_file_is_gone_can_still_be_deleted(self):
        self.deploy();database=Path(self.env.storage)/'database'/'demo';(database/'db.sqlite').write_text('x')
        made=self.api('backups.create',{'name':'demo'})
        listed=[b for b in self.api('backups.list',{'name':'demo'})['backups'] if b['filename']==made['filename']][0]
        Path(listed['local_path'] or os.path.join(self.a.BACKUP_DIR,made['filename'])).unlink()
        self.assertTrue(self.api('backups.delete',{'id':listed['id']})['deleted'])
        self.assertFalse([b for b in self.api('backups.list',{'name':'demo'})['backups'] if b['id']==listed['id']])
    def test_a_backup_can_be_read_in_parts_for_the_monitor(self):
        import base64,hashlib
        self.deploy();database=Path(self.env.storage)/'database'/'demo';(database/'db.sqlite').write_text('x'*5000)
        made=self.api('backups.create',{'name':'demo'})
        first=self.api('backups.read',{'filename':made['filename'],'index':0})
        data=base64.b64decode(first['data'])
        listed=[b for b in self.api('backups.list',{'name':'demo'})['backups'] if b['filename']==made['filename']][0]
        on_disk=Path(listed['local_path'] or os.path.join(self.a.BACKUP_DIR,made['filename'])).read_bytes()
        self.assertEqual((first['parts'],first['size'],data,first['sha256']),(1,len(on_disk),on_disk,hashlib.sha256(on_disk).hexdigest()))
        self.assertIn('past the end',self.api('backups.read',{'filename':made['filename'],'index':1},ok=False)['error'])
        self.assertEqual(self.api('backups.read',{'filename':'other.zip','index':0},ok=False)['code'],'notfound')
        self.api('backups.read',{'filename':'../etc/passwd'},ok=False)
    def test_complete_service_and_backup_flow(self):
        deployed=self.deploy();self.assertEqual(deployed['runtime'],'node')
        self.assertTrue((self.systemd/'demo.service').is_file())
        self.assertNotIn('token@',json.dumps(self.api('services.list')))
        d=self.api('services.get',{'name':'demo'});self.assertEqual(d['env'],{'TOKEN':'private-value'});self.assertEqual(len(d['webhook']['secret']),64)
        d=self.api('services.config.set',{'name':'demo','workers':3,'max_memory_mb':1024,'cpu_quota':100,'branch':'release','env':{'FLAG':'yes'}})
        self.assertEqual(d['workers'],3);self.assertEqual(d['env'],{'FLAG':'yes'});self.assertTrue(d['restarted'])
        self.api('services.action',{'name':'demo','action':'update'});self.assertIn('git pull --ff-only origin release',self.env.calls())
        for action in ('stop','start','restart'):self.api('services.action',{'name':'demo','action':action})
        log=Path(d['path'])/'logs'/'stdout.log';log.write_text('INFO ready\nERROR broken\n')
        self.assertEqual(self.api('services.logs',{'name':'demo','grep':'error'})['lines'],['ERROR broken'])
        self.api('services.logs.clear',{'name':'demo','source':'stdout'});self.assertEqual(log.read_text(),'')
        database=Path(self.env.storage)/'database'/'demo';(database/'db.sqlite').write_text('original')
        b=self.api('backups.create',{'name':'demo'});(database/'db.sqlite').write_text('changed')
        self.api('backups.restore',{'name':'demo','filename':b['filename'],'source':'local'});self.assertEqual((database/'db.sqlite').read_text(),'original')
        self.api('webhook.set',{'name':'demo','auto_update':False});self.assertFalse(self.api('webhook.get',{'name':'demo'})['service']['auto_update'])
        self.api('services.redeploy',{'name':'demo','repo_url':'https://github.com/o/replacement.git'})
        self.api('services.delete',{'name':'demo','confirm':'wrong'},ok=False)
        self.api('services.delete',{'name':'demo','confirm':'demo','delete_files':True,'delete_backups':False})
        self.assertFalse(Path(d['path']).exists());self.assertEqual(self.api('services.list')['services'],[])
    def test_docker_webhook_update_rebuilds_and_rollback(self):
        self.deploy(runtime='docker');before=self.env.calls().count('docker build')
        self.api('webhook.test',{'name':'demo'});self.assertGreater(self.env.calls().count('docker build'),before)
        self.assertEqual(self.api('webhook.get',{'name':'demo'})['service']['last_events'][0]['result'],'updated')
        with mock.patch.dict(os.environ,{'FAIL_BUILD':'1'}):self.api('services.deploy',dict(name='broken',domain='broken.example.com',repo_url='https://github.com/o/r',runtime='docker'),ok=False)
        self.assertFalse((Path(self.env.storage)/'api'/'broken').exists());self.assertFalse((self.systemd/'broken.service').exists())
    def test_settings_and_atomic_config_failure(self):
        self.deploy();self.api('settings.set',{'domains':['example.com','example.org'],'main_domain':'example.org','defaults':{'workers':6}})
        self.assertEqual(self.api('settings.get')['defaults']['workers'],6)
        self.api('settings.set',{'storage_root':'/etc/ats'},ok=False)
        self.api('services.config.set',{'name':'demo','port':99999},ok=False)
        self.assertEqual(self.api('services.get',{'name':'demo'})['port'],8000)
        self.api('cloudflare.sync');self.assertEqual(self.api('cloudflare.status')['missing'],[])
    def test_python_deploy_and_no_first_run_prompt(self):
        shim = '#!'+sys.executable+'\n' + "import os,sys\nfrom pathlib import Path\nif sys.argv[1:3]==['-m','venv'] and len(sys.argv)>3 and sys.argv[3]!='--help':\n p=Path(sys.argv[3])/'bin';p.mkdir(parents=True);f=p/'python';f.write_text('#!/bin/sh\\nexit 0\\n');f.chmod(0o755)\nelse:os.execv("+repr(sys.executable)+",["+repr(sys.executable)+"]+sys.argv[1:])\n"
        self.fake('python3',shim)
        result=self.deploy(runtime='python')
        unit=(self.systemd/'demo.service').read_text()
        self.assertIn('/venv/bin/gunicorn',unit);self.assertIn('--bind 127.0.0.1:8000',unit)
        self.assertEqual(result['runtime'],'python')
        absent=Path(self.env.root)/'absent.yml'
        with mock.patch.dict(os.environ,{'ATS_CONFIG_FILE':str(absent)}):
            error=self.api('services.list',ok=False)
        self.assertEqual(error['code'],'not_configured');self.assertFalse(absent.exists())
    def test_encrypted_drive_backup_and_restore(self):
        self.deploy()
        database=Path(self.env.storage)/'database'/'demo';(database/'data.db').write_text('sensitive database')
        b=self.api('backups.create',{'name':'demo','gdrive':True})
        self.assertEqual(b['location'],'gdrive')
        uploaded=Path(self.env.state)/'remote'/'backups'/'demo'/b['filename']
        self.assertTrue(uploaded.read_bytes().startswith(b'ENCRYPTED:'))
        (database/'data.db').write_text('modified')
        self.api('backups.restore',{'name':'demo','filename':b['filename'],'source':'gdrive'})
        self.assertEqual((database/'data.db').read_text(),'sensitive database')
        self.api('backups.delete',{'filename':b['filename'],'source':'gdrive'})
    def test_configuration_rolls_back_on_restart_failure(self):
        self.deploy();before=(self.systemd/'demo.service').read_text()
        with mock.patch.dict(os.environ,{'FAIL_ACTION':'restart'}):self.api('services.config.set',{'name':'demo','max_memory_mb':2048},ok=False)
        self.assertEqual((self.systemd/'demo.service').read_text(),before)
        self.assertEqual(self.api('services.get',{'name':'demo'})['max_memory_mb'],512)
    def test_storage_change_keeps_previous_backups_accessible(self):
        self.deploy();database=Path(self.env.storage)/'database'/'demo';(database/'data.db').write_text('preserved')
        backup=self.api('backups.create',{'name':'demo'})
        newroot=Path(self.env.root)/'other';newroot.mkdir()
        self.api('settings.set',{'storage_root':str(newroot)})
        (database/'data.db').write_text('changed')
        self.api('backups.restore',{'name':'demo','filename':backup['filename'],'source':'local'})
        self.assertEqual((database/'data.db').read_text(),'preserved')
    def test_flask_bridge_uses_real_headless_cli(self):
        monitor=ROOT.parent/'ats-monitor'
        if not monitor.is_dir():self.skipTest('sibling ats-monitor checkout unavailable')
        sys.path.insert(0,str(monitor))
        try:import manage_api
        except ImportError:self.skipTest('Flask is required for cross-repository bridge check')
        self.deploy()
        result=manage_api.ats_call('services.get',{'name':'demo'})
        self.assertEqual(result['name'],'demo');self.assertEqual(result['runtime'],'node')
        result=manage_api.ats_call('services.config.set',{'name':'demo','workers':5});self.assertEqual(result['workers'],5)
if __name__=='__main__':unittest.main()

import { mkdtemp, writeFile, rm, chmod } from 'node:fs/promises';
import { createWriteStream } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { ZipFile } from 'yazl';
import { scanMalware,isolatedScannerArguments } from '../server/malware';
import { execFile } from 'node:child_process';
import { createServer } from 'node:net';
import { HubError } from '../shared/schema';

const marker = 'TEAM_RAZKA_HARMLESS_SCANNER_SELF_TEST_20261221';
if (process.argv.includes('--signature')) {
  process.stdout.write(`Razka.Scanner.SelfTest:0:*:${Buffer.from(marker).toString('hex')}\n`);
} else {
  const folder = await mkdtemp(path.join(tmpdir(),'razka-scanner-check-'));
  await chmod(folder,0o755);
  async function archive(name: string, contents: string) {
    const zip = new ZipFile(), file = path.join(folder,name);
    zip.addBuffer(Buffer.from('{"Name":"Scanner check"}'),'vehicles/scanner_test/info.json');
    zip.addBuffer(Buffer.from(contents),'vehicles/scanner_test/fixture.txt');
    zip.end(); await pipeline(zip.outputStream,createWriteStream(file)); return file;
  }
  try {
    const clean=await archive('clean.zip','Harmless clean test content');
    await scanMalware(clean);
    if(process.env.MOD_SCANNER_SANDBOX==='linux'){
      const server=createServer(socket=>socket.destroy());await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));
      try{
        const port=(server.address() as {port:number}).port;
        const probe=`import os,socket\nassert os.getuid()==65534\nassert os.getenv('RAZKA_PRIVATE_CANARY') is None\nassert os.getenv('GITHUB_TOKEN') is None\nassert not os.path.exists('/home/runner/work')\nassert not os.path.exists('/proc/${process.pid}')\nfor f in ['/input/mod.zip','/var/lib/clamav/razka-selftest.ndb']:\n try:\n  open(f,'ab').close()\n  raise AssertionError('write succeeded')\n except OSError: pass\ns=socket.socket();s.settimeout(1)\ntry:\n s.connect(('127.0.0.1',${port}))\n raise AssertionError('host network reachable')\nexcept OSError: pass\nprint('Scanner isolation verified: unprivileged user, no publishing credentials, no host workspace, no host process access, read-only input and definitions, no host network.')`;
        await new Promise<void>((resolve,reject)=>execFile('/usr/bin/sudo',isolatedScannerArguments(clean,['/usr/bin/python3','-I','-c',probe]),{windowsHide:true,timeout:20000,maxBuffer:32768,env:{PATH:'/usr/bin:/bin',RAZKA_PRIVATE_CANARY:'synthetic-fixture'}},(error,stdout)=>{if(error)reject(error);else{console.log(stdout.trim());resolve();}}));
      }finally{await new Promise<void>(resolve=>server.close(()=>resolve()));}
    }
    const detection = await archive('detection.zip',marker);
    let blocked = false;
    try { await scanMalware(detection); } catch(error) { if(error instanceof HubError && error.code === 'ARCHIVE_QUARANTINED') blocked=true; else throw error; }
    if(!blocked) throw new Error('Scanner did not detect the harmless self-test signature. Publication must remain disabled.');
    let unavailable = false;
    try { await scanMalware(path.join(folder,'missing.zip')); } catch(error) { if(error instanceof HubError && error.code === 'MALWARE_SCANNER_UNAVAILABLE') unavailable=true; else throw error; }
    if(!unavailable) throw new Error('Scanner did not block an incomplete scan.');
    console.log('Scanner verified: clean archive accepted; harmless detection fixture quarantined; incomplete scan blocked. No mod was published.');
  } finally { await rm(folder,{recursive:true,force:true}); }
}

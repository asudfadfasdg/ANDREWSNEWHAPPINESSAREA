import { mkdtemp, writeFile, rm, chmod } from 'node:fs/promises';
import { createWriteStream } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { ZipFile } from 'yazl';
import { scanMalware } from '../server/malware';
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
    await scanMalware(await archive('clean.zip','Harmless clean test content'));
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

import {mkdtemp,chmod,rm} from 'node:fs/promises';
import {createWriteStream} from 'node:fs';
import {pipeline} from 'node:stream/promises';
import os from 'node:os';
import path from 'node:path';
import {ZipFile} from 'yazl';
import {allowIsolatedArchiveRead,createPublicationStagingFolder,validatePublicationArchive} from '../server/isolated-archive';
const folder=await mkdtemp(path.join(os.tmpdir(),'razka-archive-isolation-'));
await chmod(folder,0o755);
try{
  for(const [name,entry,content,expected] of [['clean','vehicles/fixture/info.json','{}','ok'],['executable','vehicles/fixture/unsafe.ps1','fixture only','UNSAFE_ZIP'],['lua','lua/ge/extensions/fixture.lua','os.execute("fixture")','ARCHIVE_QUARANTINED']]){
    const file=path.join(folder,name+'.zip'),zip=new ZipFile();zip.addBuffer(Buffer.from(content),entry,{compress:false});zip.end();await pipeline(zip.outputStream,createWriteStream(file));await chmod(file,0o644);
    const code=await validatePublicationArchive(file).then(()=> 'ok',error=>error.code);if(code!==expected)throw new Error('An isolated archive decision failed: '+name);
  }
  const stage=await createPublicationStagingFolder();
  try{
    const file=path.join(stage,'compressed.zip'),zip=new ZipFile();
    zip.addBuffer(Buffer.from(JSON.stringify({text:'0123456789abcdef'.repeat(120000)})),'locales/translations/fr_FR/main.translation.json');
    zip.addBuffer(Buffer.from('return {}'),'lua/ge/extensions/fixture.lua');
    zip.end();await pipeline(zip.outputStream,createWriteStream(file,{flags:'wx',mode:0o600}));
    await allowIsolatedArchiveRead(stage,file);
    const result=await validatePublicationArchive(file);
    if(result.files!==2)throw new Error('Publishing staging archive verification failed');
  }finally{await rm(stage,{recursive:true,force:true});}
  console.log('Isolated archive verification accepted a normal mod and a compressed publishing-stage archive, and rejected native scripts and risky Lua.');
}finally{await rm(folder,{recursive:true,force:true});}

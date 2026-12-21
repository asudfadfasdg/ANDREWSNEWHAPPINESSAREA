import {mkdtemp,chmod,rm} from 'node:fs/promises';
import {createWriteStream} from 'node:fs';
import {pipeline} from 'node:stream/promises';
import os from 'node:os';
import path from 'node:path';
import {ZipFile} from 'yazl';
import {validatePublicationArchive} from '../server/isolated-archive';
const folder=await mkdtemp(path.join(os.tmpdir(),'razka-archive-isolation-'));
await chmod(folder,0o755);
try{
  for(const [name,entry,content,expected] of [['clean','vehicles/fixture/info.json','{}','ok'],['executable','vehicles/fixture/unsafe.ps1','fixture only','UNSAFE_ZIP'],['lua','lua/ge/extensions/fixture.lua','os.execute("fixture")','ARCHIVE_QUARANTINED']]){
    const file=path.join(folder,name+'.zip'),zip=new ZipFile();zip.addBuffer(Buffer.from(content),entry,{compress:false});zip.end();await pipeline(zip.outputStream,createWriteStream(file));await chmod(file,0o644);
    const code=await validatePublicationArchive(file).then(()=> 'ok',error=>error.code);if(code!==expected)throw new Error('An isolated archive decision failed: '+name);
  }
  console.log('Isolated archive verification accepted a normal mod and rejected native scripts and risky Lua.');
}finally{await rm(folder,{recursive:true,force:true});}

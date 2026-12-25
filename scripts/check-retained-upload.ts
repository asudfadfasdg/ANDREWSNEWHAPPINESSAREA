import {createHash,randomBytes} from 'node:crypto';
import {ZipFile} from 'yazl';
import {mkdir,mkdtemp,writeFile,chmod,rm,stat} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {allowIsolatedArchiveRead,createPublicationStagingFolder,validatePublicationArchive} from '../server/isolated-archive';
import {scanMalware} from '../server/malware';
const asset=process.env.TEST_ASSET_ID||'', expected=process.env.TEST_SHA256||'', repo=process.env.GITHUB_REPOSITORY||'';
if(!/^\d+$/.test(asset)||!/^([a-f0-9]{64})$/.test(expected)||!/^[-\w.]+\/[-\w.]+$/.test(repo)||!process.env.GITHUB_TOKEN) throw new Error('Invalid diagnostic inputs');
let url=new URL('https://api.github.com/repos/'+repo+'/releases/assets/'+asset);
let response:Response|undefined;
for(let i=0;i<6;i++){
  if(url.protocol!=='https:'||!['api.github.com','github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'].includes(url.hostname))throw new Error('Unsupported asset origin');
  response=await fetch(url,{headers:url.hostname==='api.github.com'?{authorization:'Bearer '+process.env.GITHUB_TOKEN,accept:'application/octet-stream','user-agent':'TeamRazkaProgram','x-github-api-version':'2026-03-10'}:{},redirect:'manual'});
  if(response.status>=300&&response.status<400&&response.headers.get('location')){await response.body?.cancel();url=new URL(response.headers.get('location')!,url);continue;}break;
}
let bytes:Buffer, exact=false;
if(response?.ok&&response.body&&!response.headers.get('content-type')?.includes('application/json')){
const reader=response.body.getReader(), chunks:Buffer[]=[];let total=0;
for(;;){const {done,value}=await reader.read();if(done)break; total+=value.length;if(total>593552){await reader.cancel();throw new Error('Unexpected diagnostic asset size');}chunks.push(Buffer.from(value));}
bytes=Buffer.concat(chunks);
if(bytes.length!==593552||createHash('sha256').update(bytes).digest('hex')!==expected)throw new Error('Diagnostic asset integrity mismatch');
exact=true;console.log('Exact retained archive hash and size verified');
}else{
console.log('Draft access unavailable under read-only credentials (HTTP '+response?.status+'); using synthetic compressed regression fixture');
const zip=new ZipFile();zip.addEmptyDirectory('locales/');zip.addEmptyDirectory('locales/translations/');
zip.addBuffer(Buffer.from(JSON.stringify({text:randomBytes(512*1024).toString('hex')+'x'.repeat(2500000)})),'locales/translations/fr_FR/main.translation.json');
zip.addBuffer(Buffer.from('fixture'),'locales/translations/اختبار.txt');zip.addBuffer(Buffer.from('return {}'),'lua/ge/extensions/test.lua');
const chunks:Buffer[]=[];zip.end();
for await(const part of zip.outputStream){chunks.push(Buffer.from(part));}
bytes=Buffer.concat(chunks);
}
const old=await mkdtemp(path.join(process.env.RUNNER_TEMP||os.tmpdir(),'razka-publish-repro-'));
const fresh=await createPublicationStagingFolder();
async function probe(label:string,file:string){const info=await stat(file);const result=await validatePublicationArchive(file).then(()=> 'ok',e=>e.code||e.name);console.log(JSON.stringify({probe:label,mode:(info.mode&0o777).toString(8),result}));return result;}
try{
 const original=path.join(old,'TEAMrazka.zip');await writeFile(original,bytes,{flag:'wx'});
 const baseline=await probe('runner-temp-default-mode',original);
 await chmod(original,0o600);await probe('runner-temp-private-mode',original);
 await chmod(original,0o444);
 const permission=await probe('runner-temp-read-only',original);
 const candidate=path.join(fresh,'TEAMrazka.zip');await writeFile(candidate,bytes,{flag:'wx',mode:0o600});await allowIsolatedArchiveRead(fresh,candidate);
 const staged=await probe('os-temp-read-only',candidate);
 if(staged==='ok'){const scan=await scanMalware(candidate);console.log('Verified malware scan: '+scan.engine+'; exact archive: '+exact);}
 else throw new Error('The candidate archive verifier still failed');
}finally{await rm(old,{recursive:true,force:true});await rm(fresh,{recursive:true,force:true});}

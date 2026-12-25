import {createHash} from 'node:crypto';
import {mkdir,mkdtemp,writeFile,chmod,rm,stat} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {validatePublicationArchive} from '../server/isolated-archive';
import {scanMalware} from '../server/malware';
const asset=process.env.TEST_ASSET_ID||'', expected=process.env.TEST_SHA256||'', repo=process.env.GITHUB_REPOSITORY||'';
if(!/^\d+$/.test(asset)||!/^([a-f0-9]{64})$/.test(expected)||!/^[-\w.]+\/[-\w.]+$/.test(repo)||!process.env.GITHUB_TOKEN) throw new Error('Invalid diagnostic inputs');
let url=new URL('https://api.github.com/repos/'+repo+'/releases/assets/'+asset);
let response:Response|undefined;
for(let i=0;i<6;i++){
  if(url.protocol!=='https:'||!['api.github.com','github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'].includes(url.hostname))throw new Error('Unsupported asset origin');
  response=await fetch(url,{headers:url.hostname==='api.github.com'?{authorization:'Bearer '+process.env.GITHUB_TOKEN,accept:'application/octet-stream','user-agent':'TeamRazkaProgram'}:{},redirect:'manual'});
  if(response.status>=300&&response.status<400&&response.headers.get('location')){await response.body?.cancel();url=new URL(response.headers.get('location')!,url);continue;}break;
}
if(!response?.ok||!response.body||response.headers.get('content-type')?.includes('application/json'))throw new Error('Unable to read the retained draft');
const reader=response.body.getReader(), chunks:Buffer[]=[];let total=0;
for(;;){const {done,value}=await reader.read();if(done)break; total+=value.length;if(total>593552){await reader.cancel();throw new Error('Unexpected diagnostic asset size');}chunks.push(Buffer.from(value));}
const bytes=Buffer.concat(chunks);
if(bytes.length!==593552||createHash('sha256').update(bytes).digest('hex')!==expected)throw new Error('Diagnostic asset integrity mismatch');
console.log('Exact retained archive hash and size verified');
const old=await mkdtemp(path.join(process.env.RUNNER_TEMP||os.tmpdir(),'razka-publish-repro-'));
const fresh=await mkdtemp(path.join(os.tmpdir(),'razka-publish-repro-'));
async function probe(label:string,file:string){const info=await stat(file);const result=await validatePublicationArchive(file).then(()=> 'ok',e=>e.code||e.name);console.log(JSON.stringify({probe:label,mode:(info.mode&0o777).toString(8),result}));return result;}
try{
 const original=path.join(old,'TEAMrazka.zip');await writeFile(original,bytes,{flag:'wx'});
 const baseline=await probe('runner-temp-default-mode',original);
 await chmod(original,0o444);
 const permission=await probe('runner-temp-read-only',original);
 const candidate=path.join(fresh,'TEAMrazka.zip');await writeFile(candidate,bytes,{flag:'wx'});await chmod(candidate,0o444);
 const staged=await probe('os-temp-read-only',candidate);
 if(staged==='ok'){const scan=await scanMalware(candidate);console.log('Verified malware scan: '+scan.engine);}
 else throw new Error('The candidate archive verifier still failed');
}finally{await rm(old,{recursive:true,force:true});await rm(fresh,{recursive:true,force:true});}

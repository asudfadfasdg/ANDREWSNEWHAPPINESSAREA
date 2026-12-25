import {execFile} from 'node:child_process';
import {chmod,lstat,mkdtemp} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {HubError} from '../shared/schema';
import {validateArchive} from './archive';
import {isolatedScannerArguments} from './malware';
export async function createPublicationStagingFolder(){
  return mkdtemp(path.join(os.tmpdir(),'razka-publish-'));
}
export async function allowIsolatedArchiveRead(folder:string,file:string){
  if(path.dirname(path.resolve(file))!==path.resolve(folder))throw new HubError('ARCHIVE_VALIDATOR_UNAVAILABLE','Invalid publication staging path.',503);
  const dir=await lstat(folder),info=await lstat(file);
  if(!dir.isDirectory()||dir.isSymbolicLink()||!info.isFile()||info.isSymbolicLink())throw new HubError('ARCHIVE_VALIDATOR_UNAVAILABLE','Invalid publication staging file.',503);
  await chmod(file,0o444);
  await chmod(folder,0o711);
}
export async function validatePublicationArchive(file:string){
  if(process.env.MOD_SCANNER_SANDBOX!=='linux')return validateArchive(file);
  const validator=path.resolve(process.env.MOD_ARCHIVE_VALIDATOR_PATH||'dist/security/archive-validator.cjs'),node=process.env.MOD_ARCHIVE_NODE_PATH||process.execPath;
  if(process.platform!=='linux')throw new HubError('ARCHIVE_VALIDATOR_UNAVAILABLE','Archive isolation is unavailable.',503);
  for(const name of [file,validator,node]){const info=await lstat(name).catch(()=>null);if(!info?.isFile()||info.isSymbolicLink())throw new HubError('ARCHIVE_VALIDATOR_UNAVAILABLE','The isolated archive verifier is unavailable.',503);}
  const mounts=['--dir','/tool','--ro-bind',validator,'/tool/validator.cjs','--ro-bind',node,'/tool/node'];
  const args=isolatedScannerArguments(file,['/tool/node','--max-old-space-size=512','/tool/validator.cjs'],mounts);
  return new Promise<{files:number;unpackedBytes:number}>((resolve,reject)=>execFile('/usr/bin/sudo',args,{timeout:600000,maxBuffer:4096,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},cwd:'/tmp'},(error,stdout,stderr)=>{
    let result:any;try{result=JSON.parse(stdout);}catch{}
    if(!error&&result?.ok===true&&Number.isSafeInteger(result.files)&&Number.isSafeInteger(result.unpackedBytes))return resolve(result);
    if(process.env.MOD_SCANNER_DIAGNOSTICS==='self-test')console.error(JSON.stringify({validatorExit:error?.code,diagnostic:String(stderr||'').slice(0,1500)}));
    if(error?.code===1&&['UNSAFE_ZIP','INVALID_ZIP','ARCHIVE_QUARANTINED'].includes(result?.code))return reject(new HubError(result.code,'The archive requires security review before publication.'));
    reject(new HubError('ARCHIVE_VALIDATOR_UNAVAILABLE','The isolated archive verifier did not complete. Publication was stopped.',503));
  }));
}

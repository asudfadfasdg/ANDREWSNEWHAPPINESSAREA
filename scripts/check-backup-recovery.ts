import {DatabaseSync} from 'node:sqlite';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {mkdtemp,readFile,writeFile,rm,stat} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
const execute=promisify(execFile),folder=await mkdtemp(path.join(os.tmpdir(),'razka-recovery-check-'));
try{
  const source=path.join(folder,'synthetic.sqlite'),encrypted=path.join(folder,'backup.age'),identity=path.join(folder,'offline-test-key.txt'),restored=path.join(folder,'restored.sqlite');
  const db=new DatabaseSync(source);db.exec('PRAGMA foreign_keys=ON;CREATE TABLE users(id TEXT PRIMARY KEY);CREATE TABLE sessions(id TEXT PRIMARY KEY,user_id TEXT REFERENCES users(id),revoked_at INTEGER);');db.prepare('INSERT INTO users VALUES(?)').run('fixture-only');db.prepare('INSERT INTO sessions VALUES(?,?,NULL)').run('fixture-session','fixture-only');db.close();
  await execute('age-keygen',['-o',identity],{timeout:10000,maxBuffer:4096});
  const key=await readFile(identity,'utf8'),recipient=/^# public key: (age1\w+)$/m.exec(key)?.[1];assert.ok(recipient);
  await execute('age',['-r',recipient!,'-o',encrypted,source],{timeout:10000,maxBuffer:4096});
  await execute('age',['-d','-i',identity,'-o',restored,encrypted],{timeout:10000,maxBuffer:4096});
  const digest=(bytes:Uint8Array)=>createHash('sha256').update(bytes).digest('hex');assert.equal(digest(await readFile(source)),digest(await readFile(restored)));
  const copy=new DatabaseSync(restored);assert.equal(copy.prepare('PRAGMA integrity_check').get()!.integrity_check,'ok');assert.equal(copy.prepare('PRAGMA foreign_key_check').all().length,0);
  copy.exec('BEGIN IMMEDIATE;UPDATE sessions SET revoked_at=1 WHERE revoked_at IS NULL;COMMIT;');assert.equal(copy.prepare('SELECT count(*) n FROM sessions WHERE revoked_at IS NULL').get()!.n,0);copy.close();
  const bytes=await readFile(encrypted);bytes[bytes.length-1]^=1;const corrupt=path.join(folder,'corrupt.age');await writeFile(corrupt,bytes);
  let rejected=false;try{await execute('age',['-d','-i',identity,'-o',path.join(folder,'rejected-partial.sqlite'),corrupt],{timeout:10000,maxBuffer:4096});}catch{rejected=true;}assert.ok(rejected);
  console.log(JSON.stringify({test:'synthetic encrypted backup and recovery',encryptedBytes:(await stat(encrypted)).size,byteIdentity:true,sqliteIntegrity:true,foreignKeys:true,restoredSessionsRevoked:true,tamperedCiphertextRejected:true,productionDataUsed:false}));
}finally{await rm(folder,{recursive:true,force:true});}

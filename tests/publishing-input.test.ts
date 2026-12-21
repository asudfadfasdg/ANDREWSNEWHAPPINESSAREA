import {expect,it} from 'vitest';
import {publishingJob,boundedAsset} from '../server/publishing-input';
const id='11111111-2222-4333-8444-555555555555',repository='fixture/repo';
const job=()=>({id,repository,releaseId:'123',filename:'mod.zip',size:10,sha256:'a'.repeat(64),metadata:{name:'Fixture',creator:'Fixture',type:'car'},distributionConfirmed:true,parts:[{part_index:0,asset_id:'456',size:10,sha256:'b'.repeat(64)}]});
it('binds all download work to the approved upload and exact bounded part sizes',()=>{
  expect(publishingJob(job(),id,repository).size).toBe(10);
  for(const input of [{...job(),id:crypto.randomUUID()},{...job(),size:2**40},{...job(),repository:'other/repo'},{...job(),parts:Array(1000).fill(job().parts[0])},{...job(),parts:[{...job().parts[0],size:999999999}]}])expect(()=>publishingJob(input,id,repository)).toThrow();
});
it('stops oversized and truncated storage streams while preserving exact bytes',async()=>{
  const stream=(size:number)=>new ReadableStream<Uint8Array>({start(controller){controller.enqueue(new Uint8Array(size).fill(7));controller.close();}});
  expect(new Uint8Array(await new Response(boundedAsset(stream(10),10)).arrayBuffer())).toEqual(new Uint8Array(10).fill(7));
  await expect(new Response(boundedAsset(stream(11),10)).arrayBuffer()).rejects.toThrow();
  await expect(new Response(boundedAsset(stream(9),10)).arrayBuffer()).rejects.toThrow();
});

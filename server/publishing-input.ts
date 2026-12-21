import {uploadSchema} from '../shared/schema';
export function publishingJob(input:unknown,id:string,repository:string){
  const value=input as any,job=uploadSchema.parse(value),chunk=32*1024*1024;
  if(value.id!==id||value.repository!==repository||!/^\d+$/.test(String(value.releaseId))||!Array.isArray(value.parts)||value.parts.length!==Math.ceil(job.size/chunk))throw new Error('The approved publication job is invalid.');
  const parts=value.parts as {part_index:number;asset_id:string;size:number;sha256:string}[];
  for(let index=0;index<parts.length;index++){const part=parts[index];if(part.part_index!==index||!/^\d+$/.test(part.asset_id)||part.size!==Math.min(chunk,job.size-index*chunk)||!/^[a-f0-9]{64}$/.test(part.sha256))throw new Error('The approved publication parts are invalid.');}
  return {...job,id,repository,releaseId:String(value.releaseId),parts};
}
export function boundedAsset(source:ReadableStream<Uint8Array>,size:number){
  let bytes=0;
  return source.pipeThrough(new TransformStream<Uint8Array,Uint8Array>({transform(chunk,controller){bytes+=chunk.byteLength;if(bytes>size)throw new Error('An upload part exceeded its approved size.');controller.enqueue(chunk);},flush(){if(bytes!==size)throw new Error('An upload part was incomplete.');}}));
}

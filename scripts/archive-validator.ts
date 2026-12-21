import {validateArchive} from '../server/archive';
import {HubError} from '../shared/schema';
validateArchive('/input/mod.zip').then(result=>console.log(JSON.stringify({ok:true,...result}))).catch(error=>{
  console.log(JSON.stringify({ok:false,code:error instanceof HubError?error.code:'INVALID_ZIP'}));process.exitCode=1;
});

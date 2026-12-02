import assert from 'node:assert/strict';
import { test } from 'node:test';
import { A1_LAUNCH_SPECS as specs, retryOnce, OracleError } from './retry.mjs';
const domains = ['AD-3', 'AD-1', 'AD-2'];
const config = { tenancy:'test', compartment:'test', subnet:'test', sshPublicKey:'public' };
const unavailable = () => new OracleError(500, 'OutOfHostCapacity', 'Out of host capacity');
function fixture({ statuses = () => ['OUT_OF_HOST_CAPACITY'], launch = async () => { throw unavailable(); }, existing = false } = {}) {
  const calls = { lists: [], reports: [], launches: [], events: [], logs: [], disabled:0 };
  const client = {
    async *list(service, path) {
      calls.lists.push(path);
      if (path === 'instances' && existing) yield {shape:specs[0].shape,id:'already',lifecycleState:'RUNNING'};
      if (path === 'availabilityDomains') for (const name of domains) yield {name};
      if (path === 'images') yield {id:'image',displayName:'Canonical-Ubuntu-24.04-test-aarch64',lifecycleState:'AVAILABLE'};
    },
    async capacityReport(domain, sizes) {
      calls.reports.push(domain);
      return {data:{shapeAvailabilities:sizes.flatMap(spec => statuses(domain,spec).map(availabilityStatus => ({
        instanceShape:spec.shape,instanceShapeConfig:{ocpus:spec.ocpus,memoryInGBs:spec.memoryGB},availabilityStatus
      })))}};
    },
    async launch(details,token) { calls.launches.push({details,token}); return launch(details,token,calls.launches.length); }
  };
  return { calls, run: (slot=0) => retryOnce(client,config,{probeAt:slot*300000,attemptId:'test-id',log:s=>calls.logs.push(s),onEvent:e=>calls.events.push(e),disable:()=>{calls.disabled++;}})};
}
test('rotates all 12 pairs, one real launch and twelve reported outcomes per cycle', async()=>{
  const pairs = new Set();
  for(let slot=0;slot<12;slot++){
    const {calls,run}=fixture();
    assert.equal(await run(slot),'no-capacity');
    assert.equal(calls.reports.length,3); assert.equal(calls.launches.length,1);
    assert.equal(calls.events.filter(e=>e.type==='no-capacity').length,12);
    assert.equal(calls.events.filter(e=>e.type==='no-capacity' && e.httpStatus===500).length,1);
    assert.equal(calls.events.filter(e=>e.type==='no-capacity' && e.httpStatus===null).length,11);
    assert.equal(calls.lists.filter(x=>x==='images').length,1);
    assert.equal(calls.disabled,0);
    const d=calls.launches[0].details; pairs.add(d.availabilityDomain+':'+d.shapeConfig.ocpus+':'+d.shapeConfig.memoryInGBs);
  }
  assert.equal(pairs.size,12);
});
test('successful direct launch stops immediately and disables schedule',async()=>{
  const {calls,run}=fixture({launch:async()=>({data:{id:'created'},oracleRequestId:'req'})});
  assert.equal(await run(),'launched'); assert.equal(calls.launches.length,1);
  assert.equal(calls.disabled,1); assert.equal(calls.events.find(e=>e.type==='launched').instanceId,'created');
});
test('existing instance stops before images, reports or launches',async()=>{
  const {calls,run}=fixture({existing:true});
  assert.equal(await run(),'existing'); assert.deepEqual(calls.lists,['instances']); assert.equal(calls.reports.length,0);
  assert.equal(calls.launches.length,0); assert.equal(calls.disabled,1);
});
test('reported available takes priority in larger configuration; duplicate entries retain AVAILABLE precedence',async()=>{
  const {calls,run}=fixture({statuses:(domain,spec)=>domain==='AD-3'&&spec===specs[0]?['OUT_OF_HOST_CAPACITY','AVAILABLE']:['OUT_OF_HOST_CAPACITY'],launch:async()=>({data:{id:'created'}})});
  assert.equal(await run(11),'launched'); assert.equal(calls.launches.length,1);
  assert.equal(calls.launches[0].details.availabilityDomain,'AD-3');
  assert.equal(calls.launches[0].details.shapeConfig.ocpus,2);
});
test('unknown report attempts launch even when not the scheduled probe',async()=>{
  const {calls,run}=fixture({statuses:(domain,spec)=>domain==='AD-3'&&spec===specs[0]?[]:['OUT_OF_HOST_CAPACITY'],launch:async()=>({data:{id:'created'}})});
  assert.equal(await run(11),'launched'); assert.equal(calls.launches[0].details.availabilityDomain,'AD-3');
});
test('ambiguous launch error aborts instead of attempting another VM',async()=>{
  const {calls,run}=fixture({launch:async()=>{throw new Error('network timeout');}});
  await assert.rejects(run(),/network timeout/); assert.equal(calls.launches.length,1); assert.equal(calls.disabled,0);
});
test('429 retries use identical token and preserve one launch configuration',async()=>{
  const original=globalThis.setTimeout; globalThis.setTimeout=(fn)=>{queueMicrotask(fn);};
  try {
    const {calls,run}=fixture({launch:async(_d,_t,n)=>{if(n===1)throw new OracleError(429,'TooManyRequests','throttled'); throw unavailable();}});
    assert.equal(await run(),'no-capacity'); assert.equal(calls.launches.length,2);
    assert.equal(calls.launches[0].token,calls.launches[1].token);
    assert.deepEqual(calls.launches[0].details,calls.launches[1].details);
  } finally {globalThis.setTimeout=original;}
});
test('persistent launch throttling remains unknown',async()=>{
  const original=globalThis.setTimeout; globalThis.setTimeout=(fn)=>{queueMicrotask(fn);};
  try{
    const {calls,run}=fixture({launch:async()=>{throw new OracleError(429,'TooManyRequests','throttled');}});
    await assert.rejects(run(),e=>e.status===429);
    assert.equal(calls.launches.length,3); assert.equal(calls.disabled,0);
    assert.equal(calls.events.filter(e=>e.type==='throttled').length,1);
  } finally{globalThis.setTimeout=original;}
});
test('cached signing key still validates changed credentials and preserves signed requests', async()=>{
  const {generateKeyPairSync,createHash}=await import('node:crypto');
  const {oracleClient}=await import('./retry.mjs');
  const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
  const apiKey=privateKey.export({type:'pkcs8',format:'pem'});
  const fingerprint=createHash('md5').update(publicKey.export({type:'spki',format:'der'})).digest('hex').match(/../g).join(':');
  const cfg={...config,apiKey,fingerprint,region:'us-ashburn-1',user:'test'};
  const req=async(_url,{headers})=>{
    assert.match(headers.authorization,/Signature version="1"/);
    return new Response('[]',{status:200});
  };
  for(let i=0;i<2;i++) {
    const client=oracleClient(cfg,req);
    const items=[];
    for await(const item of client.list('iaas','instances',{})) items.push(item);
    assert.deepEqual(items,[]);
  }
  assert.throws(()=>oracleClient({...cfg,fingerprint:'00'},req),/does not match/);
  assert.throws(()=>oracleClient({...cfg,apiKey:'not a key'},req),/complete, unencrypted/);
});

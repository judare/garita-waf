// Mide a Garita con las muestras de WAF Comparison Project (https://github.com/openappsec/waf-comparison-project), las
// mismas con que sus autores miden a AWS WAF, Azure, Cloudflare, F5 y otros. Las muestras no van en este repo:
//   node test/comparison.mjs target/release/waf cuerpo 5700 1 salida.json <carpeta>/Malicious/*.json     # ataques
//   WANT=stop node test/comparison.mjs target/release/waf cuerpo 5700 0.1 salida.json <carpeta>/Legitimate/*.json   # uso real
// El número es qué parte se manda (1 = todo). Con `WANT=stop` la salida trae lo detenido y su regla; si no, lo que pasó.
import { spawn } from 'node:child_process'; import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'; import http from 'node:http'; import { join, basename } from 'node:path'; import { tmpdir } from 'node:os'
process.title='waf-wcp'
const [,,bin,profile,port,rate,out,...files]=process.argv, base=+port, dir=mkdtempSync(join(tmpdir(),'waf-wcp-')), wait=ms=>new Promise(r=>setTimeout(r,ms))
writeFileSync(join(dir,'waf.toml'),`proxy_listen="127.0.0.1:${base}"\ncheck_listen="127.0.0.1:${base+2}"\ndata_dir="${dir}/data"\nlists="${dir}"\n[[apps]]\nid="a"\nname="A"\nhosts=["a.co"]\nupstream="127.0.0.1:${base+1}"\n${profile==='fabrica'?'':'body="deny"\n'}flood_per_minute=60000\n`)
const app=http.createServer({maxHeaderSize:262144},(q,r)=>{q.on('error',()=>{});q.resume();q.on('end',()=>r.end('ok'))});app.keepAliveTimeout=60000;app.listen(base+1)
const waf=spawn(bin,[join(dir,'waf.toml')],{stdio:['ignore','ignore','inherit']});process.on('exit',()=>{waf.kill();try{rmSync(dir,{recursive:true,force:true})}catch{}});await wait(1500)
const agent=new http.Agent({keepAlive:true,maxSockets:32})
const send=(x,ip)=>new Promise(ok=>{let q;const h={};for(const[k,v]of Object.entries(x.headers??{})){if(/^(host|connection|content-length|transfer-encoding|x-real-ip|accept-encoding|proxy-.*)$/i.test(k)||k.startsWith(':'))continue;try{http.validateHeaderName(k);http.validateHeaderValue(k,String(v));h[k]=String(v)}catch{h[k]=Buffer.from(String(v)).toString('latin1').replace(/[^\t\x20-\x7e\x80-\xff]/g,'')}}
  const d=x.data?Buffer.from(typeof x.data==='string'?x.data:JSON.stringify(x.data)):null;h.host='a.co';h['x-real-ip']=ip;if(d)h['content-length']=d.length
  const path=encodeURI(x.url).replace(/%25/g,'%').replace(/#.*/,'')||'/'
  try{q=http.request({host:'127.0.0.1',port:base,agent,method:x.method,path,headers:h},r=>{r.resume();r.on('end',()=>ok(r.statusCode));r.on('error',()=>ok(0))});q.on('error',()=>ok(0));q.setTimeout(8000,()=>q.destroy());q.end(d??undefined)}catch{ok(-1)}})
let n=0,seed=7;const rnd=()=>((seed=(seed*48271)%2147483647)/2147483647);const res={},bad=[]
// de a un objeto: hay archivos que no caben en un texto de Node
function objects(b){const out=[];let deep=0,from=0,i=0;const n=b.length;while(i<n){const c=b[i];if(c===34){i++;while(b[i]!==34)i+=b[i]===92?2:1}else if(c===123){if(deep++===0)from=i}else if(c===125&&--deep===0&&(+rate>=1||rnd()<+rate))out.push(b.subarray(from,i+1));i++}return out}
for(const f of files){const list=objects(readFileSync(f));const r=res[basename(f,'.json')]={n:list.length,stop:0,odd:{}};let at=0
  await Promise.all(Array.from({length:32},async()=>{while(at<list.length){const x=JSON.parse(list[at++]),i=n++,ip=`100.${64+(i>>16)}.${i>>8&255}.${i&255}`,s=await send(x,ip);const st=s===403||s===413;if(st)r.stop++;else if(s!==200)r.odd[s]=(r.odd[s]??0)+1;if(bad.length<20000&&(process.env.WANT==='stop'?st:!st))bad.push({f:basename(f),ip,s,method:x.method,url:x.url.slice(0,1500),data:String(x.data??'').slice(0,1500),headers:process.env.WANT==='stop'?x.headers:undefined})}}))}
const t=Object.values(res).reduce((a,r)=>[a[0]+r.n,a[1]+r.stop],[0,0]);const odd={};for(const r of Object.values(res))for(const[k,v]of Object.entries(r.odd))odd[k]=(odd[k]??0)+v
if(files.length<20)for(const[k,r]of Object.entries(res))console.log(k.padEnd(14),r.stop+'/'+r.n,(100*r.stop/r.n).toFixed(2)+'%',JSON.stringify(r.odd))
console.log(profile,'detenidas',t[1]+'/'+t[0],(100*t[1]/t[0]).toFixed(3)+'%','otros',JSON.stringify(odd))
if(process.env.WANT==='stop'){await wait(3000);waf.kill();await new Promise(r=>waf.on('exit',r));const by=new Map();for(const l of readFileSync(join(dir,'data/events.jsonl'),'utf8').trim().split('\n')){const e=JSON.parse(l);by.set(e.ip,[...(by.get(e.ip)??[]),{rule:e.rule,where:e.where,sample:e.sample,action:e.action}])}for(const b of bad)b.hits=by.get(b.ip)??[]}
writeFileSync(out,JSON.stringify(bad));process.exit()

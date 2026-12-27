// Mide a Garita con las muestras de blazehttp (https://github.com/chaitin/blazehttp): solicitudes crudas, `.black` son
// ataques y `.white` uso real. Cada una desde otra IP. Las muestras no van en este repo (son GPL-3.0):
//   git clone --depth 1 https://github.com/chaitin/blazehttp <carpeta>
//   node test/blaze.mjs target/release/waf <carpeta>/testcases [fabrica|cuerpo|todo] [detalle.json]
import { spawn } from 'node:child_process'; import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'; import http from 'node:http'; import net from 'node:net'; import { tmpdir } from 'node:os'; import { join, relative } from 'node:path'
process.title='waf-blaze'
const [,,bin,samples,profile='fabrica',out]=process.argv
if(!bin||!samples) { console.error('node test/blaze.mjs <binario> <testcases> [fabrica|cuerpo|todo] [detalle.json]'); process.exit(2) }
const base={fabrica:5720,cuerpo:5730,todo:5740}[profile]; if(!base) throw new Error('perfil: fabrica, cuerpo o todo')
const dir=mkdtempSync(join(tmpdir(),'waf-blaze-')), wait=ms=>new Promise(r=>setTimeout(r,ms))
writeFileSync(join(dir,'waf.toml'),`proxy_listen="127.0.0.1:${base}"\ncheck_listen="127.0.0.1:${base+2}"\ndata_dir="${dir}/data"\nlists="${dir}"\n[[apps]]\nid="a"\nname="A"\nhosts=["a.co"]\nupstream="127.0.0.1:${base+1}"\n${profile==='fabrica'?'':'body="deny"\n'}flood_per_minute=60000\n`)
const app=http.createServer({maxHeaderSize:262144},(q,r)=>{ q.on('error',()=>{}); q.resume(); q.on('end',()=>r.end('ok')) }); app.keepAliveTimeout=60000; app.listen(base+1)
const waf=spawn(bin,[join(dir,'waf.toml')],{stdio:['ignore','ignore','inherit']})
process.on('exit',()=>{ waf.kill(); rmSync(dir,{recursive:true,force:true}) })
const ask=(action,data={})=>new Promise((ok,no)=>{ const q=http.request({socketPath:join(dir,'data/panel.sock'),path:'/'+action,method:'POST'},r=>{ let t=''; r.on('data',d=>t+=d); r.on('end',()=>ok({status:r.statusCode,body:t})) }); q.on('error',no); q.end(JSON.stringify({app:'a',...data})) })
for(let i=0;i<100;i++) { if(waf.exitCode!==null) throw new Error('El WAF no arrancó'); if(await ask('rules').then(()=>true,()=>false)) break; await wait(100) }
if(profile==='todo') for(const r of RULES(await ask('rules'))) await ask('set-rule',{id:r,mode:'deny'})
function RULES({body}) { const all=JSON.parse(body); return (all.rules??all).filter(r=>r.mode==='monitor').map(r=>r.id) }

// La muestra tal cual, menos lo que depende de dónde se prueba: el Host, la IP, el largo real y cerrar al terminar
const files=readdirSync(samples,{recursive:true}).filter(f=>/\.(black|white)$/.test(f)).sort()
const ready=(raw,ip)=>{ let end=raw.indexOf('\r\n\r\n'), gap=4; if(end<0) { end=raw.indexOf('\n\n'); gap=2 } if(end<0) { end=raw.length; gap=0 }
  const [first,...rest]=raw.subarray(0,end).toString('latin1').split(/\r?\n/), body=raw.subarray(end+gap), chunked=rest.some(h=>/^transfer-encoding:.*chunked/i.test(h))
  const heads=rest.filter(h=>h&&!/^(host|connection|x-real-ip|content-length):/i.test(h))
  heads.unshift('Host: a.co'); heads.push('X-Real-IP: '+ip,'Connection: close'); if(!chunked&&(body.length||/^(POST|PUT|PATCH)/.test(first))) heads.push('Content-Length: '+body.length)
  return Buffer.concat([Buffer.from([first,...heads].join('\r\n')+'\r\n\r\n','latin1'),body]) }
const send=(data)=>new Promise(ok=>{ const s=net.connect(base,'127.0.0.1'); let t='', done=n=>{ clearTimeout(late); s.destroy(); ok(n) }; const late=setTimeout(()=>done(0),8000)
  s.on('data',d=>{ t+=d.toString('latin1'); const m=/^HTTP\/1\.[01] (\d+)/.exec(t); if(m) done(+m[1]) }); s.on('error',()=>done(0)); s.on('end',()=>done(0)); s.write(data) })
const got=[], started=performance.now(); let at=0
await Promise.all(Array.from({length:24},async()=>{ while(at<files.length) { const i=at++, ip=`100.${64+(i>>16)}.${i>>8&255}.${i&255}`, status=await send(ready(readFileSync(join(samples,files[i])),ip)); got[i]={file:files[i],black:files[i].endsWith('black'),status,ip} } }))
const secs=(performance.now()-started)/1000
const count=f=>got.filter(f).length, pct=(a,b)=>(100*a/b).toFixed(2)+' %', stopped=g=>g.status===403||g.status===413
const black=count(g=>g.black), white=got.length-black, tp=count(g=>g.black&&stopped(g)), fp=count(g=>!g.black&&stopped(g)), odd=got.filter(g=>g.status!==200&&!stopped(g))
console.log(`${profile}: ${got.length} muestras en ${secs.toFixed(0)} s\n  detecta    ${tp}/${black}  ${pct(tp,black)}\n  daña       ${fp}/${white}  ${pct(fp,white)}\n  acierta    ${pct(tp+white-fp,got.length)}\n  sin 200 ni 403: ${odd.length} (${Object.entries(Object.groupBy(odd,g=>(g.black?'ataque ':'uso real ')+g.status)).map(([k,v])=>k+' ×'+v.length).join(', ')})`)
if(out) { await wait(3000); waf.kill('SIGTERM'); await new Promise(r=>waf.on('exit',r)); const events=readFileSync(join(dir,'data/events.jsonl'),'utf8').trim().split('\n').map(l=>JSON.parse(l)), by=new Map(); for(const e of events) by.set(e.ip,[...(by.get(e.ip)??[]),{rule:e.rule,where:e.where,sample:e.sample,action:e.action}]); writeFileSync(out,JSON.stringify(got.map(g=>({...g,hits:by.get(g.ip)??[]})))) }
process.exit()

// Throwaway: drives the real window code (vite dev server) against a real nexus-runtime. The demo bridge answers
// everything except the media actions, which go to the runtime through the reviewed endpoint table.
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
const UI="/home/user/nexus-engine/claude-ui";
const { resolveEndpoint, RUNTIME_ENDPOINTS } = await import(UI+"/src/shared/endpoints.ts");
const require=createRequire(import.meta.url); const { chromium }=require("playwright");
const RT=process.argv[2], OUT=process.argv[3];
const REAL=["mediaRecipes","mediaTurnQueue","mediaTurnGet","mediaPlan","generatorsGet"];
const vite=spawn(process.execPath,[UI+"/node_modules/vite/bin/vite.js","--host","127.0.0.1","--port","4180","--strictPort"],{cwd:UI,stdio:"ignore"});
const log:string[]=[];
try{
 for(let i=0;i<80;i++){try{if((await fetch("http://127.0.0.1:4180/")).ok)break}catch{} await new Promise(r=>setTimeout(r,200))}
 const b=await chromium.launch(); const p=await b.newPage({viewport:{width:1280,height:1000},deviceScaleFactor:2});
 const bad:string[]=[]; p.on("console",m=>{if(m.type()==="error")bad.push(m.text())}); p.on("pageerror",e=>bad.push(String(e)));
 await p.exposeFunction("__rt",async(a:string,body:unknown)=>{
  let c; try{c=resolveEndpoint(RUNTIME_ENDPOINTS,a,body)}catch(e){return{ok:false,error:String(e)}}
  const r=await fetch(RT+c.path,{method:c.method,headers:{"content-type":"application/json"},body:c.body===undefined?undefined:JSON.stringify(c.body)});
  const t=await r.text(); let d:any=null; try{d=JSON.parse(t)}catch{}
  log.push(`${a} ${c.method} ${c.path} -> ${r.status} (${t.length} bytes)`);
  return r.ok?{ok:true,data:d,headers:{}}:{ok:false,error:d?.error??`HTTP ${r.status}`,status:r.status}});
 await p.route("**/src/bridge/mock.ts*",async rt=>{const r=await rt.fetch(); let s=await r.text();
  const n=s.replace("export function createMockBridge()","function __mock()"); if(n===s)throw new Error("mock not patched");
  s=n+`\nexport function createMockBridge(){const b=__mock();const o=b.runtime.call;b.runtime={...b.runtime,call:(a,x)=>${JSON.stringify(REAL)}.includes(a)?window.__rt(a,x??null):o(a,x)};return b;}\n`;
  await rt.fulfill({response:r,body:s})});
 const steps=(await import(process.argv[4])).default;
 await steps({p,OUT,log});
 log.push("console errors: "+(bad.length?bad.join(" | "):"none"));
 await b.close();
}finally{vite.kill();writeFileSync(OUT+"/click.log",log.join("\n")+"\n");console.log(log.join("\n"))}

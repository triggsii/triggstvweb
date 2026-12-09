import { timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
const reply=(statusCode,message)=>({statusCode,headers:{'content-type':'text/plain','cache-control':'no-store'},body:message});
function publicIP(ip){return isIP(ip)===4 && !/^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|19[28]\.0\.|198\.(18|19)\.|22[4-9]\.|23\d\.|24\d\.|25\d\.)/.test(ip);}
export async function handler(event){
 if(event.httpMethod!=='POST')return reply(405,'POST required');
 const secret=process.env.RELAY_ACCESS_KEY||''; const key=event.headers['x-relay-key']||'';
 if(secret.length<16||key.length!==secret.length||!timingSafeEqual(Buffer.from(key),Buffer.from(secret)))return reply(401,'Relay access key missing or invalid');
 try{
 const allowed=(process.env.PROVIDER_ORIGINS||'').split(',').map(x=>x.trim()).filter(Boolean);
 let url=new URL(JSON.parse(event.body).url);
 for(let i=0;i<4;i++){
 if(!['http:','https:'].includes(url.protocol)||url.username||url.password||!allowed.includes(url.origin))return reply(403,'Provider origin not configured');
 const {address}=await lookup(url.hostname,{family:4}); if(!publicIP(address))return reply(403,'Non-public provider address blocked');
 const result=await new Promise((resolve,reject)=>{const req=(url.protocol==='https:'?https:http).get(url,{lookup:(_h,opts,cb)=>opts.all?cb(null,[{address,family:4}]):cb(null,address,4),headers:{'accept':'application/json, text/plain, */*','user-agent':'TRIGGS-TV/3.3','accept-encoding':'identity'}},res=>{if(res.statusCode>=300&&res.statusCode<400&&res.headers.location){res.destroy();return resolve({redirect:res.headers.location});} if(res.statusCode!==200){res.destroy();return resolve({status:res.statusCode});} const chunks=[];let size=0;res.on('data',c=>{size+=c.length;if(size>5*1024*1024){req.destroy(new Error('Catalog exceeds relay response limit'));}else chunks.push(c);});res.on('end',()=>resolve({status:200,body:Buffer.concat(chunks).toString('utf8')}));res.on('error',reject);});req.setTimeout(20000,()=>req.destroy(new Error('Provider timeout')));req.on('error',reject);});
 if(result.redirect){url=new URL(result.redirect,url);continue;}return reply(result.status,result.body||'Provider request failed');
 }return reply(502,'Too many redirects');
 }catch(e){return reply(502,'Relay request failed or catalog exceeds 5 MiB limit');}
}

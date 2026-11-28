import { randomBytes, createHash, createHmac, timingSafeEqual, scrypt as sc } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt=promisify(sc), TTL=604800;
const hash=t=>createHash('sha256').update(t).digest('hex');
const equal=(a,b)=>timingSafeEqual(Buffer.from(hash(a),'hex'),Buffer.from(hash(b),'hex'));
const passwordHash=async(p,s)=>(await scrypt(p,Buffer.from(s,'hex'),32,{N:32768,r:8,p:3,maxmem:64*1024*1024})).toString('hex');
const json=(status,obj,cookie)=>new Response(JSON.stringify(obj),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',...(cookie?{'Set-Cookie':cookie}:{})}});
const error=(status,message)=>json(status,{error:message});
const cookie=(token='',age=0)=>`swph_session=${token}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Strict`;
const token=req=>req.headers.get('cookie')?.match(/(?:^|;\s*)swph_session=([a-f0-9]{64})(?:;|$)/)?.[1]||'';
const validName=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,32}$/.test(x);
const validPassword=x=>typeof x==='string'&&x.length>=1&&x.length<=128;
const resultValid=d=>Number.isInteger(d.correct)&&Number.isInteger(d.total)&&d.total>=1&&d.total<=122&&d.correct>=0&&d.correct<=d.total&&[-1,0,1,2].includes(d.level)&&['practice','exam'].includes(d.mode)&&[0,1,2,3].includes(d.track);
export function createHandler({sql,env}){
 const history=async u=>({user:{username:u.username},history:await sql`SELECT correct,total,level,mode,track FROM (SELECT id,correct,total,level,mode,track FROM results WHERE user_id=${u.id} ORDER BY id DESC LIMIT 1000) recent ORDER BY id`});
 const current=async req=>{const t=token(req);if(!t)return null;return (await sql`SELECT u.id,u.username,u.salt,u.password_hash FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.token_hash=${hash(t)} AND s.expires>now()`)[0]||null};
 const session=async(req,u)=>{const t=randomBytes(32).toString('hex');await sql`DELETE FROM sessions WHERE expires<=now() OR token_hash=${hash(token(req))}`;await sql`INSERT INTO sessions(token_hash,user_id,expires) VALUES(${hash(t)},${u.id},now()+interval '7 days')`;return cookie(t,TTL)};
 const limited=async(ctx,bucket,limit)=>{if(!env.SWPH_RATE_SECRET||env.SWPH_RATE_SECRET.length<32)throw Error('Missing rate secret'); if(!ctx.ip)throw Error('Missing trusted IP');const k=createHmac('sha256',env.SWPH_RATE_SECRET).update(bucket+'|'+ctx.ip).digest('hex');await sql`DELETE FROM rate_limits WHERE expires<=now()`;const [r]=await sql`INSERT INTO rate_limits(key,expires,attempts) VALUES(${k},now()+interval '5 minutes',1) ON CONFLICT(key) DO UPDATE SET attempts=CASE WHEN rate_limits.expires<=now() THEN 1 ELSE rate_limits.attempts+1 END, expires=CASE WHEN rate_limits.expires<=now() THEN excluded.expires ELSE rate_limits.expires END RETURNING attempts`;return Number(r.attempts)>limit};
 return async(req,ctx={})=>{
  try{
   let url=new URL(req.url);let path=url.pathname.replace(/^\/(?:api|\.netlify\/functions\/api)\/?/,'').replace(/\/$/,'');
   const gets=['me','admin/accounts'],posts=['register','login','logout','delete','result','admin/delete'];
   if(!gets.includes(path)&&!posts.includes(path))return error(404,'Not found.');
   if(req.method!==(gets.includes(path)?'GET':'POST'))return error(405,'Method not allowed.');
   const origin=req.headers.get('origin');if(req.headers.get('sec-fetch-site')==='cross-site'||(origin&&origin!==url.origin))return error(403,'Request not allowed.');
   let d={};if(req.method==='POST'){
    if(req.headers.get('x-swph-request')!=='1'||!/^application\/json(?:;|$)/i.test(req.headers.get('content-type')||''))return error(403,'Request not allowed.');
    if(Number(req.headers.get('content-length'))>4096)return error(413,'Request too large.');
    let raw=await req.text();if(Buffer.byteLength(raw)>4096)return error(413,'Request too large.');try{d=JSON.parse(raw)}catch{return error(400,'Invalid request.')}if(!d||typeof d!=='object'||Array.isArray(d))return error(400,'Invalid request.');
   }
   if(path.startsWith('admin/')){
    if(!env.SWPH_ADMIN_KEY||env.SWPH_ADMIN_KEY.length<32)return error(503,'Administrator access is not configured.');
    if(await limited(ctx,'admin',20))return error(429,'Too many requests. Try again in five minutes.');
    if(!equal(req.headers.get('x-admin-key')||'',env.SWPH_ADMIN_KEY))return error(403,'Administrator access required.');
    if(path==='admin/accounts')return json(200,{accounts:await sql`SELECT u.id,u.username,count(r.id)::integer AS sessions,coalesce(sum(r.total),0)::integer AS questions FROM users u LEFT JOIN results r ON r.user_id=u.id GROUP BY u.id ORDER BY u.id LIMIT 1000`});
    if(!Number.isInteger(d.id)||d.id<1)return error(400,'Invalid account ID.');await sql`DELETE FROM users WHERE id=${d.id}`;return json(200,{deleted:true});
   }
   if(path==='me'){if(!env.SWPH_RATE_SECRET||env.SWPH_RATE_SECRET.length<32)return error(503,'Account service is not configured.');await sql`SELECT id FROM users LIMIT 1`;const u=await current(req);return json(200,u?await history(u):{user:null,history:[]});}
   if(['register','login','delete'].includes(path)&&await limited(ctx,'auth',15))return error(429,'Too many attempts. Try again in five minutes.');
   if(path==='register'||path==='login'){
    const {username,password}=d;if(!validName(username)||!validPassword(password))return error(400,'Use 3–32 letters, numbers, underscores or hyphens for your username and a valid password.');
    let u;
    if(path==='register'){
     if(d.acknowledged!==true)return error(400,'Acknowledge the no-recovery policy.');if(password.length<12)return error(400,'Use at least 12 password characters.');
     const salt=randomBytes(16).toString('hex'),ph=await passwordHash(password,salt);
     const rows=await sql`INSERT INTO users(username,salt,password_hash) VALUES(${username},${salt},${ph}) ON CONFLICT DO NOTHING RETURNING id,username`;
     if(!rows.length)return error(409,'That username is unavailable.');u=rows[0];
    }else{
     u=(await sql`SELECT id,username,salt,password_hash FROM users WHERE lower(username)=lower(${username})`)[0];
     const ph=await passwordHash(password,u?.salt||'00'.repeat(16));if(!u||!equal(ph,u.password_hash))return error(401,'Incorrect username or password.');
    }
    return json(200,await history(u),await session(req,u));
   }
   if(path==='logout'){if(token(req))await sql`DELETE FROM sessions WHERE token_hash=${hash(token(req))}`;return json(200,{},cookie());}
   const u=await current(req);if(!u)return error(401,'Sign in again to continue.');
   if(path==='delete'){if(!validPassword(d.password)||!equal(await passwordHash(d.password,u.salt),u.password_hash))return error(401,'Incorrect password.');await sql`DELETE FROM users WHERE id=${u.id}`;return json(200,{},cookie());}
   if(path==='result'){
    if(!resultValid(d))return error(400,'Invalid session result.');if(await limited(ctx,'results',120))return error(429,'Too many submissions. Try again in five minutes.');
    await sql`INSERT INTO results(user_id,correct,total,level,mode,track) VALUES(${u.id},${d.correct},${d.total},${d.level},${d.mode},${d.track})`;return json(200,{saved:true});
   }
   return error(404,'Not found.');
  }catch(e){return error(503,'Account service temporarily unavailable. Please try again later.');}
 };
}

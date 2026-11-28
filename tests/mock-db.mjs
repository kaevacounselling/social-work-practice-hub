// Test double: checks application routing and account isolation, not PostgreSQL syntax.
export function mockDB(){const users=[],sessions=new Map(),results=[],rates=new Map();let id=0;
const sql=async (parts,...v)=>{const q=parts.join('?').replace(/\s+/g,' ').trim();
if(q==='SELECT id FROM users LIMIT 1')return users.slice(0,1).map(u=>({id:u.id}));
if(q.startsWith('DELETE FROM rate_limits'))return [];
if(q.startsWith('INSERT INTO rate_limits')){const a=(rates.get(v[0])||0)+1;rates.set(v[0],a);return [{attempts:a}]}
if(q.startsWith('INSERT INTO users')){if(users.some(u=>u.username.toLowerCase()===v[0].toLowerCase()))return [];const u={id:++id,username:v[0],salt:v[1],password_hash:v[2]};users.push(u);return [{id:u.id,username:u.username}]}
if(q.startsWith('SELECT id,username,salt,password_hash'))return users.filter(u=>u.username.toLowerCase()===v[0].toLowerCase());
if(q.startsWith('DELETE FROM sessions')){sessions.delete(v[0]);return []}
if(q.startsWith('INSERT INTO sessions')){sessions.set(v[0],v[1]);return []}
if(q.startsWith('SELECT u.id,u.username,u.salt'))return users.filter(u=>u.id===sessions.get(v[0]));
if(q.startsWith('SELECT correct,total'))return results.filter(r=>r.user_id===v[0]).map(({user_id,...r})=>r);
if(q.startsWith('INSERT INTO results')){const [user_id,correct,total,level,mode,track]=v;results.push({user_id,correct,total,level,mode,track});return []}
if(q.startsWith('SELECT u.id,u.username,count'))return users.map(u=>({id:u.id,username:u.username,sessions:results.filter(r=>r.user_id===u.id).length,questions:results.filter(r=>r.user_id===u.id).reduce((a,r)=>a+r.total,0)}));
if(q.startsWith('DELETE FROM users')){const n=users.findIndex(u=>u.id===v[0]);if(n>=0)users.splice(n,1);for(const [k,u] of sessions)if(u===v[0])sessions.delete(k);for(let i=results.length-1;i>=0;i--)if(results[i].user_id===v[0])results.splice(i,1);return []}
throw Error('Unhandled query '+q);};return {sql,users,sessions,results};}

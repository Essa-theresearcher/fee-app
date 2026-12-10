'use strict';
const express=require('express'),Database=require('better-sqlite3'),crypto=require('crypto'),fs=require('fs'),path=require('path');
const PORT=process.env.PORT||3000, DATA=process.env.DATA_DIR||path.join(__dirname,'data'), SECURE=process.env.COOKIE_SECURE==='true';
fs.mkdirSync(DATA,{recursive:true});
const db=new Database(path.join(DATA,'fees.db'));db.pragma('journal_mode=WAL');
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN('admin','reception')));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid INTEGER NOT NULL,exp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS students(id TEXT PRIMARY KEY,n TEXT NOT NULL,s TEXT,p TEXT,f INTEGER NOT NULL,st TEXT NOT NULL DEFAULT 'Active' CHECK(st IN('Active','Inactive','Left')),nt TEXT);
CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY,sid TEXT NOT NULL REFERENCES students(id),d TEXT NOT NULL,a INTEGER NOT NULL,m TEXT,r TEXT,o TEXT,nt TEXT,by TEXT,at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS subjects(name TEXT PRIMARY KEY);`);
const hash=pw=>{const s=crypto.randomBytes(16);return s.toString('hex')+':'+crypto.scryptSync(pw,s,64).toString('hex')};
const check=(pw,h)=>{const[s,k]=h.split(':');const a=crypto.scryptSync(pw,Buffer.from(s,'hex'),64),b=Buffer.from(k,'hex');return a.length===b.length&&crypto.timingSafeEqual(a,b)};
// ---- first run: import your data + create accounts
if(!db.prepare('SELECT 1 FROM students').get()){
  const S=JSON.parse(fs.readFileSync(path.join(__dirname,'seed/seed_students.json'))).list,Pd=JSON.parse(fs.readFileSync(path.join(__dirname,'seed/seed_payments.json')));
  db.transaction(()=>{const i=db.prepare('INSERT INTO students VALUES(?,?,?,?,?,?,?)');S.forEach(s=>i.run(s.id,s.n,s.s,s.p,s.f,s.st,s.nt));
    const j=db.prepare('INSERT INTO payments(id,sid,d,a,m,r,o,nt,by) VALUES(?,?,?,?,?,?,?,?,?)');Pd.list.forEach(p=>j.run(p.id,p.sid,p.d,p.a,p.m,p.r,p.o,p.nt,'imported'));
    Pd.subjects.forEach(x=>db.prepare('INSERT OR IGNORE INTO subjects VALUES(?)').run(x))})();
}
if(!db.prepare('SELECT 1 FROM users').get()){
  const mk=(u,role,env)=>{const pw=process.env[env]||crypto.randomBytes(6).toString('base64url');db.prepare('INSERT INTO users(username,hash,role) VALUES(?,?,?)').run(u,hash(pw),role);
    console.log(`\n  Created ${role} login  ->  username: ${u}   password: ${pw}${process.env[env]?'  (from '+env+')':'  (CHANGE IT after first login)'}`)};
  mk('admin','admin','ADMIN_PASSWORD');mk('reception','reception','RECEPTION_PASSWORD');console.log();
}
const app=express();app.set('trust proxy',1);app.use(express.json({limit:'100kb'}));
app.use((req,res,next)=>{res.set({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin','Cache-Control':'no-store'});
  if(req.method!=='GET'&&!String(req.headers['content-type']||'').startsWith('application/json'))return res.status(415).json({error:'JSON only'});next()});
const tries={};
app.post('/api/login',(req,res)=>{const ip=req.ip,t=tries[ip]=(tries[ip]||[]).filter(x=>Date.now()-x<9e5);
  if(t.length>=8)return res.status(429).json({error:'Too many attempts. Try again in 15 minutes.'});
  const{username,password}=req.body||{},u=db.prepare('SELECT * FROM users WHERE username=?').get(String(username||'').trim().toLowerCase());
  if(!u||!check(String(password||''),u.hash)){t.push(Date.now());return res.status(401).json({error:'Wrong username or password.'})}
  const token=crypto.randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(token,u.id,Date.now()+12*36e5);
  res.cookie('sid',token,{httpOnly:true,sameSite:'lax',secure:SECURE,maxAge:12*36e5});res.json({ok:1})});
const auth=(role)=>(req,res,next)=>{const tk=(req.headers.cookie||'').split(/;\s*/).find(c=>c.startsWith('sid='))?.slice(4);
  const u=tk&&db.prepare('SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=? AND s.exp>?').get(tk,Date.now());
  if(!u)return res.status(401).json({error:'Please sign in.'});if(role&&u.role!==role)return res.status(403).json({error:'Admin only.'});req.u=u;req.tk=tk;next()};
app.post('/api/logout',auth(),(req,res)=>{db.prepare('DELETE FROM sessions WHERE token=?').run(req.tk);res.clearCookie('sid');res.json({ok:1})});
const data=u=>({me:u,students:db.prepare('SELECT * FROM students ORDER BY id').all(),payments:db.prepare('SELECT id,sid,d,a,m,r,o,nt FROM payments').all(),subjects:db.prepare('SELECT name FROM subjects ORDER BY name').all().map(x=>x.name)});
app.get('/api/data',auth(),(req,res)=>res.json(data(req.u)));
const str=(v,n=200)=>String(v??'').trim().slice(0,n);
const nextId=(t,pre,pad)=>pre+String(1+Math.max(0,...db.prepare(`SELECT id FROM ${t}`).all().map(x=>+x.id.slice(1)||0))).padStart(pad,'0');
app.post('/api/students',auth(),(req,res)=>{const b=req.body,f=Math.round(+b.f);if(!str(b.n)||!(f>0))return res.status(400).json({error:'Name and fee required.'});
  const id=nextId('students','S',3),st=['Active','Inactive','Left'].includes(b.st)?b.st:'Active';
  db.prepare('INSERT INTO students VALUES(?,?,?,?,?,?,?)').run(id,str(b.n),str(b.s),str(b.p,30),f,st,str(b.nt,500));if(str(b.s))db.prepare('INSERT OR IGNORE INTO subjects VALUES(?)').run(str(b.s));res.json({id})});
app.put('/api/students/:id',auth(),(req,res)=>{const o=db.prepare('SELECT * FROM students WHERE id=?').get(req.params.id);if(!o)return res.status(404).json({error:'Not found'});const b=req.body,adm=req.u.role==='admin';
  const f=adm&&+b.f>0?Math.round(+b.f):o.f,st=['Active','Inactive','Left'].includes(b.st)?b.st:o.st;
  db.prepare('UPDATE students SET n=?,s=?,p=?,f=?,st=?,nt=? WHERE id=?').run(str(b.n)||o.n,str(b.s),str(b.p,30),f,st,str(b.nt,500),o.id);if(str(b.s))db.prepare('INSERT OR IGNORE INTO subjects VALUES(?)').run(str(b.s));res.json({ok:1})});
const pv=b=>{const a=Math.round(+b.a);if(!db.prepare('SELECT 1 FROM students WHERE id=?').get(b.sid)||!(a>0)||!/^\d{4}-\d\d-\d\d$/.test(b.d||'')||(b.o&&!/^\d{4}-\d\d$/.test(b.o)))return null;return[b.sid,b.d,a,str(b.m,30),str(b.r,40),str(b.o,7),str(b.nt,300)]};
app.post('/api/payments',auth(),(req,res)=>{const v=pv(req.body);if(!v)return res.status(400).json({error:'Check student, date and amount.'});const id=nextId('payments','P',4);
  db.prepare('INSERT INTO payments(id,sid,d,a,m,r,o,nt,by) VALUES(?,?,?,?,?,?,?,?,?)').run(id,...v,req.u.username);res.json({id})});
app.put('/api/payments/:id',auth('admin'),(req,res)=>{const v=pv(req.body);if(!v)return res.status(400).json({error:'Check student, date and amount.'});
  db.prepare('UPDATE payments SET sid=?,d=?,a=?,m=?,r=?,o=?,nt=? WHERE id=?').run(...v,req.params.id);res.json({ok:1})});
app.delete('/api/payments/:id',auth('admin'),(req,res)=>{db.prepare('DELETE FROM payments WHERE id=?').run(req.params.id);res.json({ok:1})});
app.get('/api/users',auth('admin'),(req,res)=>res.json(db.prepare('SELECT id,username,role FROM users').all()));
app.post('/api/users',auth('admin'),(req,res)=>{const u=str(req.body.username,30).toLowerCase(),pw=String(req.body.password||''),role=req.body.role==='admin'?'admin':'reception';
  if(!/^[a-z0-9._-]{3,30}$/.test(u)||pw.length<8)return res.status(400).json({error:'Username 3+ letters/numbers, password 8+ characters.'});
  try{db.prepare('INSERT INTO users(username,hash,role) VALUES(?,?,?)').run(u,hash(pw),role);res.json({ok:1})}catch{res.status(409).json({error:'Username already exists.'})}});
app.put('/api/users/:id/password',auth('admin'),(req,res)=>{const pw=String(req.body.password||'');if(pw.length<8)return res.status(400).json({error:'Password 8+ characters.'});
  db.prepare('UPDATE users SET hash=? WHERE id=?').run(hash(pw),req.params.id);db.prepare('DELETE FROM sessions WHERE uid=?').run(req.params.id);res.json({ok:1})});
app.delete('/api/users/:id',auth('admin'),(req,res)=>{if(+req.params.id===req.u.id)return res.status(400).json({error:'You cannot delete yourself.'});
  db.prepare('DELETE FROM users WHERE id=?').run(req.params.id);db.prepare('DELETE FROM sessions WHERE uid=?').run(req.params.id);res.json({ok:1})});
app.get('/api/export.csv',auth('admin'),(req,res)=>{const q=v=>`"${String(v??'').replace(/"/g,'""').replace(/^([=+\-@])/,"'$1")}"`;
  const rows=db.prepare('SELECT p.id,p.sid,s.n,s.s,p.d,p.a,p.m,p.r,p.o,p.by,p.nt FROM payments p JOIN students s ON s.id=p.sid ORDER BY p.d').all();
  res.type('text/csv').set('Content-Disposition','attachment; filename=payments.csv').send(['Payment,Student ID,Name,Subject,Date,Amount,Method,Receipt,Month covered,Recorded by,Notes',...rows.map(r=>Object.values(r).map(q).join(','))].join('\n'))});
app.get('/api/backup',auth('admin'),(req,res)=>{db.backup(path.join(DATA,'backup.db')).then(()=>res.download(path.join(DATA,'backup.db'),'fees-backup.db'))});
setInterval(()=>db.prepare('DELETE FROM sessions WHERE exp<?').run(Date.now()),36e5).unref();
app.use(express.static(path.join(__dirname,'public')));
app.listen(PORT,()=>console.log(`Fee Tracker running on http://localhost:${PORT}`));

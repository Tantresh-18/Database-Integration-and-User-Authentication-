const express=require('express');
const sqlite3=require('sqlite3').verbose();
const bcrypt=require('bcrypt');
const jwt=require('jsonwebtoken');
const path=require('path');
const app=express();
const PORT=process.env.PORT||3000;
const db=new sqlite3.Database('DA.db');
db.run(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE,password TEXT)`);
app.use(express.json());
app.get('/',(req,res)=>res.sendFile(path.join(__dirname,'index.html')));
app.post('/register',async(req,res)=>{const h=await bcrypt.hash(req.body.password,10);db.run('INSERT INTO users(username,password) VALUES(?,?)',[req.body.username,h],e=>res.send(e?'User Exists':'Registered'));});
app.post('/login',(req,res)=>{db.get('SELECT * FROM users WHERE username=?',[req.body.username],async(e,row)=>{if(!row) return res.json({error:'No User'}); if(await bcrypt.compare(req.body.password,row.password)){res.json({token:jwt.sign({id:row.id},'secret123')});} else res.json({error:'Invalid'});});});
function auth(req,res,next){const t=(req.headers.authorization||'').split(' ')[1]; try{req.user=jwt.verify(t,'secret123'); next();}catch{return res.status(401).send('Unauthorized');}}
app.get('/profile',auth,(req,res)=>res.send('Secure Profile Access Granted. User ID: '+req.user.id));
app.listen(PORT,()=>console.log('http://localhost:'+PORT));
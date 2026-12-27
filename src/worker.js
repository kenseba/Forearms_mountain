const ROLES = new Set(["coordinator", "volunteers", "projects", "communications", "support"]);
const PASSWORD_ITERATIONS = 210000;
const SESSION_DAYS = 7;
const json = (data,status=200,headers={}) => new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...headers}});
const fail = (message,status=400) => json({error:message},status);
const uid = () => crypto.randomUUID();
const hex = bytes => [...new Uint8Array(bytes)].map(x=>x.toString(16).padStart(2,"0")).join("");
const randomToken = (size=32) => [...crypto.getRandomValues(new Uint8Array(size))].map(x=>x.toString(16).padStart(2,"0")).join("");
const sha256 = async value => hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value)));
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = value => Uint8Array.from(atob(value),c=>c.charCodeAt(0));
async function passwordHash(password,saltText){const salt=saltText?fromB64(saltText):crypto.getRandomValues(new Uint8Array(16));const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt,iterations:PASSWORD_ITERATIONS},key,256);return{hash:b64(bits),salt:b64(salt)};}
function cookieValue(request,name){const cookies=request.headers.get("Cookie")||"";const part=cookies.split(";").map(v=>v.trim()).find(v=>v.startsWith(name+"="));return part?decodeURIComponent(part.slice(name.length+1)):"";}
function sameOrigin(request){const origin=request.headers.get("Origin");return !origin||new URL(origin).origin===new URL(request.url).origin;}
async function currentAdmin(request,env){const token=cookieValue(request,"__Host-sawaed_session");if(!token)return null;return env.DB.prepare("SELECT admins.id,admins.name,admins.email,admins.role,admins.status FROM sessions JOIN admins ON admins.id=sessions.admin_id WHERE sessions.token_hash=? AND sessions.expires_at>? LIMIT 1").bind(await sha256(token),new Date().toISOString()).first();}
const permissions={owner:["volunteers","suggestions","members","projects"],coordinator:["volunteers","suggestions","projects"],volunteers:["volunteers"],projects:["projects"],communications:["suggestions"],support:["suggestions"]};
async function requirePermission(request,env,area){if(request.method!=="GET"&&(!request.headers.get("Origin")||!sameOrigin(request)))return{error:fail("طلب غير صالح.",403)};const admin=await currentAdmin(request,env);if(!admin||admin.status!=="active")return{error:fail("يرجى تسجيل الدخول من جديد.",401)};if(!(permissions[admin.role]||[]).includes(area))return{error:fail("ليست لديك صلاحية لهذا الإجراء.",403)};return{admin};}
async function audit(env,adminId,action,targetType=null,targetId=null){await env.DB.prepare("INSERT INTO audit_logs(id,admin_id,action,target_type,target_id) VALUES(?,?,?,?,?)").bind(uid(),adminId,action,targetType,targetId).run();}
async function handle(request,env){
 if(!env.DB)return fail("قاعدة البيانات غير مربوطة بعد. يلزم إعداد D1 أولاً.",503);
 const url=new URL(request.url),path=url.pathname,method=request.method;
 if(method==="GET"&&path==="/api/health"){await env.DB.prepare("SELECT 1").first();return json({ok:true,service:"sawaed-api"});}
 if(method==="GET"&&path==="/api/setup/status"){const row=await env.DB.prepare("SELECT COUNT(*) AS count FROM admins").first();return json({ownerExists:Number(row.count)>0});}
 if(method==="POST"&&path==="/api/setup/owner"){
  if(!request.headers.get("Origin")||!sameOrigin(request))return fail("طلب غير صالح.",403);
  if(!env.BOOTSTRAP_TOKEN)return fail("إعداد المدير الأول معطّل. اضبط رمز التأسيس لدى الاستضافة.",503);
  const count=await env.DB.prepare("SELECT COUNT(*) AS count FROM admins").first();if(Number(count.count)!==0)return fail("تم إنشاء حساب الإدارة بالفعل.",409);
  const body=await request.json().catch(()=>null);if(!body||["name","email","password","bootstrapToken"].some(k=>typeof body[k]!=="string"))return fail("أكمل جميع الحقول.");
  if(body.bootstrapToken.length>200||await sha256(body.bootstrapToken)!==await sha256(env.BOOTSTRAP_TOKEN))return fail("رمز التأسيس غير صحيح.",403);
  const name=body.name.trim().slice(0,100),email=body.email.trim().toLowerCase().slice(0,190);
  if(!name||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||body.password.length<12||body.password.length>200)return fail("تحقق من الاسم والبريد وكلمة المرور (12 محرفاً على الأقل).");
  const id=uid(),pass=await passwordHash(body.password);
  await env.DB.prepare("INSERT INTO admins(id,name,email,password_hash,password_salt,role) VALUES(?,?,?,?,?,'owner')").bind(id,name,email,pass.hash,pass.salt).run();
  await audit(env,id,"owner_bootstrapped","admin",id);
  return json({ok:true,message:"تم إنشاء حساب المدير. احذف BOOTSTRAP_TOKEN من إعدادات الاستضافة بعد هذه الخطوة."},201);
 }
 if(method==="POST"&&path==="/api/auth/login"){
  const body=await request.json().catch(()=>null);if(!body||typeof body.email!=="string"||typeof body.password!=="string")return fail("أدخل البريد وكلمة المرور.");
  const ipHash=await sha256(request.headers.get("CF-Connecting-IP")||"unknown");
  const attempts=await env.DB.prepare("SELECT COUNT(*) AS count FROM login_attempts WHERE ip_hash=? AND attempted_at>datetime('now','-15 minutes')").bind(ipHash).first();
  if(Number(attempts.count)>=10)return fail("محاولات كثيرة. حاول بعد 15 دقيقة.",429);
  await env.DB.prepare("INSERT INTO login_attempts(id,ip_hash) VALUES(?,?)").bind(uid(),ipHash).run();
  const admin=await env.DB.prepare("SELECT * FROM admins WHERE email=? COLLATE NOCASE LIMIT 1").bind(body.email.trim().toLowerCase()).first();
  if(!admin||admin.status!=="active")return fail("بيانات الدخول غير صحيحة.",401);
  const check=await passwordHash(body.password,admin.password_salt);if(check.hash!==admin.password_hash)return fail("بيانات الدخول غير صحيحة.",401);
  const token=randomToken(),expires=new Date(Date.now()+SESSION_DAYS*86400000).toISOString();
  await env.DB.prepare("INSERT INTO sessions(id,admin_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(uid(),admin.id,await sha256(token),expires).run();
  await env.DB.prepare("UPDATE admins SET last_login_at=CURRENT_TIMESTAMP WHERE id=?").bind(admin.id).run();
  await env.DB.prepare("DELETE FROM login_attempts WHERE ip_hash=?").bind(ipHash).run();
  return json({ok:true,admin:{id:admin.id,name:admin.name,email:admin.email,role:admin.role}},200,{"set-cookie":`__Host-sawaed_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS*86400}`});
 }
 if(method==="POST"&&path==="/api/auth/logout"){const token=cookieValue(request,"__Host-sawaed_session");if(token)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();return json({ok:true},200,{"set-cookie":"__Host-sawaed_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"});}
 if(method==="GET"&&path==="/api/auth/me"){const a=await currentAdmin(request,env);if(!a||a.status!=="active")return fail("غير مسجل الدخول.",401);return json({admin:{id:a.id,name:a.name,email:a.email,role:a.role}});}
 if(method==="POST"&&path==="/api/invitations/accept"){
  if(!request.headers.get("Origin")||!sameOrigin(request))return fail("طلب غير صالح.",403);const b=await request.json().catch(()=>null);
  if(!b||typeof b.token!=="string"||typeof b.password!=="string"||b.password.length<12||b.password.length>200)return fail("الرابط أو كلمة المرور غير صالحين.");
  const inv=await env.DB.prepare("SELECT * FROM invitations WHERE token_hash=? AND used_at IS NULL AND expires_at>? LIMIT 1").bind(await sha256(b.token),new Date().toISOString()).first();
  if(!inv)return fail("الدعوة غير صالحة أو منتهية أو مستخدمة.",410);
  const pass=await passwordHash(b.password),adminId=uid();
  const claim=await env.DB.batch([
   env.DB.prepare("INSERT INTO admins(id,name,email,password_hash,password_salt,role) SELECT ?,name,email,?,?,role FROM invitations WHERE id=? AND used_at IS NULL AND expires_at>?").bind(adminId,pass.hash,pass.salt,inv.id,new Date().toISOString()),
   env.DB.prepare("UPDATE invitations SET used_at=CURRENT_TIMESTAMP WHERE id=? AND used_at IS NULL AND expires_at>?").bind(inv.id,new Date().toISOString())
  ]);
  if(!claim[0].meta.changes)return fail("تم استخدام الدعوة أو انتهت صلاحيتها.",410);
  const token=randomToken(),expires=new Date(Date.now()+SESSION_DAYS*86400000).toISOString();
  await env.DB.prepare("INSERT INTO sessions(id,admin_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(uid(),adminId,await sha256(token),expires).run();
  return json({ok:true,message:"تم تفعيل حسابك."},201,{"set-cookie":`__Host-sawaed_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS*86400}`});
 }
 async function allowPublicSubmission(request,env){
  const ipHash=await sha256(request.headers.get("CF-Connecting-IP")||"unknown");
  const count=await env.DB.prepare("SELECT COUNT(*) AS count FROM public_submission_attempts WHERE ip_hash=? AND attempted_at>datetime('now','-1 hour')").bind(ipHash).first();
  if(Number(count.count)>=8)return false;
  await env.DB.prepare("INSERT INTO public_submission_attempts(id,ip_hash) VALUES(?,?)").bind(uid(),ipHash).run();
  return true;
 }
 if(method==="POST"&&path==="/api/public/volunteers"){
  const b=await request.json().catch(()=>null);if(!b||b.consent!==true)return fail("يجب الموافقة على سياسة الخصوصية.");
  if(!await allowPublicSubmission(request,env))return fail("وصلت إلى حد الإرسال المؤقت. حاول لاحقاً.",429);
  for(const k of ["name","phone","village","skills"])if(typeof b[k]!=="string"||!b[k].trim()||b[k].length>250)return fail("يرجى إكمال الحقول المطلوبة.");
  if(b.note&&(typeof b.note!=="string"||b.note.length>2000))return fail("الملاحظات طويلة جداً.");
  await env.DB.prepare("INSERT INTO volunteers(id,name,phone,village,skills,note) VALUES(?,?,?,?,?,?)").bind(uid(),b.name.trim(),b.phone.trim(),b.village.trim(),b.skills.trim(),(b.note||"").trim()).run();
  return json({ok:true,message:"وصل طلبك إلى فريق سواعد الجبل، وسيتم مراجعته."},201);
 }
 if(method==="POST"&&path==="/api/public/suggestions"){
  const b=await request.json().catch(()=>null);if(!b||b.consent!==true||typeof b.message!=="string"||!b.message.trim()||b.message.length>4000)return fail("يرجى كتابة المقترح والموافقة على سياسة الخصوصية.");
  if(!await allowPublicSubmission(request,env))return fail("وصلت إلى حد الإرسال المؤقت. حاول لاحقاً.",429);
  for(const k of ["name","village","type"])if(b[k]&&(typeof b[k]!=="string"||b[k].length>250))return fail("تحقق من البيانات المدخلة.");
  await env.DB.prepare("INSERT INTO suggestions(id,name,village,type,message) VALUES(?,?,?,?,?)").bind(uid(),(b.name||"").trim(),(b.village||"").trim(),(b.type||"مقترح").trim(),b.message.trim()).run();
  return json({ok:true,message:"وصل مقترحك إلى فريق سواعد الجبل."},201);
 }
 if(method==="POST"&&path==="/api/admin/invitations"){
  const auth=await requirePermission(request,env,"members");if(auth.error)return auth.error;
  const b=await request.json().catch(()=>null);if(!b||typeof b.email!=="string"||typeof b.name!=="string"||!ROLES.has(b.role))return fail("أدخل الاسم والبريد واختر دوراً صالحاً.");
  const email=b.email.trim().toLowerCase(),name=b.name.trim();if(!name||name.length>100||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return fail("تحقق من الاسم والبريد.");
  if(await env.DB.prepare("SELECT id FROM admins WHERE email=? COLLATE NOCASE").bind(email).first())return fail("يوجد حساب بهذا البريد بالفعل.",409);
  const raw=randomToken(),inviteId=uid(),expires=new Date(Date.now()+72*3600000).toISOString();
  await env.DB.prepare("INSERT INTO invitations(id,email,name,role,token_hash,expires_at,created_by) VALUES(?,?,?,?,?,?,?)").bind(inviteId,email,name,b.role,await sha256(raw),expires,auth.admin.id).run();
  await audit(env,auth.admin.id,"invitation_created","invitation",inviteId);
  return json({ok:true,inviteUrl:new URL("/admin/index.html?invite="+raw,request.url).toString(),expiresAt:expires},201);
 }
 if(method==="GET"&&path==="/api/admin/members"){
  const auth=await requirePermission(request,env,"members");if(auth.error)return auth.error;
  const rows=await env.DB.prepare("SELECT id,name,email,role,status,created_at,last_login_at FROM admins ORDER BY created_at DESC").all();return json({members:rows.results||[]});
 }
 if(method==="PATCH"&&/^\\/api\\/admin\\/members\\/[a-f0-9-]+$/.test(path)){
  const auth=await requirePermission(request,env,"members");if(auth.error)return auth.error;
  const memberId=path.split("/").pop(),b=await request.json().catch(()=>null);
  if(!b||!ROLES.has(b.role)||!["active","suspended"].includes(b.status))return fail("الدور أو حالة الحساب غير صالحين.");
  if(memberId===auth.admin.id&&(b.status!=="active"||b.role!=="owner"))return fail("لا يمكن للمدير تعطيل حسابه أو تغيير دوره من هنا.");
  const target=await env.DB.prepare("SELECT id,role FROM admins WHERE id=?").bind(memberId).first();
  if(!target)return fail("العضو غير موجود.",404);
  if(target.role==="owner")return fail("لا يمكن تعديل حساب المالك من هذه الشاشة.",403);
  await env.DB.prepare("UPDATE admins SET role=?,status=? WHERE id=?").bind(b.role,b.status,memberId).run();
  await audit(env,auth.admin.id,"member_updated","admin",memberId);
  return json({ok:true});
 }
 if(method==="GET"&&path==="/api/admin/projects"){
  const auth=await requirePermission(request,env,"projects");if(auth.error)return auth.error;
  const rows=await env.DB.prepare("SELECT * FROM projects ORDER BY updated_at DESC").all();return json({projects:rows.results||[]});
 }
 if(method==="POST"&&path==="/api/admin/projects"){
  const auth=await requirePermission(request,env,"projects");if(auth.error)return auth.error;
  const b=await request.json().catch(()=>null);
  if(!b||typeof b.title!=="string"||typeof b.village!=="string"||typeof b.description!=="string"||!b.title.trim()||!b.village.trim()||!b.description.trim()||b.title.length>180||b.village.length>120||b.description.length>3000||!["planned","active","completed","paused"].includes(b.status||"planned"))return fail("تحقق من عنوان المشروع والقرية والوصف والحالة.");
  const projectId=uid();await env.DB.prepare("INSERT INTO projects(id,title,village,description,status) VALUES(?,?,?,?,?)").bind(projectId,b.title.trim(),b.village.trim(),b.description.trim(),b.status||"planned").run();
  await audit(env,auth.admin.id,"project_created","project",projectId);return json({ok:true,id:projectId},201);
 }
 const projectMatch=path.match(/^\\/api\\/admin\\/projects\\/([a-f0-9-]+)$/);
 if(method==="PATCH"&&projectMatch){
  const auth=await requirePermission(request,env,"projects");if(auth.error)return auth.error;
  const b=await request.json().catch(()=>null);
  if(!b||typeof b.title!=="string"||typeof b.village!=="string"||typeof b.description!=="string"||!["planned","active","completed","paused"].includes(b.status)||b.title.length>180||b.village.length>120||b.description.length>3000)return fail("تحقق من بيانات المشروع.");
  const projectId=projectMatch[1],result=await env.DB.prepare("UPDATE projects SET title=?,village=?,description=?,status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(b.title.trim(),b.village.trim(),b.description.trim(),b.status,projectId).run();
  if(!result.meta.changes)return fail("المشروع غير موجود.",404);await audit(env,auth.admin.id,"project_updated","project",projectId);return json({ok:true});
 }
 if(method==="GET"&&path==="/api/admin/submissions"){
  const type=url.searchParams.get("type");if(type!=="volunteers"&&type!=="suggestions")return fail("نوع الطلب غير صالح.");
  const auth=await requirePermission(request,env,type);if(auth.error)return auth.error;
  const rows=await env.DB.prepare(`SELECT * FROM ${type} ORDER BY created_at DESC LIMIT 200`).all();return json({submissions:rows.results||[]});
 }
 const match=path.match(/^\/api\/admin\/submissions\/(volunteers|suggestions)\/([a-f0-9-]+)$/);
 if(method==="PATCH"&&match){
  const [,type,id]=match,auth=await requirePermission(request,env,type);if(auth.error)return auth.error;
  const b=await request.json().catch(()=>null),states=type==="volunteers"?["new","reviewing","accepted","declined"]:["new","reviewing","resolved","declined"];
  if(!b||!states.includes(b.status)||(b.adminNote&&(typeof b.adminNote!=="string"||b.adminNote.length>2000)))return fail("تحقق من الحالة والملاحظة.");
  const r=await env.DB.prepare(`UPDATE ${type} SET status=?,admin_note=? WHERE id=?`).bind(b.status,(b.adminNote||"").trim(),id).run();
  if(!r.meta.changes)return fail("الطلب غير موجود.",404);await audit(env,auth.admin.id,"submission_updated",type,id);return json({ok:true});
 }
 return fail("المسار غير موجود.",404);
}
export default {async fetch(request,env){const url=new URL(request.url);if(url.pathname.startsWith("/api/")){try{return await handle(request,env)}catch(error){console.error("Sawaed API error",error?.message||"unknown");return fail("حدث خطأ داخلي. حاول لاحقاً.",500)}}return env.ASSETS.fetch(request);}};
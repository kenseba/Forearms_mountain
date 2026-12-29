const ALLOWED_ORIGINS = new Set(["https://forearms-mountain.kensebatown.workers.dev","https://sawaed.jabal-alakrad.workers.dev"]);
const ROLES = new Set(["coordinator","volunteers","projects","communications","support"]);
const PERMISSIONS = {owner:["volunteers","suggestions","members","projects"],coordinator:["volunteers","suggestions","projects"],volunteers:["volunteers"],projects:["projects"],communications:["suggestions"],support:["suggestions"]};
const PASSWORD_ITERATIONS=100000, SESSION_SECONDS=7*86400;
const uid=()=>crypto.randomUUID();
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
const sha=async s=>hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)));
const randomToken=(n=32)=>hex(crypto.getRandomValues(new Uint8Array(n)));
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer",...headers}});
const fail=(message,status=400)=>json({error:message},status);
const clean=(v,n=500)=>typeof v==="string"?v.trim().slice(0,n):"";
async function passwordHash(password,saltText){const salt=saltText?unb64(saltText):crypto.getRandomValues(new Uint8Array(16));const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt,iterations:PASSWORD_ITERATIONS},key,256);return{hash:b64(bits),salt:b64(salt)};}
function cookie(request){const s=request.headers.get("Cookie")||"";const p=s.split(";").map(x=>x.trim()).find(x=>x.startsWith("__Host-sawaed_session="));return p?decodeURIComponent(p.slice(p.indexOf("=")+1)):"";}
const sessionCookie=(token,max=SESSION_SECONDS)=>`__Host-sawaed_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${max}`;
function corsHeaders(origin){return {"access-control-allow-origin":origin,"access-control-allow-credentials":"true","vary":"Origin"};}
async function audit(env,adminId,action,type=null,id=null){await env.DB.prepare("INSERT INTO audit_log(id,admin_id,action,entity_type,entity_id) VALUES(?,?,?,?,?)").bind(uid(),adminId,action,type||"system",id).run();}
async function currentAdmin(request,env){const token=cookie(request);if(!token)return null;return env.DB.prepare("SELECT u.id,u.name,u.email,u.role,u.status FROM admin_sessions s JOIN admin_users u ON u.id=s.admin_id WHERE s.token_hash=? AND s.expires_at>? LIMIT 1").bind(await sha(token),new Date().toISOString()).first();}
async function rate(env,key,limit,windowSeconds){const now=Math.floor(Date.now()/1000),cut=now-windowSeconds;await env.DB.prepare("INSERT INTO submission_limits(ip_hash,window_start,count) VALUES(?,?,1) ON CONFLICT(ip_hash) DO UPDATE SET count=CASE WHEN window_start<? THEN 1 ELSE count+1 END,window_start=CASE WHEN window_start<? THEN ? ELSE window_start END").bind(key,now,cut,cut,now).run();const r=await env.DB.prepare("SELECT count FROM submission_limits WHERE ip_hash=?").bind(key).first();return Number(r?.count||0)<=limit;}
async function ipKey(request,prefix="public"){return prefix+":"+await sha(request.headers.get("CF-Connecting-IP")||"unknown");}
async function authz(request,env,area){const a=await currentAdmin(request,env);if(!a||a.status!=="active")return{response:fail("يرجى تسجيل الدخول من جديد.",401)};if(!(PERMISSIONS[a.role]||[]).includes(area))return{response:fail("ليست لديك صلاحية لهذا الإجراء.",403)};return{admin:a};}
async function bodyJson(request,max=12000){const n=Number(request.headers.get("content-length")||0);if(n>max)return{error:fail("حجم الطلب أكبر من المسموح.",413)};const b=await request.json().catch(()=>null);if(!b||typeof b!=="object"||Array.isArray(b))return{error:fail("بيانات الطلب غير صالحة.")};return{body:b};}
async function handle(request,env){
 if(!env.DB)return fail("قاعدة البيانات غير مربوطة.",503);
 const url=new URL(request.url),path=url.pathname,method=request.method,origin=request.headers.get("Origin")||"";
 if(method==="OPTIONS"){if(!ALLOWED_ORIGINS.has(origin))return new Response(null,{status:403});return new Response(null,{status:204,headers:{...corsHeaders(origin),"access-control-allow-methods":"GET, POST, PATCH, OPTIONS","access-control-allow-headers":"content-type","access-control-max-age":"86400"}});}
 if(origin&&!ALLOWED_ORIGINS.has(origin))return fail("المصدر غير مسموح.",403);
 const headers=origin?corsHeaders(origin):{};
 if(method==="GET"&&path==="/api/health"){await env.DB.prepare("SELECT 1").first();return json({ok:true,service:"sawaed-api",database:"connected"},200,headers);}
 if(method==="GET"&&path==="/api/setup/status"){const r=await env.DB.prepare("SELECT COUNT(*) AS count FROM admin_users WHERE role='owner'").first();return json({ownerExists:Number(r.count)>0,setupEnabled:!!env.BOOTSTRAP_TOKEN},200,headers);}
 if(method==="POST"&&path==="/api/setup/owner"){
  if(!ALLOWED_ORIGINS.has(origin))return fail("طلب غير صالح.",403);
  if(!env.BOOTSTRAP_TOKEN)return fail("إعداد إنشاء المدير الأول لم يُفعّل بعد. يجب أن يضبطه مسؤول بالغ موثوق في إعدادات الاستضافة.",503);
  const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;
  if(typeof b.bootstrapToken!=="string"||await sha(b.bootstrapToken)!==await sha(env.BOOTSTRAP_TOKEN))return fail("رمز التأسيس غير صحيح.",403);
  const count=await env.DB.prepare("SELECT COUNT(*) AS count FROM admin_users WHERE role='owner'").first();if(Number(count.count)>0)return fail("تم إنشاء مدير المبادرة بالفعل.",409);
  const name=clean(b.name,100),email=clean(b.email,190).toLowerCase(),password=b.password;
  if(!name||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||typeof password!=="string"||password.length<12||password.length>200)return fail("تحقق من الاسم والبريد وكلمة المرور (12 محرفاً على الأقل).");
  const p=await passwordHash(password),id=uid();
  try{await env.DB.prepare("INSERT INTO admin_users(id,name,email,password_hash,password_salt,role,status) VALUES(?,?,?,?,?,'owner','active')").bind(id,name,email,p.hash,p.salt).run();await audit(env,id,"owner_created","admin_user",id);return json({ok:true,message:"تم إنشاء حساب المدير. يجب حذف رمز التأسيس من إعدادات الاستضافة بعد ذلك."},201,headers);}catch{return fail("تعذر إنشاء الحساب. تحقق من البريد أو أعد المحاولة.",409);}
 }
 if(method==="POST"&&path==="/api/auth/login"){
  if(!ALLOWED_ORIGINS.has(origin))return fail("طلب غير صالح.",403);
  const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;
  if(typeof b.email!=="string"||typeof b.password!=="string")return fail("أدخل البريد وكلمة المرور.");
  const key=await ipKey(request,"login");if(!await rate(env,key,8,900))return fail("محاولات كثيرة. حاول بعد 15 دقيقة.",429);
  const admin=await env.DB.prepare("SELECT * FROM admin_users WHERE email=? COLLATE NOCASE LIMIT 1").bind(clean(b.email,190).toLowerCase()).first();
  let valid=false;if(admin&&admin.status==="active"){const p=await passwordHash(b.password,admin.password_salt);valid=p.hash===admin.password_hash;}
  if(!valid)return fail("بيانات الدخول غير صحيحة.",401);
  const token=randomToken(),expires=new Date(Date.now()+SESSION_SECONDS*1000).toISOString();
  await env.DB.prepare("INSERT INTO admin_sessions(id,admin_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(uid(),admin.id,await sha(token),expires).run();
  await env.DB.prepare("UPDATE admin_users SET last_login_at=CURRENT_TIMESTAMP WHERE id=?").bind(admin.id).run();
  await audit(env,admin.id,"login","admin_user",admin.id);
  return json({ok:true,admin:{id:admin.id,name:admin.name,email:admin.email,role:admin.role}},200,{...headers,"set-cookie":sessionCookie(token)});
 }
 if(method==="POST"&&path==="/api/auth/logout"){const t=cookie(request);if(t)await env.DB.prepare("DELETE FROM admin_sessions WHERE token_hash=?").bind(await sha(t)).run();return json({ok:true},200,{...headers,"set-cookie":sessionCookie("",0)});}
 if(method==="GET"&&path==="/api/auth/me"){const a=await currentAdmin(request,env);if(!a||a.status!=="active")return fail("غير مسجل الدخول.",401);return json({admin:{id:a.id,name:a.name,email:a.email,role:a.role}},200,headers);}
 if(method==="POST"&&path==="/api/admin/owner/email-verification/request"){
  const admin=await currentAdmin(request,env);if(!admin||admin.status!=="active"||admin.role!=="owner")return fail("هذا الإجراء مخصص لمدير المبادرة.",403);
  const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;
  const email=clean(b.email,190).toLowerCase();
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return fail("أدخل بريداً إلكترونياً صالحاً.");
  if(typeof b.currentPassword!=="string"||!b.currentPassword||b.currentPassword.length>200)return fail("أدخل كلمة المرور الحالية للتأكيد.");
  const account=await env.DB.prepare("SELECT password_hash,password_salt FROM admin_users WHERE id=? AND role='owner' AND status='active'").bind(admin.id).first();
  if(!account)return fail("حساب المدير غير متاح.",404);
  const check=await passwordHash(b.currentPassword,account.password_salt);if(check.hash!==account.password_hash)return fail("كلمة المرور الحالية غير صحيحة.",403);
  if(!env.EMAILJS_SERVICE_ID||!env.EMAILJS_TEMPLATE_ID||!env.EMAILJS_PUBLIC_KEY||!env.EMAILJS_PRIVATE_KEY)return fail("إعدادات خدمة البريد غير مكتملة.",503);
  if(!await rate(env,await ipKey(request,"owner-email-code"),3,900))return fail("طلبات كثيرة. حاول بعد 15 دقيقة.",429);
  const code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,"0"),challengeId=uid(),expires=new Date(Date.now()+10*60*1000).toISOString();
  const codeHash=await sha(admin.id+":"+email+":"+code);
  await env.DB.prepare("DELETE FROM owner_email_verifications WHERE owner_id=?").bind(admin.id).run();
  await env.DB.prepare("INSERT INTO owner_email_verifications(id,owner_id,target_email,code_hash,expires_at,attempts) VALUES(?,?,?,?,?,0)").bind(challengeId,admin.id,email,codeHash,expires).run();
  const mail=await fetch("https://api.emailjs.com/api/v1.0/email/send",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({service_id:env.EMAILJS_SERVICE_ID,template_id:env.EMAILJS_TEMPLATE_ID,user_id:env.EMAILJS_PUBLIC_KEY,accessToken:env.EMAILJS_PRIVATE_KEY,template_params:{passcode:code,to_email:email,to_name:admin.name}})});
  if(!mail.ok){await env.DB.prepare("DELETE FROM owner_email_verifications WHERE id=?").bind(challengeId).run();return fail("تعذر إرسال رمز التحقق عبر خدمة البريد. تحقق من إعداد قالب EmailJS.",502);}
  await audit(env,admin.id,"owner_email_verification_sent","admin_user",admin.id);
  return json({ok:true,message:"تم إرسال رمز التحقق إلى البريد الجديد. صلاحيته 10 دقائق."},200,headers);
 }
 if(method==="POST"&&path==="/api/admin/owner"){
  const admin=await currentAdmin(request,env);if(!admin||admin.status!=="active")return fail("يرجى تسجيل الدخول من جديد.",401);if(admin.role!=="owner")return fail("هذا الإجراء مخصص لمدير المبادرة.",403);
  const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;
  if(typeof b.currentPassword!=="string"||!b.currentPassword||b.currentPassword.length>200)return fail("أدخل كلمة المرور الحالية للتأكيد.");
  const name=clean(b.name,100),email=clean(b.email,190).toLowerCase(),newPassword=typeof b.newPassword==="string"?b.newPassword:"";
  if(!name||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return fail("تحقق من الاسم والبريد الإلكتروني.");
  if(newPassword&&(newPassword.length<12||newPassword.length>200))return fail("كلمة المرور الجديدة يجب أن تكون 12 محرفاً على الأقل.");
  const account=await env.DB.prepare("SELECT id,email,password_hash,password_salt FROM admin_users WHERE id=? AND role='owner' AND status='active'").bind(admin.id).first();if(!account)return fail("حساب المالك غير متاح.",404);
  const check=await passwordHash(b.currentPassword,account.password_salt);if(check.hash!==account.password_hash)return fail("كلمة المرور الحالية غير صحيحة.",403);
  const emailChanged=email!==String(account.email).toLowerCase();
  let verificationId=null,verificationHash=null;
  if(emailChanged){
   const code=clean(b.verificationCode,6);
   if(!/^[0-9]{6}$/.test(code))return fail("أرسل رمز التحقق إلى البريد الجديد وأدخله أولاً.");
   const challenge=await env.DB.prepare("SELECT id,code_hash,expires_at,attempts FROM owner_email_verifications WHERE owner_id=? AND target_email=? LIMIT 1").bind(admin.id,email).first();
   if(!challenge||challenge.expires_at<=new Date().toISOString()||Number(challenge.attempts)>=5)return fail("رمز التحقق منتهي أو غير صالح. أرسل رمزاً جديداً.",400);
   verificationHash=await sha(admin.id+":"+email+":"+code);
   if(verificationHash!==challenge.code_hash){
    await env.DB.prepare("UPDATE owner_email_verifications SET attempts=attempts+1 WHERE id=? AND attempts<5").bind(challenge.id).run();
    return fail("رمز التحقق غير صحيح.",403);
   }
   verificationId=challenge.id;
  }
  const credentials=newPassword?await passwordHash(newPassword):{hash:account.password_hash,salt:account.password_salt};
  const token=randomToken(),expires=new Date(Date.now()+SESSION_SECONDS*1000).toISOString();
  try{
   const update=env.DB.prepare("UPDATE admin_users SET name=?,email=?,password_hash=?,password_salt=? WHERE id=? AND role='owner' AND (?=0 OR EXISTS (SELECT 1 FROM owner_email_verifications WHERE id=? AND owner_id=? AND target_email=? AND code_hash=? AND expires_at>? AND attempts<5))").bind(name,email,credentials.hash,credentials.salt,admin.id,emailChanged?1:0,verificationId,admin.id,email,verificationHash,new Date().toISOString());
   const statements=[update];
   if(emailChanged) statements.push(env.DB.prepare("DELETE FROM owner_email_verifications WHERE id=? AND owner_id=? AND target_email=? AND code_hash=?").bind(verificationId,admin.id,email,verificationHash));
   const results=await env.DB.batch(statements);
   if(Number(results?.[0]?.meta?.changes||0)!==1)return fail("رمز التحقق غير صالح أو استُخدم مسبقاً. أرسل رمزاً جديداً.",409);
   await env.DB.batch([
    env.DB.prepare("DELETE FROM admin_sessions WHERE admin_id=?").bind(admin.id),
    env.DB.prepare("INSERT INTO admin_sessions(id,admin_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(uid(),admin.id,await sha(token),expires),
    env.DB.prepare("INSERT INTO audit_log(id,admin_id,action,entity_type,entity_id) VALUES(?,?,'owner_account_updated','admin_user',?)").bind(uid(),admin.id,admin.id)
   ]);
  }catch{return fail("تعذر حفظ التعديلات. قد يكون البريد مستخدماً من حساب آخر.",409);}
  return json({ok:true,admin:{id:admin.id,name,email,role:"owner"}},200,{...headers,"set-cookie":sessionCookie(token)});
 }
 if(method==="POST"&&path==="/api/invitations/accept"){
  if(!ALLOWED_ORIGINS.has(origin))return fail("طلب غير صالح.",403);const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;
  if(typeof b.token!=="string"||typeof b.password!=="string"||b.password.length<12||b.password.length>200)return fail("الرابط أو كلمة المرور غير صالحين.");
  const tokenHash=await sha(b.token),now=new Date().toISOString();
  const inv=await env.DB.prepare("SELECT id,name,email,role FROM admin_invitations WHERE token_hash=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>? LIMIT 1").bind(tokenHash,now).first();if(!inv)return fail("الدعوة غير صالحة أو منتهية أو مستخدمة.",410);
  const p=await passwordHash(b.password),newId=uid();
  try{
   const results=await env.DB.batch([
    env.DB.prepare("INSERT INTO admin_users(id,name,email,password_hash,password_salt,role,status) SELECT ?,name,email,?,?,role,'active' FROM admin_invitations WHERE id=? AND token_hash=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?").bind(newId,p.hash,p.salt,inv.id,tokenHash,now),
    env.DB.prepare("UPDATE admin_invitations SET used_at=CURRENT_TIMESTAMP WHERE id=? AND token_hash=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?").bind(inv.id,tokenHash,now)
   ]);
   if(Number(results?.[0]?.meta?.changes||0)!==1||Number(results?.[1]?.meta?.changes||0)!==1)return fail("تم استخدام الدعوة أو انتهت صلاحيتها.",410);
   await audit(env,newId,"invitation_accepted","admin_user",newId);
  }catch{return fail("تعذر تفعيل الحساب. لم تُستهلك الدعوة إذا فشل إنشاء الحساب؛ تحقق من البريد أو تواصل مع مدير المبادرة.",409);}
  const token=randomToken(),expires=new Date(Date.now()+SESSION_SECONDS*1000).toISOString();await env.DB.prepare("INSERT INTO admin_sessions(id,admin_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(uid(),newId,await sha(token),expires).run();
  return json({ok:true,message:"تم تفعيل الحساب."},201,{...headers,"set-cookie":sessionCookie(token)});
 }
 if(method==="POST"&&path==="/api/public/volunteers"){
  if(!ALLOWED_ORIGINS.has(origin))return fail("المصدر غير مسموح.",403);const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;if(clean(b.website,200))return json({ok:true},200,headers);
  if(!await rate(env,await ipKey(request),5,3600))return fail("وصلت إلى حد الإرسال المؤقت. حاول لاحقاً.",429);
  const fullName=clean(b.full_name,120),village=clean(b.village,100),phone=clean(b.phone,40);
  if(fullName.length<3||village.length<2||phone.length<6)return fail("يرجى إكمال الاسم والقرية ورقم التواصل.");
  await env.DB.prepare("INSERT INTO volunteers(id,full_name,village,phone,skills,availability,notes) VALUES(?,?,?,?,?,?,?)").bind(uid(),fullName,village,phone,clean(b.skills,1000),clean(b.availability,300),clean(b.notes,1000)).run();
  return json({ok:true,message:"تم استلام طلب التطوع بنجاح."},201,headers);
 }
 if(method==="POST"&&path==="/api/public/suggestions"){
  if(!ALLOWED_ORIGINS.has(origin))return fail("المصدر غير مسموح.",403);const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;if(clean(b.website,200))return json({ok:true},200,headers);
  if(!await rate(env,await ipKey(request),5,3600))return fail("وصلت إلى حد الإرسال المؤقت. حاول لاحقاً.",429);
  const village=clean(b.village,100),category=clean(b.category,80),message=clean(b.message,3000);if(village.length<2||category.length<2||message.length<10)return fail("يرجى إكمال القرية والتصنيف والرسالة.");
  await env.DB.prepare("INSERT INTO suggestions(id,full_name,village,category,message) VALUES(?,?,?,?,?)").bind(uid(),clean(b.full_name,120)||null,village,category,message).run();
  return json({ok:true,message:"تم استلام اقتراحك بنجاح."},201,headers);
 }
 if(method==="GET"&&path==="/api/admin/submissions"){
  const type=url.searchParams.get("type");if(type!=="volunteers"&&type!=="suggestions")return fail("نوع الطلب غير صالح.");const a=await authz(request,env,type);if(a.response)return a.response;
  const rows=await env.DB.prepare(`SELECT * FROM ${type} ORDER BY created_at DESC LIMIT 200`).all();return json({submissions:rows.results||[]},200,headers);
 }
 const sub=path.match(/^\/api\/admin\/submissions\/(volunteers|suggestions)\/([a-f0-9-]+)$/);
 if(method==="PATCH"&&sub){const [,type,id]=sub,a=await authz(request,env,type);if(a.response)return a.response;const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body,states=type==="volunteers"?["new","reviewing","accepted","rejected"]:["new","reviewing","resolved","rejected"];if(!states.includes(b.status)||(b.adminNote!==undefined&&(typeof b.adminNote!=="string"||b.adminNote.length>2000)))return fail("تحقق من الحالة والملاحظة.");const r=await env.DB.prepare(`UPDATE ${type} SET status=?,admin_note=? WHERE id=?`).bind(b.status,clean(b.adminNote,2000),id).run();if(!r.meta.changes)return fail("الطلب غير موجود.",404);await audit(env,a.admin.id,"submission_updated",type,id);return json({ok:true},200,headers);}
 if(method==="GET"&&path==="/api/admin/invitations"){const x=await authz(request,env,"members");if(x.response)return x.response;const r=await env.DB.prepare("SELECT i.id,i.email,i.name,i.role,i.expires_at,i.created_at,i.used_at,i.revoked_at,u.name AS created_by_name FROM admin_invitations i LEFT JOIN admin_users u ON u.id=i.created_by ORDER BY i.created_at DESC LIMIT 100").all();return json({invitations:r.results||[]},200,headers);}
 const revoke=path.match(/^\/api\/admin\/invitations\/([a-f0-9-]+)\/revoke$/);
 if(method==="PATCH"&&revoke){const x=await authz(request,env,"members");if(x.response)return x.response;const id=revoke[1];const r=await env.DB.prepare("UPDATE admin_invitations SET revoked_at=CURRENT_TIMESTAMP WHERE id=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?").bind(id,new Date().toISOString()).run();if(!r.meta.changes)return fail("الدعوة غير موجودة أو مستخدمة أو منتهية.",404);await audit(env,x.admin.id,"invitation_revoked","admin_invitation",id);return json({ok:true},200,headers);}
 if(method==="GET"&&path==="/api/admin/members"){const a=await authz(request,env,"members");if(a.response)return a.response;const r=await env.DB.prepare("SELECT id,name,email,role,status,created_at,last_login_at FROM admin_users ORDER BY created_at DESC").all();return json({members:r.results||[]},200,headers);}
 if(method==="POST"&&path==="/api/admin/invitations"){const a=await authz(request,env,"members");if(a.response)return a.response;const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body,email=clean(b.email,190).toLowerCase(),name=clean(b.name,100);if(!name||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!ROLES.has(b.role))return fail("أدخل الاسم والبريد واختر دوراً صالحاً.");if(await env.DB.prepare("SELECT id FROM admin_users WHERE email=? COLLATE NOCASE").bind(email).first())return fail("يوجد حساب بهذا البريد بالفعل.",409);const token=randomToken(),id=uid(),expires=new Date(Date.now()+72*3600000).toISOString();await env.DB.prepare("INSERT INTO admin_invitations(id,email,name,role,token_hash,expires_at,created_by) VALUES(?,?,?,?,?,?,?)").bind(id,email,name,b.role,await sha(token),expires,a.admin.id).run();await audit(env,a.admin.id,"invitation_created","admin_invitation",id);return json({ok:true,inviteUrl:new URL("/admin/index.html?invite="+token,"https://forearms-mountain.kensebatown.workers.dev").toString(),expiresAt:expires},201,headers);}
 if(method==="PATCH"&&/^\/api\/admin\/members\/[a-f0-9-]+$/.test(path)){const a=await authz(request,env,"members");if(a.response)return a.response;const id=path.split("/").pop(),parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;if(!ROLES.has(b.role)||!["active","suspended"].includes(b.status))return fail("الدور أو الحالة غير صالحين.");const target=await env.DB.prepare("SELECT id,role FROM admin_users WHERE id=?").bind(id).first();if(!target)return fail("العضو غير موجود.",404);if(target.role==="owner")return fail("لا يمكن تعديل حساب المالك من هذه الشاشة.",403);await env.DB.prepare("UPDATE admin_users SET role=?,status=? WHERE id=?").bind(b.role,b.status,id).run();await audit(env,a.admin.id,"member_updated","admin_user",id);return json({ok:true},200,headers);}
 if(method==="GET"&&path==="/api/admin/audit"){const a=await authz(request,env,"members");if(a.response)return a.response;const requested=Number(url.searchParams.get("limit")||50),limit=Math.min(100,Math.max(1,Number.isFinite(requested)?Math.floor(requested):50));const r=await env.DB.prepare("SELECT l.id,l.action,l.entity_type,l.entity_id,l.created_at,u.name AS admin_name,u.role AS admin_role FROM audit_log l LEFT JOIN admin_users u ON u.id=l.admin_id ORDER BY l.created_at DESC LIMIT ?").bind(limit).all();return json({events:r.results||[]},200,headers);}
 if(method==="GET"&&path==="/api/admin/projects"){const a=await authz(request,env,"projects");if(a.response)return a.response;const r=await env.DB.prepare("SELECT * FROM projects ORDER BY updated_at DESC").all();return json({projects:r.results||[]},200,headers);}
 if(method==="POST"&&path==="/api/admin/projects"){const a=await authz(request,env,"projects");if(a.response)return a.response;const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;if(!clean(b.title,180)||!clean(b.village,120)||!clean(b.description,3000)||!["planned","active","completed","paused"].includes(b.status||"planned"))return fail("تحقق من بيانات المشروع.");const id=uid();await env.DB.prepare("INSERT INTO projects(id,title,village,description,status) VALUES(?,?,?,?,?)").bind(id,clean(b.title,180),clean(b.village,120),clean(b.description,3000),b.status||"planned").run();await audit(env,a.admin.id,"project_created","project",id);return json({ok:true,id},201,headers);}
 const project=path.match(/^\/api\/admin\/projects\/([a-f0-9-]+)$/);
 if(method==="PATCH"&&project){const a=await authz(request,env,"projects");if(a.response)return a.response;const parsed=await bodyJson(request);if(parsed.error)return parsed.error;const b=parsed.body;if(!clean(b.title,180)||!clean(b.village,120)||!clean(b.description,3000)||!["planned","active","completed","paused"].includes(b.status))return fail("تحقق من بيانات المشروع.");const id=project[1],r=await env.DB.prepare("UPDATE projects SET title=?,village=?,description=?,status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(clean(b.title,180),clean(b.village,120),clean(b.description,3000),b.status,id).run();if(!r.meta.changes)return fail("المشروع غير موجود.",404);await audit(env,a.admin.id,"project_updated","project",id);return json({ok:true},200,headers);}
 return fail("المسار غير موجود.",404);
}
export default {async fetch(request,env){const url=new URL(request.url);if(url.pathname.startsWith("/api/")){let response;try{response=await handle(request,env)}catch(e){console.error("Sawaed API error",e?.message||"unknown");response=fail("حدث خطأ داخلي. حاول لاحقاً.",500);}const origin=request.headers.get("Origin")||"";if(ALLOWED_ORIGINS.has(origin)){const h=new Headers(response.headers);h.set("access-control-allow-origin",origin);h.set("access-control-allow-credentials","true");h.append("vary","Origin");return new Response(response.body,{status:response.status,statusText:response.statusText,headers:h});}return response;}return env.ORIGIN.fetch(request);}};
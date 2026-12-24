<?php
declare(strict_types=1);
require_once __DIR__.'/identity.php';
final class ApiError extends RuntimeException {}
final class LoginFailure extends RuntimeException {}
function ensure($ok,string $why='بيانات غير صالحة',int $code=422):void {
 if (!$ok) throw new ApiError($why,$code);
}
function query(string $sql,array $params=[]):PDOStatement{
 global $db;
 $q=$db->prepare($sql); $q->execute($params);return $q;
}
function one(string $sql,array $params=[]){ return query($sql,$params)->fetch(); }
function insertRow(string $table,array $row):int{
 global $db;
 query("INSERT INTO $table (".implode(',',array_keys($row)).") VALUES (".implode(',',array_fill(0,count($row),'?')).")",array_values($row));
 return (int)$db->lastInsertId();
}
function textValue($v,int $max,bool $empty=false):string{
 ensure(is_string($v) && ($empty || trim($v)!=='') && preg_match_all('/./us',$v)<=$max);
 return trim($v);
}
function passHash($v):string{
 ensure(is_string($v) && strlen($v)>=8 && strlen($v)<=72 && !str_contains($v,chr(0)),'كلمة المرور يجب أن تكون بين 8 و72 بايت');
 return password_hash($v,PASSWORD_DEFAULT);
}
function dayValue($s):string{
 ensure(is_string($s)); $v=substr($s,0,10);
 ensure(preg_match('/^\d{4}-\d{2}-\d{2}$/D',$v) && checkdate((int)substr($v,5,2),(int)substr($v,8,2),(int)$v),'تاريخ غير صالح');
 return $v;
}
function dbtime(int $delta=0):string{return date('Y-m-d H:i:s',time()+$delta);}
function token():string{return bin2hex(random_bytes(32));}
function digest(string $s):string{return hash('sha256',$s);}
function verifyLoginPassword($u,string $email,$password):void{
 if(!$u){
   password_verify((string)($password??''),'$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2uheWG/igi.');
   throw new ApiError('راجع البريد وكلمة المرور',422);
  }
  $lockid='login-'.digest($email);
  query('INSERT INTO memo_storage.objects(object_id,payload) VALUES (?,?) ON DUPLICATE KEY UPDATE object_id=object_id',[$lockid,'{}']);
  $state=json_decode(query('SELECT payload FROM memo_storage.objects WHERE object_id=? FOR UPDATE',[$lockid])->fetchColumn(),true)?:[];
  $until=(int)($state['until']??0);
  if($until>time())throw new LoginFailure('الحساب مقفل مؤقتًا. حاول بعد 10 دقائق',429);
  if($until) $state=[];
  if(!$u || !password_verify($password??'',$u['password_hash'])){
   $count=(int)($state['count']??0)+1;
   $state=['count'=>$count,'until'=>$count>=5?time()+600:0];
   query('UPDATE memo_storage.objects SET payload=? WHERE object_id=?',[json_encode($state),$lockid]);
   throw new LoginFailure($count>=5?'الحساب مقفل مؤقتًا. حاول بعد 10 دقائق':'راجع البريد وكلمة المرور',$count>=5?429:422);
  }
  query('DELETE FROM memo_storage.objects WHERE object_id=?',[$lockid]);
}
function sendResetMail(string $email,string $code):void{
 global $cfg;
 $body=json_encode([
  'sender'=>['name'=>'Memo Life','email'=>$cfg['brevo_sender']],
  'to'=>[['email'=>$email]],
  'subject'=>'Memo Life - Password reset',
  'textContent'=>"Your password reset code is: ".$code."\n\nThis code expires in 15 minutes. If you did not request it, ignore this email."
 ],JSON_THROW_ON_ERROR);
 $context=stream_context_create(['http'=>[
  'method'=>'POST', 'timeout'=>12, 'follow_location'=>0, 'ignore_errors'=>true,
  'header'=>"Content-Type: application/json\r\nAccept: application/json\r\napi-key: ".$cfg['brevo_key']."\r\n",
  'content'=>$body
 ]]);
 $response=@file_get_contents('https://api.brevo.com/v3/smtp/email',false,$context);
 $status=$http_response_header[0]??'';
 $result=is_string($response)?json_decode($response,true):null;
 ensure(preg_match('/^HTTP\/\S+ 2\d\d\b/',$status) && is_array($result) && !empty($result['messageId']),'تعذّر إرسال الرمز. حاول مجددًا',503);
}
function account(string $action,array $p):array{
 global $cfg;
 $google=$action==='google'||($action==='signup'&&!empty($p['idToken']));
 if($google){
  $identity=googleIdentity($p['idToken']??null);
  if($action==='signup')ensure(strtolower(trim($p['email']??''))===$identity['email'],'اختر حساب Gmail المطابق للبريد المدخل');
  $p['email']=$identity['email'];
 }
 $email=strtolower(textValue($p['email']??'',150));
 ensure(filter_var($email,FILTER_VALIDATE_EMAIL),'راجع البريد الإلكتروني');
 $u=one('SELECT * FROM users WHERE email=?',[$email]);
 if($action==='forgot'){
  ensure($cfg['brevo_key']!=='' && !preg_match('/[\r\n]/',$cfg['brevo_key']) && filter_var($cfg['brevo_sender'],FILTER_VALIDATE_EMAIL),'خدمة استعادة كلمة المرور غير مفعلة حاليا',503);
  if($u){
   $code=str_pad((string)random_int(0,99999999),8,'0',STR_PAD_LEFT);
   query('DELETE FROM password_resets WHERE email=?',[$email]);
   insertRow('password_resets',['email'=>$email,'token'=>digest($code),'expires_at'=>dbtime(900)]);
   sendResetMail($email,$code);
  }
  return ['ok'=>true];
 }
 if($action==='reset'){
  $r=one('SELECT id FROM password_resets WHERE email=? AND token=? AND expires_at>?',[$email,digest(trim($p['code']??'')),dbtime()]);
  ensure($u && $r,'الرمز غير صالح أو انتهت مدته');
  ensure(query('DELETE FROM password_resets WHERE id=?',[$r['id']])->rowCount()===1);
  query('UPDATE users SET password_hash=? WHERE id=?',[passHash($p['password']??''),$u['id']]);
  query('DELETE FROM user_sessions WHERE user_id=?',[$u['id']]);
  query('DELETE FROM memo_storage.objects WHERE object_id=?',['login-'.digest($email)]);
  return ['ok'=>true];
 }
 if($google){
  $path='identity-'.digest($identity['sub']);
  $stored=one('SELECT payload FROM memo_storage.objects WHERE object_id=?',[$path]);
  if($stored){
   $linked=json_decode($stored['payload'],true);
   ensure($u && (int)$u['id']===$linked['id'] && $email===$linked['email'],'تعذر مطابقة بيانات الحساب');
   ensure($action==='google','البريد مسجّل مسبقًا. استخدم تسجيل الدخول',409);
   $id=(int)$u['id'];
  }elseif($u){
   if($action==='google' && !array_key_exists('password',$p))return ['needsPassword'=>true];
   verifyLoginPassword($u,$email,$p['password']??'');
   $id=(int)$u['id'];
  }else{
   $name=$action==='signup'?$p['name']:$identity['name'];
   $hash=passHash($action==='signup'?$p['password']:token());
   $id=insertRow('users',['full_name'=>textValue($name,100),'email'=>$email,'password_hash'=>$hash]);
   insertRow('user_settings',['user_id'=>$id,'enable_push_notifications'=>0]);
  }
  if(!$stored)query('INSERT INTO memo_storage.objects(object_id,payload) VALUES (?,?)',[$path,json_encode(['id'=>$id,'email'=>$email])]);
 }elseif($action==='signup'){
  ensure(!$u,'البريد مسجّل مسبقًا. استخدم تسجيل الدخول',409);
  $id=insertRow('users',['full_name'=>textValue($p['name']??'',100),'email'=>$email,'password_hash'=>passHash($p['password']??'')]);
  insertRow('user_settings',['user_id'=>$id,'enable_push_notifications'=>0]);
 }else{
  verifyLoginPassword($u,$email,$p['password']??'');
  $id=(int)$u['id'];
 }
 $key=token();
 query('DELETE FROM user_sessions WHERE user_id=? AND expires_at<=?',[$id,dbtime()]);
 insertRow('user_sessions',['user_id'=>$id,'token'=>digest($key),'expires_at'=>dbtime(30*86400)]);
 return ['token'=>$key]+snapshot($id);
}
function snapshot(int $id):array{
 $u=one('SELECT full_name,email,phone_number FROM users WHERE id=?',[$id]);
 $s=one('SELECT * FROM user_settings WHERE user_id=?',[$id]);
 $cats=$items=[];
 foreach(query('SELECT * FROM categories WHERE user_id IS NULL OR user_id=? ORDER BY id',[$id]) as $g){
  $cats[]=['id'=>(string)$g['id'],'name'=>$g['name_ar'],'symbol'=>is_numeric($g['icon_name'])?min(5,abs((int)$g['icon_name'])):5,'shared'=>$g['user_id']===null];
 }
 foreach(query('SELECT * FROM items WHERE user_id=? ORDER BY id DESC',[$id]) as $i){
  $items[$i['id']]=['id'=>(string)$i['id'],'title'=>$i['title'],'note'=>$i['description']??'','start'=>$i['start_date'],'end'=>$i['expiry_date'],'period'=>$i['is_recurring']?(int)$i['renewal_period_days']:null,'groups'=>[],'offsets'=>[],'minute'=>540,'repeat'=>0,'style'=>6];
 }
 foreach(query('SELECT ic.* FROM item_categories ic JOIN items i ON ic.item_id=i.id JOIN categories c ON c.id=ic.category_id WHERE i.user_id=? AND (c.user_id IS NULL OR c.user_id=?) ORDER BY ic.category_id',[$id,$id]) as $g)$items[$g['item_id']]['groups'][]=(string)$g['category_id'];
 foreach(query('SELECT item_id,remind_at FROM notifications WHERE user_id=? ORDER BY remind_at',[$id]) as $n){
  $k=$n['item_id'];if(!isset($items[$k]))continue;
  $at=new DateTimeImmutable($n['remind_at']);
  $days=(int)$at->setTime(0,0)->diff(new DateTimeImmutable($items[$k]['end']))->format('%r%a');
  $items[$k]['offsets'][]=$days;
  $items[$k]['minute']=60*(int)$at->format('H')+(int)$at->format('i');
 }
 global $cfg;
 $w=['mailAvailable'=>(bool)$cfg['mail'],'name'=>$u['full_name'],'phone'=>$u['phone_number']??'','email'=>$u['email'],'enabled'=>(bool)($s['enable_push_notifications']??false),'mail'=>(bool)($s['enable_email_notifications']??false),'lead'=>(int)($s['default_reminder_days']??7),'categories'=>$cats,'items'=>array_values($items)];
 return ['workspace'=>$w,'version'=>digest(json_encode($w,JSON_THROW_ON_ERROR))];
}
function saveWorkspace(int $id,array $p):array{
 $current=snapshot($id);
 ensure(($p['version']??null)===$current['version'],'تغيّرت البيانات. اسحب الرئيسية للتحديث ثم أعد المحاولة',409);
 $old=$current['workspace']; $w=$p['workspace']??[];
 ensure(is_array($w['items']??null)&&is_array($w['categories']??null)&&($w['email']??'')===$old['email']);
 query('UPDATE users SET full_name=?,phone_number=? WHERE id=?',[textValue($w['name'],100),($old['phone']===$w['phone']?$old['phone']:mobileLy($w['phone'])),$id]);
 ensure(is_int($w['lead']) && $w['lead']>=0 && $w['lead']<=365);
 if(!one('SELECT user_id FROM user_settings WHERE user_id=?',[$id]))insertRow('user_settings',['user_id'=>$id]);
 query('UPDATE user_settings SET enable_push_notifications=?, enable_email_notifications=?,default_reminder_days=? WHERE user_id=?',[(int)(bool)$w['enabled'],(int)(bool)$w['mail'],$w['lead'],$id]);
 $left=array_column($old['categories'],null,'id');$map=[];
 foreach($w['categories'] as $g){
  $k=$g['id'];ensure(!isset($map[$k]));
  $name=textValue($g['name'],50);
  if(isset($left[$k])){
   if(!$left[$k]['shared'])query('UPDATE categories SET name_ar=? WHERE user_id=? AND id=?',[$name,$id,$k]);
   $map[$k]=(int)$k;unset($left[$k]);
  }else{
   ensure(str_starts_with($k,'new-'));
   $map[$k]=insertRow('categories',['name_ar'=>$name,'user_id'=>$id,'icon_name'=>'5']);
  }
 }
 $upload=$p['attachment']??null;
 $remaining=array_column($old['items'],null,'id');
 foreach($w['items'] as $i){
  $k=$i['id'];$existing=$remaining[$k]??null;
  ensure($existing || str_starts_with($k,'new-'));
  unset($remaining[$k]);
  $start=isset($i['start'])?dayValue($i['start']):null;
  $end=dayValue($i['end']);$cycle=$i['period']??null;
  ensure(!$start||$start<=$end,'تاريخ البداية بعد الانتهاء');
  ensure($cycle===null || (is_int($cycle)&&$cycle>0&&$cycle<=36500));
  $row=['title'=>textValue($i['title'],150),'description'=>textValue($i['note'],12000,true),'start_date'=>$start,'expiry_date'=>$end,'is_recurring'=>(int)($cycle!==null),'renewal_period_days'=>$cycle];
  if(!$existing)$item=insertRow('items',$row+['user_id'=>$id]);
  else{
   $item=(int)$k;
   query('UPDATE items SET title=?,description=?,start_date=?,expiry_date=?,is_recurring=?,renewal_period_days=? WHERE id=? AND user_id=?',[...array_values($row),$item,$id]);
  }
  if($upload!==null && $k===($upload['target']??null)){
   filesAction($id,'upload',['item'=>$item,'name'=>$upload['name'],'bytes'=>$upload['bytes']]);
   $upload=null;
  }
  ensure(is_array($i['groups']));
  if(!$existing||$existing['groups']!=$i['groups']){
   query('DELETE FROM item_categories WHERE item_id=?',[$item]);
   foreach(array_unique($i['groups']) as $g){
    ensure(isset($map[$g]),'التصنيف غير متاح');
    insertRow('item_categories',['item_id'=>$item,'category_id'=>$map[$g]]);
   }
  }
  $minute=$i['minute'];$offsets=$i['offsets'];$repeat=$i['repeat'];
  ensure(is_int($minute)&&$minute>=0&&$minute<1440&&is_array($offsets)&&count($offsets)<=366&&in_array($repeat,[0,1,7],true));
  foreach($offsets as $v)ensure(is_int($v)&&$v>=0&&$v<=365);
  if($repeat && $offsets)for($v=max($offsets);$v>=0;$v-=$repeat)$offsets[]=$v;
  $offsets=array_unique($offsets);rsort($offsets);
  if(!$existing||$existing['end']!=$end||$existing['minute']!=$minute||$existing['offsets']!=$offsets){
   query('DELETE FROM notifications WHERE user_id=? AND item_id=?',[$id,$item]);
   foreach($offsets as $d){
    $at=(new DateTimeImmutable($end))->modify("-$d days")->setTime(intdiv($minute,60),$minute%60);
    insertRow('notifications',['user_id'=>$id,'item_id'=>$item,'remind_at'=>$at->format('Y-m-d H:i:s'),'notification_type'=>$d?'before_expiry':'on_expiry']);
   }
  }
 }
 ensure($upload===null,'لم يتم تحديد عنصر المرفق');
 foreach($remaining as $r){
  global $cleanup;
  foreach(query('SELECT file_path FROM attachments WHERE item_id=?',[$r['id']]) as $a)$cleanup[]=$a['file_path'];
  query('DELETE FROM items WHERE user_id=? AND id=?',[$id,$r['id']]);
 }
 foreach($left as $g){
  ensure(!$g['shared'],'لا يمكن حذف تصنيف عام');
  ensure(!one('SELECT item_id FROM item_categories WHERE category_id=?',[$g['id']]),'انقل عناصر التصنيف أولًا');
  query('DELETE FROM categories WHERE id=? AND user_id=?',[$g['id'],$id]);
 }
 insertRow('audit_logs',['user_id'=>$id,'action_type'=>'sync','table_affected'=>'users','record_id'=>$id]);
 return snapshot($id);
}
function filesAction(int $id,string $action,array $p):array{
 global $cleanup;
 $item=(int)($p['item']??0);
 ensure(one('SELECT id FROM items WHERE id=? AND user_id=?',[$item,$id]),'العنصر غير موجود',404);
 if($action==='upload'){
  $data=base64_decode($p['bytes']??'',true);
  ensure($data!==false && strlen($data)>0 && strlen($data)<=5242880,'الحد الأقصى 5 ميغابايت');
  $mime=(new finfo(FILEINFO_MIME_TYPE))->buffer($data);
  ensure(in_array($mime,['image/png','image/jpeg','image/webp','application/pdf'],true),'اختر صورة JPG أو PNG أو WEBP أو ملف PDF');
  $used=(int)query('SELECT SUM(LENGTH(o.payload)) FROM attachments a JOIN items i ON i.id=a.item_id JOIN memo_storage.objects o ON o.object_id=a.file_path WHERE i.user_id=?',[$id])->fetchColumn();
  ensure($used+strlen($data)<=25*1024*1024,'تجاوزت مساحة المرفقات المتاحة للحساب (25 ميغابايت)',413);
  $name=token();
  query('INSERT INTO memo_storage.objects(object_id,payload) VALUES (?,?)',[$name,$data]);
  insertRow('attachments',['item_id'=>$item,'file_name'=>textValue($p['name'],200),'file_type'=>$mime,'file_path'=>$name]);
 }
 if(in_array($action,['download','removeFile'])){
  $r=one('SELECT * FROM attachments WHERE id=? AND item_id=?',[(int)$p['file'],$item]);
  ensure($r,'المرفق غير موجود',404);
  if($action==='download'){
   $bytes=query('SELECT payload FROM memo_storage.objects WHERE object_id=?',[$r['file_path']])->fetchColumn();
   ensure($bytes!==false,'الملف غير متاح',404);
   return ['bytes'=>base64_encode($bytes),'mime'=>$r['file_type']];
  }
  query('DELETE FROM attachments WHERE id=? AND item_id=?',[$r['id'],$item]);$cleanup[]=$r['file_path'];
 }
 return ['files'=>query('SELECT id,file_name,file_type FROM attachments WHERE item_id=? ORDER BY id DESC',[$item])->fetchAll()];
}
function executeApi(string $action,array $p,string $key):array{
 global $db;
 if($action==='googleConfig')return ['client'=>webClient()];
 if(in_array($action,['signup','google','login','forgot','reset'],true))return account($action,$p);
 $lock=$db->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR UPDATE':'';
 $session=one('SELECT user_id FROM user_sessions WHERE token=? AND expires_at>?'.$lock,[digest($key),dbtime()]);
 ensure($session,'انتهت الجلسة، سجّل الدخول مجدّدًا',401);
 $id=(int)$session['user_id'];
 $u=one('SELECT password_hash FROM users WHERE id=?'.$lock,[$id]);
 if($action==='logout'){
  query('DELETE FROM user_sessions WHERE token=?',[digest($key)]);return ['ok'=>true];
 }
 if($action==='password'){
  ensure(password_verify($p['old']??'',$u['password_hash']),'كلمة المرور الحالية غير صحيحة');
  query('UPDATE users SET password_hash=? WHERE id=?',[passHash($p['password']??''),$id]);
  query('DELETE FROM user_sessions WHERE user_id=? AND token<>?',[$id,digest($key)]);
  query('DELETE FROM password_resets WHERE email=(SELECT email FROM users WHERE id=?)',[$id]);
  return ['ok'=>true];
 }
 if($action==='load')return snapshot($id);
 if($action==='save')return saveWorkspace($id,$p);
 if(in_array($action,['files','upload','removeFile','download'],true))return filesAction($id,$action,$p);
 throw new ApiError('طلب غير معروف',404);
}
function dispatch(string $action,array $p,string $key):array{
 global $db,$cleanup;
 $cleanup=[];
 $db->beginTransaction();
 try{
  $response=executeApi($action,$p,$key);foreach($cleanup as $file)if(preg_match('/^[a-f0-9]{64}$/D',$file))query('DELETE FROM memo_storage.objects WHERE object_id=?',[$file]);
  $db->commit();
 }catch(LoginFailure $e){
  $db->commit();
  throw new ApiError($e->getMessage(),$e->getCode());
 }catch(Throwable $e){
  if($db->inTransaction())$db->rollBack();
  throw $e;
 }
 return $response;
}

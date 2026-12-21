<?php
declare(strict_types=1);
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

spl_autoload_register(static function(string $class){
 if(str_starts_with($class,'Firebase\\JWT\\')){
  $path=__DIR__.'/php-jwt/src/'.basename(str_replace('\\','/',$class)).'.php';
  if(is_file($path))require_once $path;
 }
});

function mobileLy($value):string{
 $number=preg_replace('/[\s()-]+/u','',strtr(textValue($value,36),array_combine(preg_split('//u','٠١٢٣٤٥٦٧٨٩',-1,PREG_SPLIT_NO_EMPTY),range(0,9))));
 ensure(preg_match('/^(?:0|\+218|00218)(9[1-6][0-9]{7})$/D',$number,$m),'أدخل رقم محمول ليبي مثل 091XXXXXXX');
 return '0'.$m[1];
}
function webClient():string{
 $client=trim(getenv('MEMO_GOOGLE_CLIENT')?:file_get_contents(__DIR__.'/google-client.txt'));
 ensure(preg_match('/^[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$/D',$client),'تسجيل الدخول باستخدام Google غير متاح حاليًا',503);
 return $client;
}
function googleIdentity($token):array{
 global $cfg;
 $client=webClient();
 ensure(is_string($token)&&strlen($token)<10000&&substr_count($token,'.')===2,'اختر حساب Google أولًا');
 ensure(extension_loaded('openssl'),'تعذّر التحقق من الحساب',503);
 $path=$cfg['files'].'/google-certs.json';
 $cache=is_file($path)&&filemtime($path)>time()-900;
 if(!$cache){
  $json=@file_get_contents('https://www.googleapis.com/oauth2/v1/certs',false,stream_context_create(['http'=>['timeout'=>8,'follow_location'=>0]]));
  ensure($json && is_array(json_decode($json,true)),'تعذّر الاتصال بخدمة Google',503);
  file_put_contents($path,$json,LOCK_EX);
 }else $json=file_get_contents($path);
 $keys=[];
 foreach(json_decode($json,true) as $id=>$cert)$keys[$id]=new Key($cert,'RS256');
 try{$claims=JWT::decode($token,$keys);}catch(Throwable $e){throw new ApiError('تعذّر التحقق من حساب Google. أعد اختيار الحساب',422);}
 ensure(($claims->aud??'')===$client && in_array($claims->iss??'',['accounts.google.com','https://accounts.google.com'],true) && ($claims->exp??0)>time() && !empty($claims->sub),'بيانات Google غير صالحة');
 $email=strtolower($claims->email??'');
 ensure(in_array($claims->email_verified??false,[true,'true'],true)&&filter_var($email,FILTER_VALIDATE_EMAIL)&&str_ends_with($email,'@gmail.com'),'اختر حساب Gmail مؤكدًا');
 return ['email'=>$email,'sub'=>(string)$claims->sub,'name'=>trim($claims->name??'')?:explode('@',$email)[0]];
}

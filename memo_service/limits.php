<?php
function cloudLimit(string $action,array $params):void{
 global $cfg;
 $folder=$cfg['files'].'/limits';
 if(!is_dir($folder))ensure(@mkdir($folder,0700,true)||is_dir($folder),'تعذر إتمام الطلب',503);
 $ip=$_SERVER['REMOTE_ADDR'];
 // A class can share one IP. Keep a separate budget for authenticated users.
 $session=$_SERVER['HTTP_X_MEMO_TOKEN']??'';
 $user=null;
 if(preg_match('/^[a-f0-9]{64}$/D',$session)){
  $user=one('SELECT user_id FROM user_sessions WHERE token=? AND expires_at>?',[digest($session),dbtime()]);
 }
 $keys=$user?[['members',$ip,900,60],['member',(string)$user['user_id'],60,60]]:[['request',$ip,240,60]];
 if(in_array($action,['login','google','signup','forgot','reset'],true)){
  $keys[]=in_array($action,['signup','google'],true)?['google',$ip,150,600]:['auth',$ip,50,600];
  if(in_array($action,['forgot','login','reset'],true)){
   $keys[]=[$action,strtolower(trim((string)($params['email']??''))),$action==='forgot'?3:12,900];
  }
 }
 foreach($keys as [$group,$key,$max,$seconds]){
  $id=hash('sha256',$group.'|'.$key);
  $file=fopen($folder.'/'.substr($id,0,2),'c+');
  ensure($file && flock($file,LOCK_EX),'تعذر إتمام الطلب',503);
  try{
   $now=time();
   $map=json_decode(stream_get_contents($file),true)?:[];
   $map=array_filter($map,fn($v)=>$v[0]>$now);
   [$until,$count]=$map[$id]??[$now+$seconds,0];
   ensure($count<$max,'طلبات كثيرة. انتظر قليلًا وحاول مجددًا',429);
   $map[$id]=[$until,$count+1];
   rewind($file);ftruncate($file,0);fwrite($file,json_encode($map));fflush($file);
  } finally {fclose($file);}
 }
}

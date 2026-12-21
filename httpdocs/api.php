<?php
declare(strict_types=1);
ini_set('display_errors','0');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
require dirname(__DIR__).'/memo_service/service.php';
$cfg=require dirname(__DIR__).'/memo_service/config.php';
date_default_timezone_set($cfg['zone']);
require dirname(__DIR__).'/memo_service/limits.php';
try{
 if(!is_dir($cfg['files']))ensure(@mkdir($cfg['files'],0700,true)||is_dir($cfg['files']),'تحقق من صلاحيات التخزين',500);
 $db=new PDO($cfg['dsn'],$cfg['user'],$cfg['password'],[PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false]);
 if($_SERVER['REQUEST_METHOD']==='GET'){
  query('SELECT user_id FROM categories LIMIT 1');
  echo '{"ok":true,"app":"Memo Life"}';exit;
 }
 ensure($_SERVER['REQUEST_METHOD']==='POST','طريقة غير مدعومة',405);
 ensure((int)($_SERVER['CONTENT_LENGTH']??0)<8000000,'الملف كبير',413);
 $p=json_decode(file_get_contents('php://input',false,null,0,8000000),true,40,JSON_THROW_ON_ERROR);
 ensure(is_array($p)&&is_string($p['action']??null));
 cloudLimit($p['action'],$p);
 echo json_encode(dispatch($p['action']??'',$p,$_SERVER['HTTP_X_MEMO_TOKEN']??''),JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE);
}catch(Throwable $e){
 $known=$e instanceof ApiError;
 http_response_code($known?$e->getCode():($e instanceof PDOException?503:400));
 echo json_encode(['error'=>$known?$e->getMessage():'تعذّر إتمام الطلب. حاول مجددًا']);
 if(!$known)error_log('Memo Life: '.get_class($e).' '.$e->getCode().' at '.basename($e->getFile()).':'.$e->getLine());
}

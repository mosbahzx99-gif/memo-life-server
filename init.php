<?php
$cfg=require __DIR__.'/memo_service/config.php';
for($i=0;$i<25;$i++){
 try{
  $db=new PDO($cfg['dsn'],$cfg['user'],$cfg['password'],[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_TIMEOUT=>4]);
  break;
 }catch(PDOException $e){if($i===24)exitWithError("Check MySQL reference ".$e->getCode());sleep(2);}
}
function exitWithError($message){fwrite(STDERR,$message.PHP_EOL);exit(1);}
try{
 if((int)$db->query("SELECT GET_LOCK('memo_life_setup',30)")->fetchColumn()!==1)exitWithError('Setup busy');
 $sql=file_get_contents(__DIR__.'/memo_service/schema.sql');
 preg_match_all('/CREATE TABLE `(\w+)`/i',$sql,$tables);
 if(count($tables[1])!==10)exitWithError('Schema missing');
 if(!$db->query("SHOW TABLES")->fetchAll()){
  $db->exec($sql);
 }
 foreach($tables[1] as $t)$db->query("SELECT 1 FROM `$t` LIMIT 0");
 $db->query("SELECT user_id FROM categories LIMIT 1");
 $db->exec("CREATE DATABASE IF NOT EXISTS memo_storage");
 $db->exec("CREATE TABLE IF NOT EXISTS memo_storage.objects (object_id VARCHAR(96) CHARACTER SET ascii PRIMARY KEY, payload LONGBLOB NOT NULL) ENGINE=InnoDB");
 echo "Memo Life database ready\n";
}catch(Throwable $e){exitWithError('Check database schema and CREATE privileges. Error '.($e->errorInfo[1]??$e->getCode()));}

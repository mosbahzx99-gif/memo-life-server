<?php
$url=parse_url(getenv('MYSQL_URL')?:'');
if(empty($url['host'])||empty($url['pass'])||empty($url['path']))throw new RuntimeException('Set MYSQL_URL');
$name=ltrim($url['path'],'/');
if(!preg_match('/^[a-zA-Z0-9_-]+$/D',$name)||!preg_match('/^[a-zA-Z0-9.-]+$/D',$url['host']))throw new RuntimeException('Check MYSQL_URL');
return [
 'dsn'=>'mysql:host='.$url['host'].';port='.($url['port']??3306).';dbname='.$name.';charset=utf8mb4',
 'user'=>rawurldecode($url['user']), 'password'=>rawurldecode($url['pass']),
 'files'=>getenv('MEMO_CACHE') ?: '/var/www/cache','zone'=>'Africa/Tripoli','mail'=>false,'cloud'=>true,
 'brevo_key'=>getenv('MEMO_BREVO_API_KEY')?:'',
 'brevo_sender'=>getenv('MEMO_BREVO_SENDER')?:''
];

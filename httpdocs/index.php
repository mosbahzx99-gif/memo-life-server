<?php
header("Content-Security-Policy: default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
header('X-Content-Type-Options: nosniff');
$apk=__DIR__.'/MemoLife.apk';
$url=getenv('APK_URL')?:'';
$ready=filter_var($url,FILTER_VALIDATE_URL)&&str_starts_with($url,'https://');
?><!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><link rel="icon" href="logo.svg"><title>Memo Life | تطبيق أندرويد</title>
<style>
*{box-sizing:border-box}body{background:radial-gradient(ellipse at 90% 0%,#485cc4 0,#253689 34%,#10132a 76%);min-height:100svh;margin:0;font:17px/1.9 Tahoma,Arial,sans-serif;color:white;display:grid;place-items:center;padding:22px}main{width:min(100%,620px)}header{direction:ltr;display:flex;gap:14px;align-items:center;font:bold 27px Arial}i{background:#76f3ca;color:#142254;width:46px;height:46px;border-radius:15px;display:grid;place-items:center;font: bold 27px Arial}h1{font-size:clamp(30px,6vw,48px);line-height:1.55;margin:44px 0 12px}p{color:#e0e6ff;margin:0 0 28px}a{display:inline-block;background:#83f7d6;color:#0b224a;font-weight:bold;padding:12px 30px;border-radius:14px;text-decoration:none}small{display:block;color:#ced8ff;margin-top:16px;font-size:14px}details{margin-top:34px;border-top:1px solid #ffffff38;padding:18px 0;color:#dbe5ff;font-size:14px}summary{cursor:pointer;color:white;font-size:16px}
</style><main><header><img src="logo.svg" alt="" width="56" height="56">Memo Life</header><h1>متى يحين موعد التجديد؟</h1><p>اجمع مواعيد وثائقك واشتراكاتك في مكان واحد. اختر متى يصلك التذكير، وراجع العناصر المنتهية في التقارير.</p>
<?php if($ready): ?><a href="<?=htmlspecialchars($url,ENT_QUOTES)?>">تنزيل التطبيق لأندرويد ↓</a><small>الإصدار 1.3.1 · ملف APK</small><?php else: ?><p>التنزيل غير متاح حاليًا.</p><?php endif ?>
<details><summary>ما البيانات التي يحفظها التطبيق؟</summary>نستخدم حساب Google للتحقق من بريد Gmail. تُحفظ بيانات الحساب ورقم الهاتف والعناصر والتذكيرات والمرفقات على خادم المشروع، وتُجدول تنبيهات الهاتف محليًا. يحتاج تسجيل الدخول والمزامنة إلى الإنترنت. يمكنك حذف المرفقات من تفاصيل العنصر. تجنّب رفع صور وثائق حساسة خلال التقييم.</details></main></html>

<?php
/**
 * 凤夏加速 开源版 · 多节点自适应 · 全站代理
 * 请修改 26~30 行代码
 * 自动检测服务器所在国家（仅显示国家+国旗，永不显示 IP）
 * PHP 8.5 兼容 · 致命错误可见化
 * 仅供个人学习使用，本平台不承担任何责任
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');

register_shutdown_function(function () {
    $e = error_get_last();
    if ($e && in_array($e['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR])) {
        if (!headers_sent()) http_response_code(500);
        echo '<div style="font-family:monospace;padding:30px;background:#fff;color:#b91c1c">'
           . '<h3>PHP 致命错误</h3><pre>' . htmlspecialchars(print_r($e, true)) . '</pre></div>';
    }
});

if (session_status() === PHP_SESSION_NONE) session_start();
header('X-Content-Type-Options: nosniff');

/* ==================== 配置 ==================== */
$ADMIN_USER = '管理员登录名';
$ADMIN_PASS = '管理员登录密码';   // 密码
$SITE_NAME  = '凤夏加速';
$SITE_URL   = '联系网站';
$CONTACT    = '联系邮箱';

/* 手动覆盖国家显示（可选）：不想自动检测时，直接填国家名
   例如 'github.fengxia.club' => '🇺🇸 美国' */
$COUNTRY_OVERRIDE = [];

$ENTRY_FILE = basename($_SERVER['SCRIPT_NAME'] ?? 'index.php');

$FILE_HINT = '#\.(apk|zip|tar|gz|tgz|exe|dmg|deb|rpm|msi|jar|7z|rar|iso|pdf|mp4|whl)(\?|$)#i';

/* ==================== 工具函数 ==================== */
function baseUrl() {
    global $ENTRY_FILE;
    if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO'])) {
        $scheme = trim(explode(',', $_SERVER['HTTP_X_FORWARDED_PROTO'])[0]);
    } elseif ((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ($_SERVER['SERVER_PORT'] ?? 80) == 443) {
        $scheme = 'https';
    } else {
        $scheme = 'http';
    }
    $host = $_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST']
        ?? $_SERVER['SERVER_NAME'] ?? '';
    $host = trim(explode(',', (string)$host)[0]);
    if ($host === '' || !preg_match('#^[a-z0-9.\-]+(:\d+)?$#i', $host)) {
        $host = 'localhost';
    }
    $script = $_SERVER['SCRIPT_NAME'] ?? '/index.php';
    $dir = rtrim(dirname($script), '/');
    $entry = $ENTRY_FILE === 'index.php' ? '/index.php'
           : ($ENTRY_FILE !== '' ? '/' . $ENTRY_FILE : '');
    return $scheme . '://' . $host . $dir . $entry;
}
function proxied($url) {
    return baseUrl() . '?u=' . urlencode($url);
}
function deny($code, $msg) {
    http_response_code($code);
    echo "<div style='font-family:sans-serif;padding:40px;text-align:center;color:#b91c1c'><h2>$msg</h2></div>";
    exit;
}
function isPrivateHost($host) {
    if ($host === '' || $host === 'localhost') return true;
    $ip = gethostbyname($host);
    if (filter_var($ip, FILTER_VALIDATE_IP) && !filter_var($ip,
        FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return true;
    }
    return false;
}
function absUrl($ref, $base) {
    if (preg_match('#^https?://#i', $ref)) return $ref;
    if (strpos($ref, '//') === 0) return 'https:' . $ref;
    $p = parse_url($base);
    $origin = ($p['scheme'] ?? 'https') . '://' . ($p['host'] ?? '');
    if (!empty($p['port'])) $origin .= ':' . $p['port'];
    if (isset($ref[0]) && $ref[0] === '/') return $origin . $ref;
    $dir = isset($p['path']) ? preg_replace('#[^/]*$#', '', $p['path']) : '/';
    if ($dir === '') $dir = '/';
    $merged = $origin . $dir . $ref;
    $parts = [];
    foreach (explode('/', (string)parse_url($merged, PHP_URL_PATH)) as $seg) {
        if ($seg === '..') array_pop($parts);
        elseif ($seg !== '.' && $seg !== '') $parts[] = $seg;
    }
    return $origin . '/' . implode('/', $parts);
}

/* ============ 国家检测（内部查询，仅返回国家名，永不返回 IP） ============ */
function flagEmoji($cc) {
    $cc = strtoupper((string)$cc);
    if (strlen($cc) !== 2) return '';
    return mb_chr(0x1F1E6 + ord($cc[0]) - 65) . mb_chr(0x1F1E6 + ord($cc[1]) - 65);
}
function nodeCountry() {
    global $COUNTRY_OVERRIDE;
    static $cached = null;
    if ($cached !== null) return $cached;

    $curHost = trim(explode(',', (string)($_SERVER['HTTP_X_FORWARDED_HOST']
        ?? $_SERVER['HTTP_HOST'] ?? ''))[0]);
    // 手动覆盖优先，不发起任何网络请求
    if (isset($COUNTRY_OVERRIDE[$curHost])) {
        $cached = $COUNTRY_OVERRIDE[$curHost];
        return $cached;
    }

    // 缓存 1 小时
    $cacheFile = sys_get_temp_dir() . '/fx_cc_' . md5(__FILE__ . $curHost) . '.json';
    if (is_file($cacheFile)) {
        $d = json_decode((string)@file_get_contents($cacheFile), true);
        if (is_array($d) && ($d['t'] ?? 0) > time() - 3600 && !empty($d['c'])) {
            $cached = $d['c'];
            return $cached;
        }
    }

    // ip-api 免费接口，中文返回，只取 country 和 countryCode 字段
    $country = '';
    $ctx = stream_context_create(['http' => ['timeout' => 4]]);
    $raw = @file_get_contents('http://ip-api.com/json/?lang=zh-CN&fields=status,country,countryCode',
        false, $ctx);
    if ($raw !== false) {
        $j = json_decode($raw, true);
        if (is_array($j) && ($j['status'] ?? '') === 'success') {
            $flag = flagEmoji($j['countryCode'] ?? '');
            $country = trim($flag . ' ' . ($j['country'] ?? ''));
        }
    }
    if ($country === '') $country = '';  // 查询失败时显示空，绝不回退显示 IP
    @file_put_contents($cacheFile, json_encode(['c' => $country, 't' => time()]), LOCK_EX);
    $cached = $country;
    return $cached;
}

/* ============ CSS 内容改写 ============ */
function rewriteCss($css, $cssUrl) {
    $dirUrl = preg_replace('#[^/]*$#', '', $cssUrl);
    return preg_replace_callback(
        '#url\(\s*([\'"]?)([^\'")]+)\1\s*\)#i',
        function ($m) use ($dirUrl) {
            $ref = trim($m[2]);
            if ($ref === '' || preg_match('~^(data:|about:|blob:|#)~i', $ref)) return $m[0];
            return 'url(' . $m[1] . proxied(absUrl($ref, $dirUrl)) . $m[1] . ')';
        }, $css);
}

/* ============ 运行时拦截脚本 ============ */
function runtimeShim() {
    $proxyBase = baseUrl();
    return <<<SHIM
<script>
(function(){
  try {
    var PB = "{$proxyBase}";
    var PBPATH = PB.replace(location.origin, '');
    function px(u){
      try{
        if(!u) return u;
        if(/^(data:|blob:|about:|javascript:|#)/i.test(u)) return u;
        if(String(u).indexOf(PB)===0) return u;
        var a=document.createElement('a'); a.href=u;
        if(a.origin===location.origin && a.pathname===PBPATH && a.search) return u;
        return PB+'?u='+encodeURIComponent(a.href);
      }catch(e){ return u; }
    }
    var of=window.fetch;
    if(of) window.fetch=function(input,init){
      try{
        if(typeof input==='string') input=px(input);
        else if(input && input.url) input=new Request(px(input.url),input);
      }catch(e){}
      return of.call(this,input,init);
    };
    var oo=XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open=function(m,u){
      try{ arguments[1]=px(u); }catch(e){}
      return oo.apply(this,arguments);
    };
    function hook(tag,attr){
      try{
        var d=Object.getOwnPropertyDescriptor(tag.prototype,attr);
        if(!d||!d.set) return;
        Object.defineProperty(tag.prototype,attr,{
          set:function(v){ d.set.call(this,px(v)); },
          get:function(){ return d.get.call(this); },
          configurable:true
        });
      }catch(e){}
    }
    [HTMLScriptElement,HTMLImageElement,HTMLLinkElement,
     HTMLIFrameElement,HTMLSourceElement,HTMLMediaElement].forEach(function(t){
      if(!t) return;
      ['src','href'].forEach(function(a){ hook(t,a); });
    });
  } catch(e) {}
})();
</script>
SHIM;
}

/* ============ HTML 改写 ============ */
function rewriteBody($body) {
    $t = $_GET['u'] ?? ($_GET['dl'] ?? '');
    $parts = parse_url($t);
    $origin = ($parts['scheme'] ?? 'https') . '://' . ($parts['host'] ?? 'github.com');
    if (!empty($parts['port'])) $origin .= ':' . $parts['port'];
    $pageDir = isset($parts['path']) ? preg_replace('#[^/]*$#', '', $parts['path']) : '/';
    if ($pageDir === '') $pageDir = '/';

    $body = preg_replace_callback(
        '#(href|src|action|poster|data-src)="(https?://[^"]+)"#i',
        function ($m) { return $m[1] . '="' . proxied($m[2]) . '"'; }, $body);
    $body = preg_replace_callback(
        '#(href|src|action|poster|data-src)="(//[^/"][^"]*)"#i',
        function ($m) { return $m[1] . '="' . proxied('https:' . $m[2]) . '"'; }, $body);
    $body = preg_replace_callback(
        '#(href|src|action|poster|data-src)="(/(?!/)[^"]*)"#i',
        function ($m) use ($origin) {
            return $m[1] . '="' . proxied($origin . $m[2]) . '"';
        }, $body);
    $body = preg_replace_callback(
        '~(href|src|action|poster|data-src)="(?!https?:|//|/|#|data:|javascript:|mailto:|tel:)([^"]+)"~i',
        function ($m) use ($origin, $pageDir) {
            return $m[1] . '="' . proxied(absUrl($m[2], $origin . $pageDir . 'x')) . '"';
        }, $body);
    $body = preg_replace_callback('#srcset="([^"]+)"#i', function ($m) use ($origin, $pageDir) {
        $out = [];
        foreach (explode(',', $m[1]) as $p) {
            $p = trim($p);
            if (preg_match('#^(\S+)(\s+\S+)?$#', $p, $mm)) {
                $ref = $mm[1];
                if (preg_match('~^(data:|blob:|#)~i', $ref)) { $out[] = $p; continue; }
                $abs = preg_match('#^https?://#i', $ref) ? $ref
                     : (strpos($ref, '//') === 0 ? 'https:' . $ref
                     : absUrl($ref, $origin . $pageDir . 'x'));
                $out[] = proxied($abs) . (isset($mm[2]) ? ' ' . $mm[2] : '');
            } else { $out[] = $p; }
        }
        return 'srcset="' . implode(', ', $out) . '"';
    }, $body);
    $body = preg_replace_callback('#<style[^>]*>(.*?)</style>#is',
        function ($m) use ($origin, $pageDir) {
            $dirUrl = $origin . $pageDir;
            $css = preg_replace_callback('#url\(\s*([\'"]?)([^\'")]+)\1\s*\)#i',
                function ($mm) use ($dirUrl) {
                    $ref = trim($mm[2]);
                    if ($ref === '' || preg_match('~^(data:|about:|blob:|#)~i', $ref)) return $mm[0];
                    return 'url(' . $mm[1] . proxied(absUrl($ref, $dirUrl)) . $mm[1] . ')';
                }, $m[1]);
            return '<style>' . $css . '</style>';
        }, $body);

    $shim = runtimeShim();
    if (stripos($body, '<head') !== false) {
        $body = preg_replace('#<head[^>]*>#i', '$0' . $shim, $body, 1);
    } else {
        $body = $shim . $body;
    }

    $tp = parse_url($t, PHP_URL_PATH) ?? '';
    $home = htmlspecialchars(baseUrl());
    $bar  = '<div style="position:fixed;left:12px;bottom:14px;z-index:2147483647;display:flex;gap:8px;'
          . 'font:600 13px -apple-system,sans-serif">'
          . '<a href="' . $home . '" style="background:#21262d;color:#c9d1d9;padding:10px 16px;'
          . 'border-radius:8px;text-decoration:none;border:1px solid #30363d">返回中控台</a>';
    if (strpos($tp, '/blob/') !== false) {
        $rawUrl = 'https://raw.githubusercontent.com' . str_replace('/blob/', '/', $tp);
        $bar   .= '<a href="' . htmlspecialchars(baseUrl() . '?dl=' . urlencode($rawUrl))
               . '" style="background:#1f6feb;color:#fff;padding:10px 16px;border-radius:8px;'
               . 'text-decoration:none">下载此文件</a>';
    }
    $bar .= '</div>';
    if (stripos($body, '</body>') !== false) {
        $body = str_ireplace('</body>', $bar . '</body>', $body);
    } else {
        $body .= $bar;
    }
    return $body;
}

/* ==================== 国家标签（登录页与中控台共用） ==================== */
$COUNTRY = nodeCountry();
$countryLine = $COUNTRY !== '' ? $COUNTRY : '';

/* ==================== 登录墙（管理员 + 游客） ==================== */
if (empty($_SESSION['fx_role'])) {
    $err = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $act = $_POST['action'] ?? '';
        if ($act === 'guest') {
            session_regenerate_id(true);
            $_SESSION['fx_role'] = 'guest'; $_SESSION['ghc'] = [];
            header('Location: ' . baseUrl()); exit;
        } elseif ($act === 'admin') {
            if (hash_equals($ADMIN_USER, (string)($_POST['user'] ?? ''))
                && hash_equals($ADMIN_PASS, (string)($_POST['pass'] ?? ''))) {
                session_regenerate_id(true);
                $_SESSION['fx_role'] = 'admin'; $_SESSION['ghc'] = [];
                header('Location: ' . baseUrl()); exit;
            }
            usleep(500000); $err = '账号或密码错误';
        }
    }
    ?><!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · <?php echo $SITE_NAME; ?></title>
<style>
*{box-sizing:border-box}
body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;
min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#0d1117;color:#e6e6e6;padding:20px}
.card{background:#161b22;border:1px solid #30363d;border-radius:14px;
padding:40px 36px;max-width:380px;width:100%;box-shadow:0 16px 48px rgba(0,0,0,.45)}
.brand{font-size:15px;font-weight:700;letter-spacing:2px;color:#58a6ff;text-align:center;margin-bottom:6px}
.country{font-size:12px;color:#8b949e;text-align:center;margin-bottom:26px}
h1{font-size:18px;margin:0 0 24px;text-align:center;font-weight:600}
input{width:100%;padding:12px 14px;background:#0d1117;border:1px solid #30363d;
border-radius:10px;color:#e6e6e6;font-size:14px;outline:none;margin-bottom:14px}
input:focus{border-color:#58a6ff}
button{width:100%;padding:12px;color:#fff;border:none;border-radius:10px;
font-size:14px;font-weight:600;cursor:pointer;margin-bottom:10px}
.b1{background:#238636}.b1:hover{background:#2ea043}
.b2{background:#21262d;border:1px solid #30363d;color:#c9d1d9}.b2:hover{background:#30363d}
.err{color:#f85149;font-size:12px;text-align:center;margin-bottom:14px;
background:rgba(248,81,73,.08);padding:8px;border-radius:8px}
.tip{margin-top:16px;color:#8b949e;font-size:11px;text-align:center;line-height:1.8}
</style></head><body>
<div class="card">
<div class="brand"><?php echo $SITE_NAME; ?></div>
<?php if($countryLine !== ''): ?>
<div class="country"><?php echo htmlspecialchars($countryLine); ?></div>
<?php endif; ?>
<h1>登录</h1>
<?php if($err) echo '<div class="err">'.htmlspecialchars($err).'</div>'; ?>
<form method="POST" autocomplete="off">
<input name="user" placeholder="管理员账号（游客可留空）">
<input name="pass" type="password" placeholder="管理员密码（游客可留空）">
<button class="b1" name="action" value="admin" type="submit">管理员登录 · 无限制</button>
<button class="b2" name="action" value="guest" type="submit">游客访问 · 全站代理</button>
</form>
<p class="tip"><?php echo $SITE_URL; ?> · 仅供学习使用</p>
</div></body></html><?php
    exit;
}
$isAdmin = ($_SESSION['fx_role'] === 'admin');

/* ==================== 退出登录 ==================== */
if (isset($_GET['logout'])) {
    $_SESSION = []; session_destroy();
    header('Location: ' . baseUrl()); exit;
}

/* ==================== 中控台提交 ==================== */
if (isset($_GET['url']) && trim($_GET['url']) !== ''
    && !isset($_GET['u']) && !isset($_GET['dl'])) {
    $in = trim($_GET['url']);
    if (!preg_match('#^https?://#i', $in)) $in = 'https://' . $in;
    $h = strtolower((string)parse_url($in, PHP_URL_HOST));
    if ($h === '' || isPrivateHost($h)) deny(403, '403 · 目标地址不可用');
    $p = parse_url($in, PHP_URL_PATH) ?? '/';
    $isFile = preg_match('#/releases/download/#', $p) || preg_match($FILE_HINT, $p);
    if (($_GET['do'] ?? 'browse') === 'download' || $isFile) {
        if ($h === 'github.com' && preg_match('#^/([^/]+)/([^/]+)/?$#', $p) && !$isFile) {
            $in = 'https://github.com' . rtrim($p, '/') . '/archive/refs/heads/main.zip';
        }
        header('Location: ' . baseUrl() . '?dl=' . urlencode($in)); exit;
    }
    header('Location: ' . proxied($in)); exit;
}

/* ==================== 中控台页面 ==================== */
if (!isset($_GET['u']) && !isset($_GET['dl'])) {
    ?><!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title><?php echo $SITE_NAME; ?></title>
<style>
*{box-sizing:border-box}
body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;
min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#0d1117;color:#e6e6e6;padding:20px}
.card{background:#161b22;border:1px solid #30363d;border-radius:14px;
padding:36px;max-width:540px;width:100%;box-shadow:0 16px 48px rgba(0,0,0,.45)}
.brand{font-size:13px;font-weight:700;letter-spacing:2px;color:#58a6ff;margin-bottom:6px}
.country{font-size:12px;color:#8b949e;margin-bottom:20px}
h1{font-size:20px;margin:0 0 6px;font-weight:600}
.role{font-size:12px;color:#8b949e;margin-bottom:24px}
.role b{color:#3fb950;font-weight:600}
input{width:100%;padding:12px 14px;background:#0d1117;border:1px solid #30363d;
border-radius:10px;color:#e6e6e6;font-size:14px;outline:none}
input:focus{border-color:#58a6ff}
.row{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}
button{padding:12px 16px;color:#fff;border:none;border-radius:10px;font-size:14px;
font-weight:600;cursor:pointer;flex:1;min-width:150px}
.b1{background:#238636}.b1:hover{background:#2ea043}
.b2{background:#1f6feb}.b2:hover{background:#388bfd}
.tip{margin-top:20px;padding-top:16px;border-top:1px solid #21262d;
color:#8b949e;font-size:11px;line-height:1.9}
.tip code{background:#0d1117;padding:1px 6px;border-radius:4px;color:#79c0ff}
.logout{float:right;color:#8b949e;font-size:12px;text-decoration:none}
.logout:hover{color:#f85149}
.footer{margin-top:20px;color:#484f58;font-size:11px;text-align:center;line-height:1.8}
.footer a{color:#58a6ff;text-decoration:none}
</style></head><body>
<div class="card">
<div class="brand"><?php echo $SITE_NAME; ?></div>
<?php if($countryLine !== ''): ?>
<div class="country"><?php echo htmlspecialchars($countryLine); ?></div>
<?php endif; ?>
<a class="logout" href="?logout=1">退出登录</a>
<h1>加速控制台</h1>
<p class="role">当前身份：<b><?php echo $isAdmin ? '管理员 · 无限制' : '游客 · 全站代理'; ?></b></p>
<form method="GET" action="">
<input name="url" required placeholder="粘贴任意网站 / 仓库 / 文件链接">
<div class="row">
<button class="b1" name="do" value="browse" type="submit">加速访问</button>
<button class="b2" name="do" value="download" type="submit">加速下载</button>
</div></form>
<p class="tip">
· 任意网站：加速访问即代理浏览，CSS/JS/图片/字体/接口请求全部自动跟随<br>
· 仓库链接 <code>github.com/user/repo</code>：加速下载得到整仓 ZIP<br>
· GitHub 文件页左下角有「下载此文件」按钮
</p>
<div class="footer">
<?php echo $SITE_URL; ?> · 联系：<a href="mailto:<?php echo $CONTACT; ?>"><?php echo $CONTACT; ?></a><br>
仅供学习使用 · 本平台不承担任何责任
</div>
</div></body></html><?php
    exit;
}

/* ==================== 代理目标 ==================== */
if (isset($_GET['dl'])) {
    $target = trim($_GET['dl']); $forceDl = true;
} else {
    $target = trim($_GET['u']);  $forceDl = false;
}
if (!preg_match('#^https?://#i', $target)) deny(400, '400 · 非法链接');
$host = strtolower((string)parse_url($target, PHP_URL_HOST));
if ($host === '' || isPrivateHost($host)) deny(403, '403 · 目标地址不可用');

$path = parse_url($target, PHP_URL_PATH) ?? '/';
$fname = basename($path);
if ($fname === '') $fname = 'download';

/* ==================== 反代执行 ==================== */
$ch = curl_init($target);
$sentHeaders = false; $respHeaders = []; $size = 0;
$isText = null; $textBuf = ''; $cssBuf = ''; $cssUrl = '';

$reqHeaders = [];
foreach (['Accept', 'Accept-Language'] as $hd) {
    $k = 'HTTP_' . str_replace('-', '_', strtoupper($hd));
    if (!empty($_SERVER[$k])) $reqHeaders[] = $hd . ': ' . $_SERVER[$k];
}
if (!empty($_SESSION['ghc'])) {
    $pairs = [];
    foreach ($_SESSION['ghc'] as $n => $v) $pairs[] = $n . '=' . $v;
    $reqHeaders[] = 'Cookie: ' . implode('; ', $pairs);
}
$postData = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $postData = file_get_contents('php://input');
    $reqHeaders[] = 'Content-Type: ' . ($_SERVER['CONTENT_TYPE'] ?? 'application/x-www-form-urlencoded');
}

$c_fname   = $fname;
$c_forceDl = $forceDl;

curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_MAXREDIRS      => 5,
    CURLOPT_SSL_VERIFYPEER => false,
    CURLOPT_ENCODING       => '',
    CURLOPT_TIMEOUT        => 120,
    CURLOPT_USERAGENT      => $_SERVER['HTTP_USER_AGENT'] ?? 'Mozilla/5.0',
    CURLOPT_HTTPHEADER     => $reqHeaders,

    CURLOPT_HEADERFUNCTION => function ($ch, $line)
        use (&$respHeaders, &$sentHeaders) {
        $t = trim($line);
        if ($t === '') return strlen($line);
        if (preg_match('/^Set-Cookie:\s*([^=]+)=([^;]*)/i', $t, $m)) {
            $_SESSION['ghc'][trim($m[1])] = $m[2];
        }
        if (preg_match('/^(Content-Security-Policy|X-Frame-Options|Cross-Origin-Opener-Policy'
            . '|Cross-Origin-Embedder-Policy|Cross-Origin-Resource-Policy)[:;]/i', $t)) {
            return strlen($line);
        }
        if (!$sentHeaders) $respHeaders[] = $t;
        return strlen($line);
    },

    CURLOPT_WRITEFUNCTION => function ($ch, $chunk)
        use (&$sentHeaders, &$respHeaders, &$size, &$isText,
             &$textBuf, &$cssBuf, &$cssUrl, $c_fname, $c_forceDl) {
        $code  = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $ctype = curl_getinfo($ch, CURLINFO_CONTENT_TYPE) ?? '';
        $effUrl = curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
        if ($isText === null) {
            if ($c_forceDl) $isText = false;
            elseif (preg_match('#text/html|application/xhtml#i', $ctype)) $isText = 'html';
            elseif (preg_match('#text/css#i', $ctype))                    $isText = 'css';
            else                                                          $isText = false;
        }
        $size += strlen($chunk);

        if ($isText === 'html') { $textBuf .= $chunk; return strlen($chunk); }
        if ($isText === 'css')  { $cssBuf .= $chunk; if ($cssUrl === '') $cssUrl = $effUrl; return strlen($chunk); }

        if (!$sentHeaders) {
            http_response_code($code);
            header('Content-Type: ' . ($ctype !== '' ? $ctype : 'application/octet-stream'));
            if ($c_forceDl || preg_match($GLOBALS['FILE_HINT'],
                    (string)parse_url($effUrl, PHP_URL_PATH))) {
                header('Content-Disposition: attachment; filename="' . $c_fname . '"');
            } else {
                header('Content-Disposition: inline');
            }
            foreach ($respHeaders as $h) {
                if (preg_match('/^Content-Length:/i', $h)) header($h);
            }
            $sentHeaders = true;
        }
        echo $chunk;
        if (ob_get_level()) ob_flush();
        flush();
        return strlen($chunk);
    },
]);
if ($postData !== null) {
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $postData);
}
curl_exec($ch);

if ($isText === 'css' && $cssBuf !== '') {
    header('Content-Type: text/css; charset=utf-8');
    echo rewriteCss($cssBuf, $cssUrl);
    exit;
}
if ($isText === 'html' && $textBuf !== '') {
    header('Content-Type: text/html; charset=utf-8');
    echo rewriteBody($textBuf);
    exit;
}
if (!$sentHeaders) {
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE) ?: 0;
    deny(502, '502 · 上游无响应 · HTTP ' . $code . ' · ' . htmlspecialchars($target));
}

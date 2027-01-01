<?php
// Portal Jacques · Içara. API em arquivos, sem banco de dados.
// Os dados ficam FORA do public_html, para nenhuma publicação do site apagar o que foi cadastrado.
declare(strict_types=1);
date_default_timezone_set('America/Sao_Paulo');
ini_set('display_errors', '0');
header('X-Robots-Tag: noindex, nofollow, noarchive');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: same-origin');

const TAM_MAX = 104857600; // 100 MB por arquivo
const PARTE_MAX = 2097152;
const EXTENSOES = ['pdf','doc','docx','odt','rtf','txt','xls','xlsx','ods','csv','ppt','pptx','odp','jpg','jpeg','png','webp','zip','mp4','mp3'];
// Vale só enquanto as senhas não foram definidas
const CODIGO = '$2y$12$vQPSRuH2Tm.f5vlrBCBjK.SvrYdytnINum1jPEAAo5gDZoNl.7Dk2';

$GLOBALS['dentro'] = false;
$DADOS = dirname((string)($_SERVER['DOCUMENT_ROOT'] ?? __DIR__)) . '/dados-portal-icara';
if (!@is_dir($DADOS)) @mkdir($DADOS, 0700, true);
if (!@is_dir($DADOS) || !@is_writable($DADOS)) {
  $DADOS = __DIR__ . '/dados'; $GLOBALS['dentro'] = true;
  if (!is_dir($DADOS)) @mkdir($DADOS, 0700, true);
  @file_put_contents("$DADOS/.htaccess", "Require all denied\n");
}
foreach (['arquivos', 'tmp', 'sessoes', 'tentativas', 'copias'] as $p) if (!is_dir("$DADOS/$p")) @mkdir("$DADOS/$p", 0700, true);
$BASE = "$DADOS/portal.php"; $SENHAS = "$DADOS/senhas.php";
const TRAVA = "<?php http_response_code(404); exit; ?>\n"; // se algum dia ficar acessível, não mostra nada

function saida(array $d, int $c = 200): never { http_response_code($c); header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store'); echo json_encode($d, JSON_UNESCAPED_UNICODE); exit; }
function erro(string $m, int $c = 400): never { saida(['erro' => $m], $c); }
function decifra(string $t): ?array { if (!str_starts_with($t, TRAVA)) return null; $j = json_decode(substr($t, strlen(TRAVA)), true); return is_array($j) ? $j : null; }
function grava(string $arq, array $d): void {
  $tmp = $arq . '.' . bin2hex(random_bytes(4));
  if (@file_put_contents($tmp, TRAVA . json_encode($d, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)) === false || !@rename($tmp, $arq)) { @unlink($tmp); erro('O servidor não conseguiu gravar. Tente de novo.', 500); }
}
function novoId(): string { return bin2hex(random_bytes(8)); }
function idOk($v): bool { return is_string($v) && preg_match('/^[a-z0-9]{3,32}$/', $v) === 1; }
function texto($v, int $max): string { return is_string($v) ? mb_substr(trim($v), 0, $max) : ''; }
function dia($v): string { return is_string($v) && preg_match('/^(\d{4})-(\d\d)-(\d\d)$/', $v, $m) && checkdate((int)$m[2], (int)$m[3], (int)$m[1]) ? $v : ''; }

function ler(): array {
  global $BASE;
  if (!is_file($BASE)) return require __DIR__ . '/inicial.php';
  $d = decifra((string)file_get_contents($BASE));
  if ($d === null) erro('Os dados do portal não puderam ser lidos. Nada foi alterado.', 500);
  return $d;
}
function alterar(callable $fn): array {
  global $DADOS, $BASE;
  $h = fopen("$DADOS/trava.lock", 'c'); if (!$h || !flock($h, LOCK_EX)) erro('O servidor está ocupado. Tente de novo.', 503);
  $d = ler(); $fn($d);
  // uma cópia por dia, guardadas as 30 últimas
  $copia = "$DADOS/copias/" . date('Y-m-d') . '.php';
  if (is_file($BASE) && !is_file($copia)) { copy($BASE, $copia); $l = glob("$DADOS/copias/*.php") ?: []; sort($l); foreach (array_slice($l, 0, -30) as $v) @unlink($v); }
  grava($BASE, $d); flock($h, LOCK_UN); fclose($h);
  return $d;
}
function senhas(): ?array { global $SENHAS; return is_file($SENHAS) ? decifra((string)file_get_contents($SENHAS)) : null; }

// limite de tentativas por endereço: 8 erros em 15 minutos
function arqTent(): string { global $DADOS; return "$DADOS/tentativas/" . hash('sha256', (string)($_SERVER['REMOTE_ADDR'] ?? '')); }
function confereLimite(): void { $f = arqTent(); $l = is_file($f) ? array_filter(explode(',', (string)file_get_contents($f)), fn($t) => (int)$t > time() - 900) : []; if (count($l) >= 8) erro('Muitas tentativas. Espere 15 minutos e tente de novo.', 429); }
function marcaErro(): void { $f = arqTent(); $l = is_file($f) ? array_filter(explode(',', (string)file_get_contents($f)), fn($t) => (int)$t > time() - 900) : []; $l[] = time(); @file_put_contents($f, implode(',', $l), LOCK_EX); }

ini_set('session.gc_maxlifetime', '2592000'); ini_set('session.use_strict_mode', '1');
session_save_path("$DADOS/sessoes"); session_name('portal_icara');
$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
session_set_cookie_params(['lifetime' => 2592000, 'path' => rtrim(dirname((string)$_SERVER['SCRIPT_NAME']), '/') . '/', 'httponly' => true, 'samesite' => 'Lax', 'secure' => $https]);
session_start();

function perfil(): string { $s = senhas(); return $s && ($_SESSION['v'] ?? '') === $s['v'] ? (string)($_SESSION['perfil'] ?? '') : ''; }
function exigir(string $p = ''): string { $a = perfil(); if ($a === '') erro('Entre de novo com a senha.', 401); if ($p !== '' && $a !== $p) erro('Só o administrador pode fazer isso.', 403); return $a; }
function entrar(string $p, string $v): void { session_regenerate_id(true); $_SESSION = ['perfil' => $p, 'v' => $v, 'token' => bin2hex(random_bytes(16))]; }
function estado(?array $d = null, array $mais = []): never {
  $p = perfil();
  if ($p === '') saida(['perfil' => '', 'configurado' => senhas() !== null]);
  $d ??= ler();
  if ($p !== 'adm') foreach ($d['atividades'] as &$a) $a['obs'] = array_values(array_filter($a['obs'], fn($o) => empty($o['priv'])));
  unset($a);
  saida(['perfil' => $p, 'configurado' => true, 'token' => $_SESSION['token'], 'atividades' => $d['atividades'], 'grupos' => $d['grupos'], 'risco' => $p === 'adm' && $GLOBALS['dentro']] + $mais);
}
function &acha(array &$l, $id) { foreach ($l as $k => $_) if ($l[$k]['id'] === $id) return $l[$k]; erro('Esse item não existe mais. Atualize a página.', 404); }

$acao = (string)($_GET['acao'] ?? '');
$post = $_SERVER['REQUEST_METHOD'] === 'POST';

if ($acao === 'estado') estado();

if ($acao === 'arquivo') {
  exigir(); $id = $_GET['id'] ?? ''; if (!idOk($id)) erro('Arquivo não encontrado.', 404);
  foreach (ler()['grupos'] as $g) foreach ($g['arquivos'] as $f) if ($f['id'] === $id) {
    $c = "$DADOS/arquivos/$id"; if (!is_file($c)) erro('Arquivo não encontrado.', 404);
    session_write_close(); while (ob_get_level()) ob_end_clean(); @set_time_limit(0);
    header('Content-Type: application/octet-stream'); header('Cache-Control: private, no-store'); header('Content-Length: ' . filesize($c));
    header("Content-Disposition: attachment; filename*=UTF-8''" . rawurlencode($f['nome'])); readfile($c); exit;
  }
  erro('Arquivo não encontrado.', 404);
}

if (!$post) erro('Ação inválida.', 405);
if (($_SERVER['HTTP_X_PORTAL'] ?? '') === '') erro('Pedido inválido.', 403);
$in = $acao === 'parte' ? [] : json_decode((string)file_get_contents('php://input'), true); if (!is_array($in)) $in = [];

if ($acao === 'entrar') {
  confereLimite(); $s = senhas(); if (!$s) erro('As senhas ainda não foram definidas.', 409);
  $x = is_string($in['senha'] ?? null) ? $in['senha'] : '';
  foreach (['adm', 'mun'] as $p) if (password_verify($x, $s[$p])) { entrar($p, $s['v']); @unlink(arqTent()); estado(); }
  marcaErro(); usleep(600000); erro('Senha incorreta.', 403);
}
if ($acao === 'configurar') {
  $s = senhas();
  if ($s) { exigir('adm'); if (!hash_equals($_SESSION['token'], (string)$_SERVER['HTTP_X_PORTAL'])) erro('Atualize a página e tente de novo.', 403); }
  else { confereLimite(); if (!password_verify(strtoupper(texto($in['codigo'] ?? '', 60)), CODIGO)) { marcaErro(); usleep(600000); erro('Código de instalação incorreto.', 403); } }
  $a = is_string($in['adm'] ?? null) ? $in['adm'] : ''; $m = is_string($in['mun'] ?? null) ? $in['mun'] : '';
  if (mb_strlen($a) < 8 || mb_strlen($m) < 8) erro('Cada senha precisa ter pelo menos 8 caracteres.');
  if (strlen($a) > 72 || strlen($m) > 72) erro('Use senhas mais curtas.');
  if ($a === $m) erro('As duas senhas precisam ser diferentes.');
  $v = novoId(); grava($SENHAS, ['adm' => password_hash($a, PASSWORD_DEFAULT), 'mun' => password_hash($m, PASSWORD_DEFAULT), 'v' => $v]);
  entrar('adm', $v); estado();
}
if ($acao === 'sair') { $_SESSION = []; session_destroy(); saida(['perfil' => '', 'configurado' => true]); }

// daqui para baixo, só o administrador
exigir('adm');
if (!hash_equals($_SESSION['token'], (string)$_SERVER['HTTP_X_PORTAL'])) erro('Atualize a página e tente de novo.', 403);

switch ($acao) {
  case 'atividade':
    $t = texto($in['titulo'] ?? '', 200); if ($t === '') erro('Escreva o título da atividade.');
    $mes = (int)($in['mes'] ?? -1); $sit = (int)($in['sit'] ?? 0); $cat = $in['cat'] ?? '';
    if ($mes < 0 || $mes > 12 || $sit < 0 || $sit > 2 || !in_array($cat, ['p', 'c', 'i'], true)) erro('Dados da atividade inválidos.');
    $data = dia($in['data'] ?? ''); if ($data !== '' && (int)substr($data, 5, 2) !== $mes) $data = '';
    $n = ['titulo' => $t, 'texto' => texto($in['texto'] ?? '', 3000), 'cat' => $cat, 'mes' => $mes, 'sit' => $sit, 'data' => $data]; $id = $in['id'] ?? null;
    $d = alterar(function (&$d) use ($n, &$id) {
      if ($id !== null) { $a = &acha($d['atividades'], $id); $a = array_merge($a, $n); }
      else { $id = novoId(); $d['atividades'][] = ['id' => $id, 'ref' => 'novo', 'obs' => []] + $n; }
    });
    estado($d, ['id' => $id]);
  case 'atividade-excluir':
    estado(alterar(function (&$d) use ($in) { acha($d['atividades'], $in['id'] ?? ''); $d['atividades'] = array_values(array_filter($d['atividades'], fn($a) => $a['id'] !== $in['id'])); }));
  case 'mover':
    $mes = (int)($in['mes'] ?? -1); if ($mes < 0 || $mes > 12) erro('Mês inválido.');
    estado(alterar(function (&$d) use ($in, $mes) {
      $x = acha($d['atividades'], $in['id'] ?? ''); if (($in['antes'] ?? null) === $x['id']) return;
      if ($x['mes'] !== $mes) $x['data'] = ''; $x['mes'] = $mes;
      $l = array_values(array_filter($d['atividades'], fn($a) => $a['id'] !== $x['id'])); $pos = count($l);
      foreach ($l as $k => $a) if ($a['id'] === ($in['antes'] ?? null)) { $pos = $k; break; }
      array_splice($l, $pos, 0, [$x]); $d['atividades'] = $l;
    }));
  case 'obs':
    $t = texto($in['texto'] ?? '', 1000); $tp = $in['t'] ?? ''; if ($t === '') erro('Escreva a observação.'); if (!in_array($tp, ['a', 'u', 'n'], true)) erro('Tipo inválido.');
    estado(alterar(function (&$d) use ($in, $t, $tp) { $a = &acha($d['atividades'], $in['atividade'] ?? ''); $a['obs'][] = ['id' => novoId(), 't' => $tp, 'texto' => $t, 'prazo' => dia($in['prazo'] ?? ''), 'priv' => !empty($in['priv']), 'ok' => false, 'em' => date('Y-m-d')]; }));
  case 'obs-resolver':
    estado(alterar(function (&$d) use ($in) { $a = &acha($d['atividades'], $in['atividade'] ?? ''); $o = &acha($a['obs'], $in['id'] ?? ''); $o['ok'] = true; }));
  case 'obs-excluir':
    estado(alterar(function (&$d) use ($in) { $a = &acha($d['atividades'], $in['atividade'] ?? ''); $a['obs'] = array_values(array_filter($a['obs'], fn($o) => $o['id'] !== ($in['id'] ?? ''))); }));
  case 'grupo':
    $t = texto($in['nome'] ?? '', 120); if ($t === '') erro('Escreva o título.');
    estado(alterar(function (&$d) use ($in, $t) { if (isset($in['id'])) { $g = &acha($d['grupos'], $in['id']); $g['nome'] = $t; } else array_unshift($d['grupos'], ['id' => novoId(), 'nome' => $t, 'arquivos' => []]); }));
  case 'grupo-excluir':
    estado(alterar(function (&$d) use ($in) { $g = acha($d['grupos'], $in['id'] ?? ''); if ($g['arquivos']) erro('Exclua os arquivos antes de excluir o título.'); $d['grupos'] = array_values(array_filter($d['grupos'], fn($x) => $x['id'] !== $g['id'])); }));
  case 'parte':
    $up = $_GET['up'] ?? ''; $pos = (int)($_GET['pos'] ?? -1); if (!is_string($up) || !preg_match('/^[a-f0-9]{32}$/', $up) || $pos < 0) erro('Envio inválido.');
    if ($pos === 0) foreach (glob("$DADOS/tmp/*") ?: [] as $v) if (filemtime($v) < time() - 86400) @unlink($v);
    $c = "$DADOS/tmp/$up"; $b = (string)file_get_contents('php://input', false, null, 0, PARTE_MAX + 1);
    if (strlen($b) > PARTE_MAX || $pos + strlen($b) > TAM_MAX) erro('O arquivo passa de 100 MB.', 413);
    $h = fopen($c, 'c'); if (!$h || fstat($h)['size'] < $pos) erro('O envio foi interrompido. Tente de novo.', 409);
    ftruncate($h, $pos); fseek($h, $pos); if (fwrite($h, $b) !== strlen($b)) erro('O servidor está sem espaço para o arquivo.', 507); fclose($h); saida(['ok' => true]);
  case 'arquivo-concluir':
    $up = $in['up'] ?? ''; if (!is_string($up) || !preg_match('/^[a-f0-9]{32}$/', $up) || !is_file("$DADOS/tmp/$up")) erro('O envio não chegou inteiro. Tente de novo.');
    $c = "$DADOS/tmp/$up"; $nome = trim((string)preg_replace('/[\x00-\x1f\x7f\/\\\\:*?"<>|]+/u', ' ', texto($in['nome'] ?? '', 180)), " .\t");
    $ext = strtolower(pathinfo($nome, PATHINFO_EXTENSION));
    if (!in_array($ext, EXTENSOES, true)) { @unlink($c); erro('Esse formato não é aceito. Use PDF, Word, Excel, PowerPoint, imagem ou ZIP.'); }
    if (filesize($c) !== (int)($in['tam'] ?? -1)) { @unlink($c); erro('O envio não chegou inteiro. Tente de novo.'); }
    $id = novoId();
    estado(alterar(function (&$d) use ($in, $c, $nome, $id, $DADOS) { $g = &acha($d['grupos'], $in['grupo'] ?? ''); $tam = filesize($c); if (!rename($c, "$DADOS/arquivos/$id")) erro('O servidor não conseguiu guardar o arquivo.', 500); $g['arquivos'][] = ['id' => $id, 'nome' => $nome, 'tam' => $tam, 'em' => date('Y-m-d')]; }));
  case 'arquivo-excluir':
    $id = $in['id'] ?? ''; if (!idOk($id)) erro('Arquivo não encontrado.', 404);
    $d = alterar(function (&$d) use ($id) { foreach ($d['grupos'] as &$g) $g['arquivos'] = array_values(array_filter($g['arquivos'], fn($f) => $f['id'] !== $id)); });
    @unlink("$DADOS/arquivos/$id"); estado($d);
}
erro('Ação inválida.', 404);

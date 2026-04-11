<?php
// ═══════════════════════════════════════════════════════
//  PANDAOTP — TOTP ENGINE
// ═══════════════════════════════════════════════════════

function base32Decode(string $secret): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper(trim($secret));
    $n = 0; $j = 0; $binary = '';
    for ($i = 0, $l = strlen($b32); $i < $l; $i++) {
        $pos = strpos($alphabet, $b32[$i]);
        if ($pos === false) continue;
        $n = ($n << 5) | $pos;
        $j += 5;
        if ($j >= 8) { $j -= 8; $binary .= chr(($n >> $j) & 0xFF); }
    }
    return $binary;
}

function generateOTP(string $secret, ?int $timeSlice = null, int $digits = 6, string $algo = 'sha1'): string {
    if ($timeSlice === null) $timeSlice = (int)floor(time() / 30);
    $key = base32Decode($secret);
    $msg = pack('N*', 0) . pack('N*', $timeSlice);
    $hash = hash_hmac($algo, $msg, $key, true);
    $offset = ord($hash[-1]) & 0x0F;
    $code = (
        ((ord($hash[$offset])     & 0x7F) << 24) |
        ((ord($hash[$offset + 1]) & 0xFF) << 16) |
        ((ord($hash[$offset + 2]) & 0xFF) <<  8) |
         (ord($hash[$offset + 3]) & 0xFF)
    ) % (10 ** $digits);
    return str_pad((string)$code, $digits, '0', STR_PAD_LEFT);
}

function validateBase32(string $s): bool {
    return (bool)preg_match('/^[A-Z2-7+=\/]+$/i', strtoupper(trim(str_replace(' ', '', $s))));
}

// ── REQUEST ──────────────────────────────────────────────
$secret = isset($_POST['secret']) ? trim($_POST['secret']) : '';
$digits = isset($_POST['digits']) ? (int)$_POST['digits'] : 6;
$digits = in_array($digits, [6, 7, 8]) ? $digits : 6;
$algo   = isset($_POST['algo']) && in_array($_POST['algo'], ['sha1','sha256','sha512']) ? $_POST['algo'] : 'sha1';
$period = isset($_POST['period']) ? (int)$_POST['period'] : 30;
$period = in_array($period, [30, 60, 90]) ? $period : 30;
$otp    = ''; $error = '';

$timeSlice = (int)floor(time() / $period);
$timeLeft  = $period - (time() % $period);

if ($secret) {
    $cleanSecret = strtoupper(str_replace(' ', '', $secret));
    if (validateBase32($cleanSecret)) {
        $otp = generateOTP($cleanSecret, $timeSlice, $digits, $algo);
    } else {
        $error = 'INVALID BASE32 — Use characters A-Z and 2-7 only.';
    }
}

// AJAX endpoint
if (isset($_POST['ajax'])) {
    header('Content-Type: application/json');
    echo json_encode([
        'otp'      => $otp,
        'error'    => $error,
        'timeLeft' => $timeLeft,
        'period'   => $period,
    ]);
    exit;
}

$maskedSecret = $secret
    ? strtoupper(substr($secret,0,4)) . str_repeat('●', max(0,strlen($secret)-8)) . strtoupper(substr($secret,-4))
    : '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>PandaOTP ∙ Secure TOTP</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&display=swap" rel="stylesheet">
<style>
/* ════════════════════════════════════════
   TOKENS
════════════════════════════════════════ */
:root {
  --bg:       #050508;
  --panel:    #0c0c14;
  --surface:  #11111e;
  --border:   rgba(0,255,200,0.12);
  --glow:     #00ffc8;
  --glow2:    #00b4ff;
  --amber:    #ffb300;
  --red:      #ff3d57;
  --green:    #00ffc8;
  --orange:   #ff8c00;
  --white:    #e8f0ff;
  --muted:    rgba(232,240,255,0.38);
  --font-hud: 'Orbitron', sans-serif;
  --font-mono:'Share Tech Mono', monospace;
  --r:        14px;
}

/* ════════════════════════════════════════
   BASE
════════════════════════════════════════ */
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body {
  background: var(--bg);
  color: var(--white);
  font-family: var(--font-mono);
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  overflow-x: hidden;
  cursor: crosshair;
}

/* ════════════════════════════════════════
   GRID + SCANLINES BACKGROUND
════════════════════════════════════════ */
.bg {
  position: fixed; inset: 0; z-index: 0; pointer-events: none;
  overflow: hidden;
}
/* perspective grid */
.bg-grid {
  position: absolute; inset: 0;
  background-image:
    linear-gradient(rgba(0,255,200,0.04) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,255,200,0.04) 1px, transparent 1px);
  background-size: 48px 48px;
  mask-image: radial-gradient(ellipse 80% 60% at 50% 50%, black 40%, transparent 100%);
}
/* scanlines */
.bg-scan {
  position: absolute; inset: 0;
  background: repeating-linear-gradient(
    0deg, transparent, transparent 3px,
    rgba(0,0,0,0.07) 3px, rgba(0,0,0,0.07) 4px
  );
}
/* orbs */
.bg-orb {
  position: absolute; border-radius: 50%;
  filter: blur(110px); mix-blend-mode: screen;
}
.orb1{width:700px;height:700px;background:radial-gradient(circle,rgba(0,255,200,0.15),transparent 70%);top:-200px;left:-200px;animation:slow1 20s ease-in-out infinite alternate}
.orb2{width:600px;height:600px;background:radial-gradient(circle,rgba(0,180,255,0.12),transparent 70%);bottom:-200px;right:-200px;animation:slow2 25s ease-in-out infinite alternate}
.orb3{width:400px;height:400px;background:radial-gradient(circle,rgba(255,179,0,0.08),transparent 70%);top:50%;left:50%;transform:translate(-50%,-50%);animation:slow3 18s ease-in-out infinite alternate}
@keyframes slow1{to{transform:translate(60px,80px)}}
@keyframes slow2{to{transform:translate(-80px,-60px)}}
@keyframes slow3{to{transform:translate(-50%,-50%) scale(1.3)}}

/* corner brackets decoration */
.corner {
  position: fixed; width: 40px; height: 40px; z-index: 2; pointer-events: none;
}
.corner-tl{top:16px;left:16px;border-top:2px solid var(--glow);border-left:2px solid var(--glow)}
.corner-tr{top:16px;right:16px;border-top:2px solid var(--glow);border-right:2px solid var(--glow)}
.corner-bl{bottom:16px;left:16px;border-bottom:2px solid var(--glow);border-left:2px solid var(--glow)}
.corner-br{bottom:16px;right:16px;border-bottom:2px solid var(--glow);border-right:2px solid var(--glow)}

/* ════════════════════════════════════════
   PANDAS
════════════════════════════════════════ */
.panda {
  position: fixed; font-size: 28px; z-index: 3;
  pointer-events: none; user-select: none;
  filter: drop-shadow(0 0 12px var(--glow));
}
.p1{animation:pf1 16s linear infinite}
.p2{animation:pf2 21s linear infinite;animation-delay:-9s}
.p3{animation:pf3 26s linear infinite;animation-delay:-17s}
@keyframes pf1{0%{left:-6%;bottom:12%;opacity:0}5%{opacity:1}95%{opacity:1}100%{left:106%;bottom:22%;opacity:0}}
@keyframes pf2{0%{left:-6%;bottom:50%;opacity:0}5%{opacity:.8}95%{opacity:.8}100%{left:106%;bottom:65%;opacity:0}}
@keyframes pf3{0%{left:-6%;bottom:75%;opacity:0}5%{opacity:.6}95%{opacity:.6}100%{left:106%;bottom:55%;opacity:0}}

/* ════════════════════════════════════════
   WRAPPER + STAGGER REVEAL
════════════════════════════════════════ */
.wrap {
  position: relative; z-index: 10;
  width: 100%; max-width: 520px;
  padding: 28px 16px 40px;
  display: flex; flex-direction: column; gap: 14px;
}
.reveal{opacity:0;transform:translateY(20px);animation:rev .5s ease forwards}
@keyframes rev{to{opacity:1;transform:none}}
.reveal:nth-child(1){animation-delay:.05s}
.reveal:nth-child(2){animation-delay:.15s}
.reveal:nth-child(3){animation-delay:.25s}
.reveal:nth-child(4){animation-delay:.35s}
.reveal:nth-child(5){animation-delay:.45s}
.reveal:nth-child(6){animation-delay:.55s}

/* ════════════════════════════════════════
   HEADER
════════════════════════════════════════ */
.hdr{text-align:center;padding:8px 0 4px}
.hdr-sys {
  display: inline-flex; align-items: center; gap: 8px;
  font-size: 10px; letter-spacing: 3px; color: var(--glow);
  text-transform: uppercase; margin-bottom: 10px;
}
.hdr-sys::before,.hdr-sys::after{content:'';display:block;width:30px;height:1px;background:var(--glow);opacity:.5}
.hdr h1 {
  font-family: var(--font-hud);
  font-size: clamp(2rem,9vw,3.2rem);
  font-weight: 900;
  letter-spacing: 4px;
  text-transform: uppercase;
  background: linear-gradient(135deg, var(--white) 0%, var(--glow) 60%, var(--glow2) 100%);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
  filter: drop-shadow(0 0 20px rgba(0,255,200,0.4));
  line-height: 1;
}
.hdr-sub {
  font-size: 10px; letter-spacing: 4px; color: var(--muted);
  text-transform: uppercase; margin-top: 6px;
}
/* blinking cursor after title */
.hdr h1::after{content:'_';-webkit-text-fill-color:var(--glow);animation:blink 1s step-end infinite}
@keyframes blink{0%,100%{opacity:1}50%{opacity:0}}

/* ════════════════════════════════════════
   PANEL
════════════════════════════════════════ */
.panel {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 20px;
  position: relative;
  box-shadow:
    0 0 0 1px rgba(0,255,200,0.04),
    0 20px 60px rgba(0,0,0,0.7),
    inset 0 1px 0 rgba(255,255,255,0.04);
}
.panel::before {
  content: '';
  position: absolute; inset: 0;
  border-radius: var(--r);
  background: linear-gradient(135deg, rgba(0,255,200,0.03) 0%, transparent 60%);
  pointer-events: none;
}
/* Panel label tag */
.panel-tag {
  position: absolute; top: -10px; left: 18px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 2px 10px;
  font-size: 9px;
  letter-spacing: 3px;
  color: var(--glow);
  text-transform: uppercase;
}

/* ════════════════════════════════════════
   FORM
════════════════════════════════════════ */
.field-label {
  font-size: 9px; letter-spacing: 3px;
  color: var(--muted); text-transform: uppercase;
  display: block; margin-bottom: 7px;
}
.field-row { display: flex; gap: 8px; margin-bottom: 12px; align-items: stretch; }
.field-grow { flex: 1 }
.inp-wrap { position: relative }
.inp-wrap input {
  width: 100%;
  background: rgba(0,255,200,0.03);
  border: 1px solid rgba(0,255,200,0.15);
  border-radius: 8px;
  padding: 11px 40px 11px 14px;
  color: var(--white);
  font-family: var(--font-mono);
  font-size: 13px;
  letter-spacing: 1.5px;
  outline: none;
  transition: border-color .2s, background .2s, box-shadow .2s;
}
.inp-wrap input::placeholder { color: rgba(255,255,255,0.15); }
.inp-wrap input:focus {
  border-color: rgba(0,255,200,0.5);
  background: rgba(0,255,200,0.05);
  box-shadow: 0 0 0 3px rgba(0,255,200,0.07), 0 0 20px rgba(0,255,200,0.1);
}
.inp-icon {
  position: absolute; right: 12px; top: 50%; transform: translateY(-50%);
  background: none; border: none; cursor: pointer;
  font-size: 15px; opacity: .45; transition: opacity .2s;
  color: var(--white); line-height: 1;
}
.inp-icon:hover { opacity: 1; }

.sel {
  background: rgba(0,255,200,0.03);
  border: 1px solid rgba(0,255,200,0.15);
  border-radius: 8px;
  padding: 11px 10px;
  color: var(--white);
  font-family: var(--font-mono);
  font-size: 12px;
  outline: none; cursor: pointer;
  transition: border-color .2s;
  min-width: 76px;
}
.sel:focus { border-color: rgba(0,255,200,.5); }
.sel option { background: #0c0c14 }

/* config row */
.cfg-row {
  display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap;
}
.cfg-item { flex: 1; min-width: 100px; }
.cfg-item .field-label { margin-bottom: 5px; }

/* ════════════════════════════════════════
   BUTTONS
════════════════════════════════════════ */
.btn-row { display: flex; gap: 8px; flex-wrap: wrap; }
.btn {
  flex: 1; min-width: 80px;
  display: flex; align-items: center; justify-content: center; gap: 6px;
  padding: 11px 12px;
  border-radius: 8px; border: none;
  font-family: var(--font-hud);
  font-size: 11px; font-weight: 700;
  letter-spacing: 1.5px; text-transform: uppercase;
  cursor: pointer;
  transition: transform .15s, box-shadow .2s, background .2s;
  position: relative; overflow: hidden;
}
.btn::after {
  content: '';
  position: absolute; inset: 0;
  background: linear-gradient(rgba(255,255,255,0.08), transparent);
  pointer-events: none;
}
.btn:hover { transform: translateY(-2px); }
.btn:active { transform: translateY(0); }

.btn-primary {
  background: linear-gradient(135deg, #007d5e, #00c896);
  color: #000;
  box-shadow: 0 4px 24px rgba(0,255,200,0.3);
}
.btn-primary:hover { box-shadow: 0 6px 32px rgba(0,255,200,0.5); }

.btn-ghost {
  background: rgba(255,255,255,0.05);
  color: var(--white);
  border: 1px solid rgba(255,255,255,0.1);
}
.btn-ghost:hover { background: rgba(255,255,255,0.1); border-color: rgba(0,255,200,0.3); }

.btn-red {
  background: rgba(255,61,87,0.12);
  color: var(--red);
  border: 1px solid rgba(255,61,87,0.25);
}
.btn-red:hover { background: rgba(255,61,87,0.22); }

.btn-amber {
  background: rgba(255,179,0,0.1);
  color: var(--amber);
  border: 1px solid rgba(255,179,0,0.25);
}
.btn-amber:hover { background: rgba(255,179,0,0.2); }

/* ════════════════════════════════════════
   ERROR / INFO BANNERS
════════════════════════════════════════ */
.banner {
  display: flex; align-items: center; gap: 10px;
  padding: 11px 14px; border-radius: 8px;
  font-size: 12px; margin-top: 10px;
  animation: shake .35s ease;
}
@keyframes shake{0%,100%{transform:translateX(0)}20%,60%{transform:translateX(-6px)}40%,80%{transform:translateX(6px)}}
.banner-err { background: rgba(255,61,87,.1); border:1px solid rgba(255,61,87,.3); color:var(--red); }

/* ════════════════════════════════════════
   OTP RING DISPLAY
════════════════════════════════════════ */
.otp-panel { padding: 24px 20px; }
.otp-top { display: flex; gap: 20px; align-items: center; flex-wrap: wrap; justify-content: center; }

/* Ring */
.ring-wrap { position: relative; width: 190px; height: 190px; flex-shrink: 0; }
.ring-wrap svg { transform: rotate(-90deg); }
.ring-track { fill:none; stroke:rgba(0,255,200,0.08); stroke-width:10; }
.ring-bar   {
  fill:none; stroke-width:10; stroke-linecap:round;
  stroke-dasharray: 534.07; /* 2π*85 */
  stroke-dashoffset: 0;
  transition: stroke-dashoffset 1s linear, stroke .5s;
  filter: drop-shadow(0 0 6px currentColor);
}
.ring-center {
  position: absolute; inset: 0;
  display: flex; flex-direction: column;
  align-items: center; justify-content: center;
  gap: 1px;
}
.otp-label { font-size: 8px; letter-spacing: 3px; color: var(--muted); text-transform: uppercase; }
.otp-digits {
  font-family: var(--font-hud);
  font-size: clamp(26px, 7vw, 34px);
  font-weight: 900;
  letter-spacing: 6px;
  color: var(--white);
  text-shadow: 0 0 20px var(--glow), 0 0 40px rgba(0,255,200,.3);
  transition: opacity .25s;
  cursor: default;
}
/* digit-by-digit color animation on refresh */
.otp-digits.flash { animation: digitFlash .4s ease; }
@keyframes digitFlash {
  0%   { opacity:0; transform: scale(0.95); }
  60%  { opacity:1; transform: scale(1.04); }
  100% { transform: scale(1); }
}
.otp-algo-badge {
  font-size: 8px; letter-spacing: 2px; color: var(--glow);
  text-transform: uppercase; opacity: .6;
}

/* right side info */
.otp-info { flex: 1; min-width: 160px; display: flex; flex-direction: column; gap: 12px; }

/* strength meter */
.strength-row { }
.strength-label { font-size: 9px; letter-spacing: 2px; color: var(--muted); margin-bottom: 5px; }
.strength-bars { display: flex; gap: 3px; }
.s-bar {
  flex: 1; height: 5px; border-radius: 3px;
  background: rgba(255,255,255,0.08);
  transition: background .4s;
}

/* key info */
.key-info { display: flex; flex-direction: column; gap: 4px; }
.ki-row { display: flex; justify-content: space-between; font-size: 11px; }
.ki-label { color: var(--muted); }
.ki-val { color: var(--white); font-family: var(--font-hud); font-size: 10px; letter-spacing: 1px; }

/* copy button */
.copy-otp-btn {
  display: flex; align-items: center; justify-content: center; gap: 6px;
  width: 100%;
  padding: 10px;
  background: rgba(0,255,200,0.08);
  border: 1px solid rgba(0,255,200,0.25);
  border-radius: 8px;
  color: var(--glow);
  font-family: var(--font-hud);
  font-size: 11px; font-weight: 700;
  letter-spacing: 2px;
  text-transform: uppercase;
  cursor: pointer;
  transition: all .2s;
}
.copy-otp-btn:hover { background: rgba(0,255,200,0.15); box-shadow: 0 0 20px rgba(0,255,200,0.2); }
.copy-otp-btn.copied { background: rgba(0,255,200,0.2); color: var(--green); }

/* progress bar */
.prog-row { margin-top: 14px; }
.prog-label-row { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
.prog-lbl { font-size: 9px; letter-spacing: 2px; color: var(--muted); text-transform: uppercase; }
.prog-count { font-family: var(--font-hud); font-size: 20px; font-weight: 700; }
.prog-track {
  height: 6px; background: rgba(255,255,255,0.06);
  border-radius: 99px; overflow: hidden;
  border: 1px solid rgba(255,255,255,0.05);
}
.prog-fill {
  height: 100%; border-radius: 99px;
  transition: width 1s linear, background .5s;
  background: var(--green);
  box-shadow: 0 0 10px currentColor;
}

/* qr placeholder */
.qr-section { text-align: center; }
.qr-box {
  display: inline-block;
  background: white;
  padding: 10px; border-radius: 8px;
  margin-bottom: 6px;
}
.qr-box canvas { display: block; }
.qr-caption { font-size: 10px; color: var(--muted); letter-spacing: 1px; }

/* action buttons */
.otp-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 14px; }
.otp-actions .btn { min-width: 70px; }

/* ════════════════════════════════════════
   STATS BAR
════════════════════════════════════════ */
.stats-bar {
  display: flex; gap: 0; overflow: hidden;
  border-radius: var(--r); border: 1px solid var(--border);
}
.stat-cell {
  flex: 1; text-align: center; padding: 12px 8px;
  border-right: 1px solid var(--border);
  position: relative;
}
.stat-cell:last-child { border-right: none; }
.stat-val {
  font-family: var(--font-hud); font-size: 20px; font-weight: 700;
  color: var(--glow); display: block;
  text-shadow: 0 0 12px rgba(0,255,200,.4);
}
.stat-lbl { font-size: 8px; letter-spacing: 2px; color: var(--muted); text-transform: uppercase; margin-top: 3px; display: block; }

/* ════════════════════════════════════════
   HISTORY
════════════════════════════════════════ */
.history-panel { padding: 16px 20px; }
.section-hdr {
  display: flex; justify-content: space-between; align-items: center;
  margin-bottom: 12px;
}
.section-hdr h3 {
  font-family: var(--font-hud); font-size: 11px;
  letter-spacing: 3px; color: var(--muted); text-transform: uppercase;
}
.clear-hist {
  background: none; border: none; cursor: pointer;
  font-size: 10px; letter-spacing: 1px; color: rgba(255,61,87,.6);
  font-family: var(--font-mono);
  transition: color .2s;
}
.clear-hist:hover { color: var(--red); }
#histList { display: flex; flex-direction: column; gap: 5px; max-height: 260px; overflow-y: auto; }
#histList::-webkit-scrollbar { width: 3px; }
#histList::-webkit-scrollbar-track { background: transparent; }
#histList::-webkit-scrollbar-thumb { background: rgba(0,255,200,.2); border-radius: 3px; }
.hist-row {
  display: flex; justify-content: space-between; align-items: center;
  background: rgba(255,255,255,0.025);
  border: 1px solid rgba(255,255,255,0.05);
  border-radius: 7px; padding: 8px 12px;
  animation: slideIn .2s ease both;
  cursor: pointer; transition: background .15s, border-color .15s;
}
.hist-row:hover { background: rgba(0,255,200,0.05); border-color: rgba(0,255,200,0.2); }
@keyframes slideIn { from{opacity:0;transform:translateX(-8px)} }
.hist-otp { font-family: var(--font-hud); font-size: 16px; font-weight: 700; letter-spacing: 4px; }
.hist-meta { text-align: right; }
.hist-time { font-size: 10px; color: var(--muted); display: block; }
.hist-index { font-size: 9px; color: rgba(0,255,200,.4); letter-spacing: 1px; }
.hist-empty { text-align: center; font-size: 11px; color: rgba(255,255,255,.15); padding: 16px; letter-spacing: 2px; }

/* ════════════════════════════════════════
   ABOUT / SECURITY INFO
════════════════════════════════════════ */
.info-panel { padding: 16px 20px; }
.info-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.info-chip {
  background: rgba(255,255,255,0.03); border: 1px solid var(--border);
  border-radius: 8px; padding: 10px 12px;
  font-size: 10px; letter-spacing: 1px; color: var(--muted);
}
.info-chip strong { display: block; font-family: var(--font-hud); font-size: 11px; color: var(--white); letter-spacing: 1px; margin-bottom: 3px; }

/* ════════════════════════════════════════
   QUOTE
════════════════════════════════════════ */
.quote-bar {
  text-align: center; font-size: 11px; color: var(--muted);
  letter-spacing: 1.5px; min-height: 28px;
  display: flex; align-items: center; justify-content: center;
  transition: opacity .5s; padding: 0 8px;
}

/* ════════════════════════════════════════
   FOOTER
════════════════════════════════════════ */
.footer {
  text-align: center; font-size: 9px; color: rgba(255,255,255,.15);
  letter-spacing: 3px; text-transform: uppercase; padding: 0 0 24px;
}
.footer span { color: rgba(0,255,200,.5); }

/* ════════════════════════════════════════
   TOAST
════════════════════════════════════════ */
#toast {
  position: fixed; bottom: 24px; left: 50%;
  transform: translateX(-50%) translateY(16px);
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 99px; padding: 10px 22px;
  font-size: 11px; letter-spacing: 2px; text-transform: uppercase;
  color: var(--glow); opacity: 0;
  transition: opacity .25s, transform .25s;
  pointer-events: none; z-index: 9999; white-space: nowrap;
  box-shadow: 0 0 20px rgba(0,255,200,0.2);
}
#toast.show { opacity:1; transform:translateX(-50%) translateY(0); }

/* ════════════════════════════════════════
   RESPONSIVE
════════════════════════════════════════ */
@media(max-width:500px) {
  .panel,.otp-panel,.history-panel,.info-panel { padding: 16px 14px; }
  .otp-digits { font-size: 26px; letter-spacing: 4px; }
  .ring-wrap { width:160px; height:160px; }
  .info-grid { grid-template-columns: 1fr; }
  .stats-bar { flex-wrap: wrap; }
}
</style>
</head>
<body>

<!-- BG -->
<div class="bg">
  <div class="bg-grid"></div>
  <div class="bg-scan"></div>
  <div class="bg-orb orb1"></div>
  <div class="bg-orb orb2"></div>
  <div class="bg-orb orb3"></div>
</div>

<!-- Corners -->
<div class="corner corner-tl"></div>
<div class="corner corner-tr"></div>
<div class="corner corner-bl"></div>
<div class="corner corner-br"></div>

<!-- Pandas -->
<div class="panda p1">🐼</div>
<div class="panda p2">🐼</div>
<div class="panda p3">🐼</div>

<!-- Toast -->
<div id="toast"></div>

<div class="wrap">

  <!-- HEADER -->
  <div class="hdr reveal">
    <div class="hdr-sys">SYSTEM ONLINE</div>
    <h1>PandaOTP</h1>
    <div class="hdr-sub">RFC 6238 TIME-BASED ONE-TIME PASSWORD SYSTEM</div>
  </div>

  <!-- STATS BAR -->
  <div class="stats-bar reveal" id="statsBar">
    <div class="stat-cell">
      <span class="stat-val" id="statGenerated">0</span>
      <span class="stat-lbl">Generated</span>
    </div>
    <div class="stat-cell">
      <span class="stat-val" id="statUptime">0s</span>
      <span class="stat-lbl">Session</span>
    </div>
    <div class="stat-cell">
      <span class="stat-val" id="statAlgo"><?php echo strtoupper($algo); ?></span>
      <span class="stat-lbl">Algorithm</span>
    </div>
    <div class="stat-cell">
      <span class="stat-val"><?php echo $digits; ?>D</span>
      <span class="stat-lbl">Digits</span>
    </div>
  </div>

  <!-- INPUT PANEL -->
  <div class="panel reveal">
    <div class="panel-tag">CONFIG</div>
    <form method="POST" id="otpForm" autocomplete="off" style="margin-top:8px">
      <label class="field-label" for="secretInput">Secret Key (Base32 encoded)</label>
      <div class="field-row">
        <div class="inp-wrap field-grow">
          <input id="secretInput" type="password" name="secret"
            placeholder="JBSWY3DPEHPK3PXP..."
            value="<?php echo htmlspecialchars($secret); ?>"
            required spellcheck="false" autocomplete="off">
          <button type="button" class="inp-icon" id="eyeBtn" title="Toggle">👁</button>
        </div>
      </div>

      <div class="cfg-row">
        <div class="cfg-item">
          <label class="field-label">OTP Length</label>
          <select name="digits" class="sel" style="width:100%">
            <option value="6" <?php if($digits===6)echo'selected';?>>6 digits</option>
            <option value="7" <?php if($digits===7)echo'selected';?>>7 digits</option>
            <option value="8" <?php if($digits===8)echo'selected';?>>8 digits</option>
          </select>
        </div>
        <div class="cfg-item">
          <label class="field-label">Algorithm</label>
          <select name="algo" class="sel" style="width:100%">
            <option value="sha1"   <?php if($algo==='sha1')  echo'selected';?>>SHA-1</option>
            <option value="sha256" <?php if($algo==='sha256')echo'selected';?>>SHA-256</option>
            <option value="sha512" <?php if($algo==='sha512')echo'selected';?>>SHA-512</option>
          </select>
        </div>
        <div class="cfg-item">
          <label class="field-label">Period</label>
          <select name="period" class="sel" style="width:100%">
            <option value="30" <?php if($period===30)echo'selected';?>>30 sec</option>
            <option value="60" <?php if($period===60)echo'selected';?>>60 sec</option>
            <option value="90" <?php if($period===90)echo'selected';?>>90 sec</option>
          </select>
        </div>
      </div>

      <div class="btn-row">
        <button type="button" class="btn btn-ghost" onclick="pasteKey()">📋 Paste</button>
        <button type="submit" class="btn btn-primary">⚡ Generate</button>
        <?php if($secret):?>
        <button type="button" class="btn btn-red" onclick="clearAll()">✕ Clear</button>
        <?php endif;?>
      </div>
    </form>

    <?php if($error):?>
    <div class="banner banner-err">⚠ <?php echo htmlspecialchars($error);?></div>
    <?php endif;?>
  </div>

  <?php if($otp && !$error):?>

  <!-- OTP DISPLAY PANEL -->
  <div class="panel otp-panel reveal" id="otpPanel">
    <div class="panel-tag">LIVE OTP</div>

    <div class="otp-top" style="margin-top:8px">
      <!-- Ring -->
      <div class="ring-wrap">
        <svg width="190" height="190" viewBox="0 0 190 190">
          <circle class="ring-track" cx="95" cy="95" r="85"/>
          <circle class="ring-bar" id="ringBar" cx="95" cy="95" r="85"/>
        </svg>
        <div class="ring-center">
          <div class="otp-label">YOUR OTP</div>
          <div class="otp-digits" id="otpVal"><?php echo $otp;?></div>
          <div class="otp-algo-badge"><?php echo strtoupper($algo);?> / <?php echo $period;?>s</div>
        </div>
      </div>

      <!-- Right side -->
      <div class="otp-info">
        <!-- Entropy / strength -->
        <div class="strength-row">
          <div class="strength-label">ENTROPY STRENGTH</div>
          <div class="strength-bars" id="strengthBars">
            <?php
              $str = $algo === 'sha512' ? 5 : ($algo === 'sha256' ? 4 : 3);
              $str += ($digits - 6);
              $str = min($str, 5);
              for($i=1;$i<=5;$i++){
                $c = $i<=$str ? ($str>=4?'#00ffc8':($str>=3?'#ffb300':'#ff3d57')) : 'rgba(255,255,255,0.08)';
                echo "<div class='s-bar' style='background:{$c}'></div>";
              }
            ?>
          </div>
        </div>

        <!-- Key metadata -->
        <div class="key-info">
          <div class="ki-row"><span class="ki-label">KEY</span><span class="ki-val"><?php echo htmlspecialchars($maskedSecret);?></span></div>
          <div class="ki-row"><span class="ki-label">ALGO</span><span class="ki-val"><?php echo strtoupper($algo);?></span></div>
          <div class="ki-row"><span class="ki-label">DIGITS</span><span class="ki-val"><?php echo $digits;?></span></div>
          <div class="ki-row"><span class="ki-label">PERIOD</span><span class="ki-val"><?php echo $period;?>s</span></div>
          <div class="ki-row"><span class="ki-label">SLICE</span><span class="ki-val"><?php echo $timeSlice;?></span></div>
        </div>

        <!-- Copy -->
        <button class="copy-otp-btn" id="copyBtn" onclick="copyOTP()">
          <span id="copyIcon">📋</span> COPY OTP
        </button>
      </div>
    </div>

    <!-- Progress bar -->
    <div class="prog-row">
      <div class="prog-label-row">
        <span class="prog-lbl">NEXT REFRESH IN</span>
        <span class="prog-count" id="countdown" style="color:var(--green)"><?php echo $timeLeft;?>s</span>
      </div>
      <div class="prog-track">
        <div class="prog-fill" id="progFill" style="width:<?php echo ($timeLeft/$period*100);?>%"></div>
      </div>
    </div>

    <!-- Action buttons -->
    <div class="otp-actions">
      <button class="btn btn-ghost" onclick="copyOTP()">📋 Copy</button>
      <button class="btn btn-ghost" onclick="copyURI()">🔗 URI</button>
      <button class="btn btn-amber" onclick="exportOTP()">💾 Export</button>
      <button class="btn btn-ghost" onclick="showPrev()">⏮ Prev</button>
      <button class="btn btn-ghost" onclick="showNext()">⏭ Next</button>
    </div>
  </div>

  <!-- HISTORY -->
  <div class="panel history-panel reveal">
    <div class="panel-tag">HISTORY</div>
    <div class="section-hdr" style="margin-top:8px">
      <h3>Session Log</h3>
      <button class="clear-hist" onclick="clearHistory()">CLEAR LOG</button>
    </div>
    <div id="histList">
      <div class="hist-row" onclick="copyCode('<?php echo $otp;?>')">
        <span class="hist-otp" style="color:var(--glow)"><?php echo $otp;?></span>
        <div class="hist-meta">
          <span class="hist-time"><?php echo date('H:i:s');?></span>
          <span class="hist-index">#001</span>
        </div>
      </div>
    </div>
  </div>

  <?php endif;?>

  <!-- SECURITY INFO -->
  <div class="panel info-panel reveal">
    <div class="panel-tag">SECURITY INFO</div>
    <div class="info-grid" style="margin-top:8px">
      <div class="info-chip"><strong>RFC 6238</strong>Standard TOTP specification used by Google Auth, Authy</div>
      <div class="info-chip"><strong>Zero Storage</strong>Keys never stored. All computation is server-side per request</div>
      <div class="info-chip"><strong>Time-Based</strong>OTP valid for the configured period window only</div>
      <div class="info-chip"><strong>HMAC Core</strong>Uses HMAC-SHA1/256/512 for cryptographic integrity</div>
    </div>
  </div>

  <!-- QUOTE -->
  <div class="quote-bar reveal" id="quoteTicker"></div>

  <!-- FOOTER -->
  <div class="footer reveal">CRAFTED WITH 🐼 BY <span>SOUMYA</span> &nbsp;·&nbsp; PANDAOTP v2.0</div>

</div><!-- /wrap -->

<script>
// ── UTILS ─────────────────────────────────────────────────────────────────
function toast(msg, col='var(--glow)') {
  const t = document.getElementById('toast');
  t.textContent = msg; t.style.color = col;
  t.classList.add('show');
  clearTimeout(t._tid);
  t._tid = setTimeout(() => t.classList.remove('show'), 2400);
}

async function pasteKey() {
  try {
    const txt = await navigator.clipboard.readText();
    document.getElementById('secretInput').value = txt.trim();
    toast('✓ PASTED FROM CLIPBOARD');
  } catch { toast('✗ CLIPBOARD DENIED', 'var(--red)'); }
}

function clearAll() {
  document.getElementById('secretInput').value = '';
  window.location.href = window.location.pathname;
}

function copyCode(code) {
  navigator.clipboard.writeText(code).then(() => toast('✓ OTP COPIED: ' + code));
}

// eye toggle
document.getElementById('eyeBtn')?.addEventListener('click', function() {
  const inp = document.getElementById('secretInput');
  const hide = inp.type === 'password';
  inp.type = hide ? 'text' : 'password';
  this.textContent = hide ? '🙈' : '👁';
});

// ── OTP ACTIONS ──────────────────────────────────────────────────────────
function copyOTP() {
  const v = document.getElementById('otpVal')?.textContent?.trim();
  if (!v) return;
  navigator.clipboard.writeText(v).then(() => {
    const btn = document.getElementById('copyBtn');
    const ico = document.getElementById('copyIcon');
    if (btn) { btn.classList.add('copied'); ico.textContent = '✅'; }
    setTimeout(() => { if(btn){btn.classList.remove('copied');ico.textContent='📋';} }, 2000);
    toast('✓ OTP COPIED');
  });
}

function copyURI() {
  const secret = <?php echo json_encode($secret); ?>;
  const uri = `otpauth://totp/PandaOTP?secret=${encodeURIComponent(secret)}&algorithm=<?php echo strtoupper($algo);?>&digits=<?php echo $digits;?>&period=<?php echo $period;?>`;
  navigator.clipboard.writeText(uri).then(() => toast('✓ OTPAUTH URI COPIED'));
}

function exportOTP() {
  const otp = document.getElementById('otpVal')?.textContent?.trim();
  const ts  = new Date().toISOString();
  const content = [
    '════════════════════════════════',
    '  PANDAOTP EXPORT',
    '════════════════════════════════',
    `  OTP     : ${otp}`,
    `  ALGO    : <?php echo strtoupper($algo);?>`,
    `  DIGITS  : <?php echo $digits;?>`,
    `  PERIOD  : <?php echo $period;?>s`,
    `  TIME    : ${ts}`,
    '════════════════════════════════',
    '  Valid for <?php echo $period;?> seconds from generation',
  ].join('\n');
  const a = document.createElement('a');
  a.href = 'data:text/plain,' + encodeURIComponent(content);
  a.download = `pandaotp_${otp}_${Date.now()}.txt`;
  a.click();
  toast('✓ OTP EXPORTED');
}

// prev / next time-slice preview
let previewOffset = 0;
function showPrev() { previewOffset--; previewOTP(previewOffset); }
function showNext() { previewOffset++; previewOTP(previewOffset); }
function previewOTP(offset) {
  const secret = <?php echo json_encode($secret); ?>;
  const digits = <?php echo $digits; ?>;
  const period = <?php echo $period; ?>;
  const algo   = <?php echo json_encode($algo); ?>;
  const ts = Math.floor(Date.now()/1000/period) + offset;
  const el = document.getElementById('otpVal');
  if (!el) return;
  if (offset === 0) {
    refreshOTP();
    toast('SHOWING: CURRENT');
    return;
  }
  fetch(window.location.href, {
    method: 'POST',
    body: new URLSearchParams({ secret, digits, algo, period, ajax: 1, slice: ts })
  })
  .then(r => r.json()).then(d => {
    if (d.otp) { el.textContent = d.otp; el.classList.add('flash'); setTimeout(()=>el.classList.remove('flash'),400); }
    toast(offset < 0 ? `PREVIOUS SLICE [${offset}]` : `NEXT SLICE [+${offset}]`);
  });
}

// ── STATS ─────────────────────────────────────────────────────────────────
let sessionStart = Date.now();
let otpCount = <?php echo ($otp && !$error) ? 1 : 0; ?>;
document.getElementById('statGenerated').textContent = otpCount;
setInterval(() => {
  const s = Math.floor((Date.now() - sessionStart)/1000);
  const el = document.getElementById('statUptime');
  if (el) el.textContent = s >= 60 ? Math.floor(s/60)+'m' : s+'s';
}, 1000);

// ── HISTORY ───────────────────────────────────────────────────────────────
let histCount = <?php echo ($otp && !$error) ? 1 : 0; ?>;
function addHistory(otp) {
  histCount++;
  document.getElementById('statGenerated').textContent = histCount;
  const list = document.getElementById('histList');
  if (!list) return;
  const row = document.createElement('div');
  row.className = 'hist-row';
  row.onclick = () => copyCode(otp);
  const num = String(histCount).padStart(3,'0');
  row.innerHTML = `<span class="hist-otp" style="color:var(--glow)">${otp}</span>
    <div class="hist-meta">
      <span class="hist-time">${new Date().toLocaleTimeString()}</span>
      <span class="hist-index">#${num}</span>
    </div>`;
  list.insertBefore(row, list.firstChild);
  while (list.children.length > 12) list.removeChild(list.lastChild);
}

function clearHistory() {
  const l = document.getElementById('histList');
  if (!l) return;
  l.innerHTML = '<div class="hist-empty">— NO ENTRIES —</div>';
  histCount = 0;
  document.getElementById('statGenerated').textContent = '0';
  toast('LOG CLEARED');
}

<?php if($otp && !$error):?>
// ── TIMER + REFRESH ────────────────────────────────────────────────────────
const SECRET = <?php echo json_encode($secret);?>;
const DIGITS = <?php echo $digits;?>;
const ALGO   = <?php echo json_encode($algo);?>;
const PERIOD = <?php echo $period;?>;
const CIRC   = 2 * Math.PI * 85; // ≈ 534.07

const ringBar  = document.getElementById('ringBar');
const progFill = document.getElementById('progFill');
const cntEl    = document.getElementById('countdown');
let countdown  = <?php echo $timeLeft;?>;

function colorFor(t) {
  if (t > PERIOD * 0.66) return 'var(--green)';
  if (t > PERIOD * 0.33) return 'var(--orange)';
  return 'var(--red)';
}

function updateUI(t) {
  const pct = t / PERIOD;
  const col = colorFor(t);
  if (ringBar) { ringBar.style.strokeDashoffset = CIRC*(1-pct); ringBar.style.stroke = col; }
  if (progFill){ progFill.style.width = (pct*100)+'%'; progFill.style.background = col; }
  if (cntEl)   { cntEl.textContent = t+'s'; cntEl.style.color = col; }
}

async function refreshOTP() {
  try {
    const r = await fetch(window.location.href, {
      method: 'POST',
      body: new URLSearchParams({ secret:SECRET, digits:DIGITS, algo:ALGO, period:PERIOD, ajax:1 })
    });
    const d = await r.json();
    if (d.otp) {
      const el = document.getElementById('otpVal');
      if (el) {
        el.style.opacity = 0;
        setTimeout(() => {
          el.textContent = d.otp;
          el.style.opacity = 1;
          el.classList.add('flash');
          setTimeout(() => el.classList.remove('flash'), 400);
        }, 200);
      }
      addHistory(d.otp);
    }
  } catch(e) { console.error(e); }
}

updateUI(countdown);
setInterval(() => {
  countdown--;
  if (countdown <= 0) { countdown = PERIOD; refreshOTP(); }
  updateUI(countdown);
}, 1000);
<?php endif;?>

// ── QUOTES ─────────────────────────────────────────────────────────────────
const QUOTES = [
  "SECURITY IS A PROCESS, NOT A PRODUCT — BRUCE SCHNEIER",
  "THE ONLY TRULY SECURE SYSTEM IS ONE THAT IS POWERED OFF — SPAFFORD",
  "CRYPTOGRAPHY IS THE LAST FORM OF NON-VIOLENT DIRECT ACTION",
  "IN GOD WE TRUST. ALL OTHERS BRING DATA — W. EDWARDS DEMING",
  "SIMPLICITY IS THE ULTIMATE SOPHISTICATION — DA VINCI",
  "GOOD CODE IS ITS OWN BEST DOCUMENTATION — STEVE MCCONNELL",
  "PERFECTION IS ACHIEVED NOT WHEN NOTHING LEFT TO ADD — SAINT-EXUPERY",
  "KNOWLEDGE IS POWER. POWER IS SECURITY",
];
const qEl = document.getElementById('quoteTicker');
let qi = -1;
function nextQ() {
  let n = Math.floor(Math.random()*QUOTES.length);
  while(n===qi) n=Math.floor(Math.random()*QUOTES.length);
  qi=n; qEl.style.opacity=0;
  setTimeout(()=>{qEl.textContent=QUOTES[qi];qEl.style.opacity=1;},500);
}
nextQ(); setInterval(nextQ, 12000);

// ── KEYBOARD SHORTCUTS ──────────────────────────────────────────────────────
document.addEventListener('keydown', e => {
  if (e.ctrlKey && e.shiftKey && e.key==='C') { e.preventDefault(); copyOTP(); }
  if (e.ctrlKey && e.shiftKey && e.key==='V') { e.preventDefault(); pasteKey(); }
  if (e.ctrlKey && e.shiftKey && e.key==='E') { e.preventDefault(); exportOTP(); }
  if (e.key==='ArrowLeft' && e.altKey) showPrev();
  if (e.key==='ArrowRight' && e.altKey) showNext();
});
</script>
</body>
</html>

<?php

// ─── TOTP CORE ───────────────────────────────────────────────────────────────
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

function generateOTP(string $secret, ?int $timeSlice = null, int $digits = 6): string {
    if ($timeSlice === null) $timeSlice = (int)floor(time() / 30);
    $key = base32Decode($secret);
    $msg = pack('N*', 0) . pack('N*', $timeSlice);
    $hash = hash_hmac('sha1', $msg, $key, true);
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
    return (bool)preg_match('/^[A-Z2-7]+=*$/', strtoupper(trim($s)));
}

// ─── REQUEST HANDLING ────────────────────────────────────────────────────────
$secret = isset($_POST['secret']) ? trim($_POST['secret']) : '';
$digits = isset($_POST['digits']) ? (int)$_POST['digits'] : 6;
$digits = in_array($digits, [6, 7, 8]) ? $digits : 6;
$otp = '';
$error = '';
$timeLeft = 30 - (time() % 30);
$timeSlice = (int)floor(time() / 30);

if ($secret) {
    if (validateBase32($secret)) {
        $otp = generateOTP($secret, null, $digits);
    } else {
        $error = 'Invalid Base32 secret key.';
    }
}

// AJAX refresh endpoint
if (isset($_POST['ajax']) && $secret && !$error) {
    header('Content-Type: application/json');
    echo json_encode([
        'otp'      => $otp,
        'timeLeft' => $timeLeft,
        'slice'    => $timeSlice,
    ]);
    exit;
}

// Mask secret for display
$maskedSecret = $secret ? str_repeat('•', min(strlen($secret) - 4, 12)) . substr(strtoupper($secret), -4) : '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>🐼 PandaOTP — Secure One-Time Passwords</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Rajdhani:wght@500;600;700&family=JetBrains+Mono:wght@400;700;800&display=swap" rel="stylesheet">
<style>
/* ══════════════════════════════════════════════════════
   DESIGN TOKENS
══════════════════════════════════════════════════════ */
:root {
  --black:    #0a0a0a;
  --surface:  #111118;
  --card:     #16161f;
  --border:   rgba(255,255,255,0.08);
  --accent:   #f5a623;
  --accent2:  #ff6b35;
  --green:    #00e676;
  --orange:   #ffab40;
  --red:      #ff5252;
  --white:    #f0ede8;
  --muted:    rgba(240,237,232,0.45);
  --radius:   18px;
  --font-display: 'Rajdhani', sans-serif;
  --font-mono:    'JetBrains Mono', monospace;
}

/* ══════════════════════════════════════════════════════
   RESET + BASE
══════════════════════════════════════════════════════ */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html, body { height: 100%; }
body {
  background: var(--black);
  color: var(--white);
  font-family: var(--font-mono);
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  overflow-x: hidden;
  position: relative;
}

/* ══════════════════════════════════════════════════════
   ANIMATED BACKGROUND
══════════════════════════════════════════════════════ */
.bg-canvas {
  position: fixed; inset: 0; z-index: 0; overflow: hidden; pointer-events: none;
}
.bg-orb {
  position: absolute; border-radius: 50%; filter: blur(90px); opacity: 0.18;
}
.orb1 { width:600px; height:600px; background: radial-gradient(circle, #f5a623, #ff6b35); top:-200px; left:-200px; animation: driftA 18s ease-in-out infinite alternate; }
.orb2 { width:500px; height:500px; background: radial-gradient(circle, #00e676, #00b0ff); bottom:-150px; right:-150px; animation: driftB 22s ease-in-out infinite alternate; }
.orb3 { width:350px; height:350px; background: radial-gradient(circle, #7c3aed, #ec4899); top:40%; left:40%; animation: driftC 15s ease-in-out infinite alternate; }

@keyframes driftA { to { transform: translate(80px, 60px); } }
@keyframes driftB { to { transform: translate(-60px, -80px); } }
@keyframes driftC { to { transform: translate(-40px, 40px) scale(1.15); } }

/* Scanline texture */
.bg-canvas::after {
  content: '';
  position: absolute; inset: 0;
  background: repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.04) 2px, rgba(0,0,0,0.04) 4px);
  pointer-events: none;
}

/* ══════════════════════════════════════════════════════
   FLOATING PANDAS
══════════════════════════════════════════════════════ */
.panda-float {
  position: fixed; font-size: 2rem; z-index: 1; pointer-events: none; user-select: none;
  filter: drop-shadow(0 4px 12px rgba(245,166,35,0.4));
}
.panda-float:nth-child(1) { animation: pandaFly1 18s linear infinite; }
.panda-float:nth-child(2) { animation: pandaFly2 23s linear infinite; animation-delay: -8s; }
.panda-float:nth-child(3) { animation: pandaFly3 28s linear infinite; animation-delay: -14s; }

@keyframes pandaFly1 {
  0%   { left:-8%; bottom:15%; transform: scaleX(1) rotate(-5deg); opacity:0; }
  5%   { opacity:.85; }
  45%  { transform: scaleX(1) rotate(5deg); }
  90%  { opacity:.85; }
  100% { left:108%; bottom:28%; transform: scaleX(1) rotate(-5deg); opacity:0; }
}
@keyframes pandaFly2 {
  0%   { left:-8%; bottom:55%; transform: scaleX(1); opacity:0; }
  5%   { opacity:.7; }
  50%  { transform: scaleX(1) rotate(8deg); }
  90%  { opacity:.7; }
  100% { left:108%; bottom:40%; opacity:0; }
}
@keyframes pandaFly3 {
  0%   { left:-8%; bottom:75%; transform: scaleX(1) rotate(-8deg); opacity:0; }
  5%   { opacity:.6; }
  100% { left:108%; bottom:60%; transform: scaleX(1) rotate(8deg); opacity:0; }
}

/* ══════════════════════════════════════════════════════
   LAYOUT
══════════════════════════════════════════════════════ */
.page-wrapper {
  position: relative; z-index: 10;
  width: 100%; max-width: 480px;
  padding: 24px 16px;
  display: flex; flex-direction: column; gap: 16px;
  animation: fadeUp 0.6s ease both;
}
@keyframes fadeUp {
  from { opacity:0; transform:translateY(28px); }
  to   { opacity:1; transform:translateY(0); }
}

/* ══════════════════════════════════════════════════════
   HEADER
══════════════════════════════════════════════════════ */
.header {
  text-align: center;
  padding-bottom: 4px;
}
.header-badge {
  display: inline-flex; align-items: center; gap: 6px;
  background: rgba(245,166,35,0.12);
  border: 1px solid rgba(245,166,35,0.3);
  border-radius: 100px;
  padding: 4px 14px;
  font-size: 11px;
  letter-spacing: 2px;
  text-transform: uppercase;
  color: var(--accent);
  margin-bottom: 12px;
}
.header h1 {
  font-family: var(--font-display);
  font-size: clamp(2rem, 8vw, 3rem);
  font-weight: 800;
  letter-spacing: -1px;
  background: linear-gradient(135deg, var(--white) 30%, var(--accent) 100%);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
  line-height: 1.1;
}
.header p {
  font-size: 12px;
  color: var(--muted);
  letter-spacing: 1px;
  margin-top: 6px;
}

/* ══════════════════════════════════════════════════════
   CARD
══════════════════════════════════════════════════════ */
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 24px;
  backdrop-filter: blur(20px);
  box-shadow: 0 24px 64px rgba(0,0,0,0.6), inset 0 1px 0 rgba(255,255,255,0.06);
}

/* ══════════════════════════════════════════════════════
   FORM
══════════════════════════════════════════════════════ */
.form-label {
  display: block;
  font-size: 10px;
  letter-spacing: 2px;
  text-transform: uppercase;
  color: var(--muted);
  margin-bottom: 8px;
}
.input-row {
  display: flex; gap: 8px; margin-bottom: 14px;
}
.input-wrap {
  position: relative; flex: 1;
}
.input-wrap input {
  width: 100%;
  background: rgba(255,255,255,0.05);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 44px 12px 14px;
  color: var(--white);
  font-family: var(--font-mono);
  font-size: 13px;
  outline: none;
  transition: border-color 0.2s, background 0.2s;
}
.input-wrap input::placeholder { color: rgba(240,237,232,0.25); }
.input-wrap input:focus {
  border-color: rgba(245,166,35,0.5);
  background: rgba(245,166,35,0.06);
}
.input-wrap .eye-btn {
  position: absolute; right: 10px; top: 50%; transform: translateY(-50%);
  background: none; border: none; cursor: pointer;
  font-size: 16px; opacity: 0.5; transition: opacity 0.2s;
  line-height: 1;
}
.input-wrap .eye-btn:hover { opacity: 1; }

.select-digits {
  background: rgba(255,255,255,0.05);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 10px;
  color: var(--white);
  font-family: var(--font-mono);
  font-size: 13px;
  outline: none;
  cursor: pointer;
  transition: border-color 0.2s;
  min-width: 80px;
}
.select-digits:focus { border-color: rgba(245,166,35,0.5); }
.select-digits option { background: var(--card); }

.btn-row { display: flex; gap: 8px; }
.btn {
  flex: 1;
  display: flex; align-items: center; justify-content: center; gap: 6px;
  padding: 12px;
  border-radius: 10px;
  border: none;
  font-family: var(--font-mono);
  font-size: 13px;
  font-weight: 700;
  cursor: pointer;
  transition: transform 0.15s, box-shadow 0.15s, opacity 0.15s;
  letter-spacing: 0.5px;
}
.btn:hover { transform: translateY(-1px); }
.btn:active { transform: translateY(0); opacity: 0.85; }
.btn-ghost {
  background: rgba(255,255,255,0.06);
  color: var(--white);
  border: 1px solid var(--border);
}
.btn-ghost:hover { background: rgba(255,255,255,0.1); }
.btn-primary {
  background: linear-gradient(135deg, var(--accent), var(--accent2));
  color: #fff;
  box-shadow: 0 4px 20px rgba(245,166,35,0.35);
}
.btn-primary:hover { box-shadow: 0 6px 28px rgba(245,166,35,0.55); }
.btn-danger {
  background: rgba(255,82,82,0.15);
  color: var(--red);
  border: 1px solid rgba(255,82,82,0.25);
}

/* ══════════════════════════════════════════════════════
   ERROR BANNER
══════════════════════════════════════════════════════ */
.error-banner {
  display: flex; align-items: center; gap: 8px;
  background: rgba(255,82,82,0.1);
  border: 1px solid rgba(255,82,82,0.3);
  border-radius: 10px;
  padding: 12px 14px;
  font-size: 12px;
  color: var(--red);
  margin-top: 10px;
  animation: shakeIn 0.4s ease;
}
@keyframes shakeIn {
  0%,100% { transform: translateX(0); }
  20%,60% { transform: translateX(-6px); }
  40%,80% { transform: translateX(6px); }
}

/* ══════════════════════════════════════════════════════
   OTP DISPLAY CARD
══════════════════════════════════════════════════════ */
.otp-card {
  display: flex; flex-direction: column; align-items: center; gap: 20px;
  padding: 28px 24px;
}
.otp-ring-wrap { position: relative; width: 200px; height: 200px; }
.otp-ring-wrap svg { transform: rotate(-90deg); }

.progress-ring__track {
  fill: none; stroke: rgba(255,255,255,0.06); stroke-width: 8;
}
.progress-ring__bar {
  fill: none; stroke-width: 8; stroke-linecap: round;
  stroke-dasharray: 565.48; /* 2π*90 */
  stroke-dashoffset: 0;
  transition: stroke-dashoffset 1s linear, stroke 0.5s ease;
}

.otp-center {
  position: absolute; inset: 0;
  display: flex; flex-direction: column;
  align-items: center; justify-content: center;
  gap: 2px;
}
.otp-digits {
  font-family: var(--font-display);
  font-size: 36px;
  font-weight: 800;
  letter-spacing: 4px;
  color: var(--white);
  transition: opacity 0.3s;
  cursor: default;
}
.otp-digit-label {
  font-size: 10px;
  letter-spacing: 2px;
  text-transform: uppercase;
  color: var(--muted);
}
.otp-copy-btn {
  position: absolute; bottom: 8px; right: 8px;
  width: 34px; height: 34px;
  background: rgba(255,255,255,0.08);
  border: 1px solid var(--border);
  border-radius: 50%;
  display: flex; align-items: center; justify-content: center;
  cursor: pointer; font-size: 15px;
  transition: all 0.2s;
}
.otp-copy-btn:hover { background: rgba(245,166,35,0.2); border-color: var(--accent); transform: scale(1.1); }
.otp-copy-btn.copied { background: rgba(0,230,118,0.2); border-color: var(--green); }

/* Timer bar */
.timer-row {
  width: 100%; display: flex; align-items: center; gap: 10px;
}
.timer-label { font-size: 11px; color: var(--muted); letter-spacing: 1px; white-space: nowrap; }
.timer-track {
  flex: 1; height: 4px; background: rgba(255,255,255,0.08); border-radius: 99px; overflow: hidden;
}
.timer-fill {
  height: 100%; border-radius: 99px;
  background: var(--green);
  transition: width 1s linear, background 0.5s ease;
}
.timer-count { font-family: var(--font-display); font-weight: 700; font-size: 16px; min-width: 28px; text-align: right; }

/* Key info pill */
.key-pill {
  display: inline-flex; align-items: center; gap: 6px;
  background: rgba(255,255,255,0.04);
  border: 1px solid var(--border);
  border-radius: 100px;
  padding: 6px 12px;
  font-size: 11px;
  color: var(--muted);
  letter-spacing: 1px;
}
.key-pill strong { color: var(--white); }

/* Action buttons row */
.otp-actions { display: flex; gap: 8px; width: 100%; }
.otp-actions .btn { padding: 10px; font-size: 12px; }

/* ══════════════════════════════════════════════════════
   HISTORY
══════════════════════════════════════════════════════ */
.history-card { padding: 16px 20px; }
.history-card h3 {
  font-family: var(--font-display);
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 1px;
  color: var(--muted);
  text-transform: uppercase;
  margin-bottom: 12px;
}
#historyList { display: flex; flex-direction: column; gap: 6px; }
.hist-item {
  display: flex; justify-content: space-between; align-items: center;
  background: rgba(255,255,255,0.03);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 12px;
  font-size: 12px;
  animation: slideIn 0.25s ease both;
}
@keyframes slideIn { from { opacity:0; transform:translateX(-8px); } }
.hist-otp { font-size: 16px; font-weight: 700; letter-spacing: 3px; color: var(--white); }
.hist-time { font-size: 10px; color: var(--muted); }

/* ══════════════════════════════════════════════════════
   QUOTE TICKER
══════════════════════════════════════════════════════ */
.quote-ticker {
  text-align: center;
  font-size: 11px;
  font-style: normal;
  color: var(--muted);
  min-height: 32px;
  display: flex; align-items: center; justify-content: center;
  transition: opacity 0.5s;
  padding: 0 8px;
  letter-spacing: 0.3px;
}

/* ══════════════════════════════════════════════════════
   FOOTER
══════════════════════════════════════════════════════ */
.footer {
  text-align: center;
  font-size: 10px;
  color: rgba(240,237,232,0.2);
  letter-spacing: 2px;
  padding: 8px 0 16px;
}
.footer span { color: var(--accent); }

/* ══════════════════════════════════════════════════════
   TOAST
══════════════════════════════════════════════════════ */
#toast {
  position: fixed; bottom: 28px; left: 50%; transform: translateX(-50%) translateY(20px);
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 100px;
  padding: 10px 20px;
  font-size: 12px;
  letter-spacing: 1px;
  color: var(--green);
  opacity: 0;
  transition: opacity 0.3s, transform 0.3s;
  pointer-events: none;
  z-index: 999;
  white-space: nowrap;
}
#toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }

/* ══════════════════════════════════════════════════════
   RESPONSIVE
══════════════════════════════════════════════════════ */
@media (max-width: 500px) {
  .card { padding: 18px 16px; }
  .otp-card { padding: 20px 16px; }
}
</style>
</head>
<body>

<!-- Background -->
<div class="bg-canvas">
  <div class="bg-orb orb1"></div>
  <div class="bg-orb orb2"></div>
  <div class="bg-orb orb3"></div>
</div>

<!-- Floating pandas -->
<div class="panda-float">🐼</div>
<div class="panda-float">🐼</div>
<div class="panda-float">🐼</div>

<!-- Toast -->
<div id="toast">✓ Copied to clipboard</div>

<div class="page-wrapper">

  <!-- Header -->
  <div class="header">
    <div class="header-badge">🔐 RFC 6238 TOTP</div>
    <h1>PandaOTP</h1>
    <p>TIME-BASED ONE-TIME PASSWORD GENERATOR</p>
  </div>

  <!-- Input Card -->
  <div class="card">
    <form method="POST" id="otpForm" autocomplete="off">
      <label class="form-label" for="secretInput">Secret Key (Base32)</label>
      <div class="input-row">
        <div class="input-wrap" style="flex:1">
          <input id="secretInput" type="password" name="secret"
                 placeholder="e.g. JBSWY3DPEHPK3PXP"
                 value="<?php echo htmlspecialchars($secret); ?>" required
                 spellcheck="false" autocomplete="off">
          <button type="button" class="eye-btn" id="eyeBtn" title="Toggle visibility">👁</button>
        </div>
        <select name="digits" class="select-digits" title="OTP length">
          <option value="6" <?php if($digits===6) echo 'selected'; ?>>6 digits</option>
          <option value="7" <?php if($digits===7) echo 'selected'; ?>>7 digits</option>
          <option value="8" <?php if($digits===8) echo 'selected'; ?>>8 digits</option>
        </select>
      </div>

      <div class="btn-row">
        <button type="button" class="btn btn-ghost" onclick="pasteKey()">📋 Paste</button>
        <button type="submit" class="btn btn-primary">⚡ Generate OTP</button>
        <?php if ($secret): ?>
        <button type="button" class="btn btn-danger" onclick="clearForm()">✕</button>
        <?php endif; ?>
      </div>
    </form>

    <?php if ($error): ?>
    <div class="error-banner">⚠️ <?php echo htmlspecialchars($error); ?></div>
    <?php endif; ?>
  </div>

  <?php if ($otp && !$error): ?>
  <!-- OTP Display Card -->
  <div class="card otp-card" id="otpCard">

    <!-- Ring -->
    <div class="otp-ring-wrap">
      <svg width="200" height="200" viewBox="0 0 200 200">
        <circle class="progress-ring__track" cx="100" cy="100" r="90"/>
        <circle class="progress-ring__bar" id="progressBar" cx="100" cy="100" r="90"/>
      </svg>
      <div class="otp-center">
        <div class="otp-digit-label">YOUR OTP</div>
        <div class="otp-digits" id="otpValue"><?php echo $otp; ?></div>
        <button class="otp-copy-btn" id="copyRingBtn" title="Copy OTP" onclick="copyOTP()">📋</button>
      </div>
    </div>

    <!-- Key pill -->
    <div class="key-pill">🔑 <strong><?php echo htmlspecialchars($maskedSecret); ?></strong> &nbsp;·&nbsp; <?php echo $digits; ?> digits &nbsp;·&nbsp; SHA-1 HMAC</div>

    <!-- Timer -->
    <div class="timer-row" style="width:100%; max-width:300px">
      <div class="timer-label">⏱ REFRESH IN</div>
      <div class="timer-track"><div class="timer-fill" id="timerFill"></div></div>
      <div class="timer-count" id="countdown"><?php echo $timeLeft; ?></div>
    </div>

    <!-- Action buttons -->
    <div class="otp-actions">
      <button class="btn btn-ghost" onclick="copyOTP()">📋 Copy OTP</button>
      <button class="btn btn-ghost" onclick="downloadQR()">💾 Export</button>
    </div>
  </div>

  <!-- OTP History Card -->
  <div class="card history-card">
    <h3>🕐 Session History</h3>
    <div id="historyList">
      <div class="hist-item">
        <span class="hist-otp" id="firstHist"><?php echo $otp; ?></span>
        <span class="hist-time">Just now</span>
      </div>
    </div>
  </div>
  <?php endif; ?>

  <!-- Quote -->
  <div class="quote-ticker" id="quoteTicker"></div>

  <!-- Footer -->
  <div class="footer">CRAFTED WITH 🐼 BY <span>SOUMYA</span></div>
</div>

<script>
// ── UTILITIES ────────────────────────────────────────────────────────────────
function toast(msg, color = 'var(--green)') {
  const t = document.getElementById('toast');
  t.textContent = msg; t.style.color = color;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 2200);
}

async function pasteKey() {
  try {
    const txt = await navigator.clipboard.readText();
    document.getElementById('secretInput').value = txt.trim();
    toast('✓ Pasted from clipboard');
  } catch { toast('✗ Clipboard access denied', 'var(--red)'); }
}

function clearForm() {
  document.getElementById('secretInput').value = '';
  window.location.href = window.location.pathname;
}

// Toggle secret visibility
document.getElementById('eyeBtn')?.addEventListener('click', function() {
  const inp = document.getElementById('secretInput');
  const isPass = inp.type === 'password';
  inp.type = isPass ? 'text' : 'password';
  this.textContent = isPass ? '🙈' : '👁';
});

// Copy OTP
function copyOTP() {
  const val = document.getElementById('otpValue')?.textContent?.trim();
  if (!val) return;
  navigator.clipboard.writeText(val).then(() => {
    const btn = document.getElementById('copyRingBtn');
    if (btn) { btn.textContent = '✅'; btn.classList.add('copied'); setTimeout(() => { btn.textContent = '📋'; btn.classList.remove('copied'); }, 2000); }
    toast('✓ OTP copied!');
  }).catch(() => toast('✗ Copy failed', 'var(--red)'));
}

// Export OTP as text file
function downloadQR() {
  const val = document.getElementById('otpValue')?.textContent?.trim();
  if (!val) return;
  const now = new Date().toISOString();
  const content = `PandaOTP Export\n================\nOTP: ${val}\nGenerated: ${now}\nValid for: 30 seconds\n`;
  const a = document.createElement('a');
  a.href = 'data:text/plain,' + encodeURIComponent(content);
  a.download = `otp_${val}_${Date.now()}.txt`;
  a.click();
  toast('✓ OTP exported');
}

<?php if ($otp && !$error): ?>
// ── TOTP TIMER + REFRESH ─────────────────────────────────────────────────────
const SECRET   = <?php echo json_encode($secret); ?>;
const DIGITS   = <?php echo $digits; ?>;
const CIRC     = 2 * Math.PI * 90; // ≈ 565.48
const bar      = document.getElementById('progressBar');
const fill     = document.getElementById('timerFill');
const cntEl    = document.getElementById('countdown');

let countdown  = <?php echo $timeLeft; ?>;
let histCount  = 0;

function updateRing(t) {
  const pct = t / 30;
  if (bar) {
    bar.style.strokeDashoffset = CIRC * (1 - pct);
    bar.style.stroke = t > 20 ? 'var(--green)' : t > 10 ? 'var(--orange)' : 'var(--red)';
  }
  if (fill) {
    fill.style.width = (pct * 100) + '%';
    fill.style.background = t > 20 ? 'var(--green)' : t > 10 ? 'var(--orange)' : 'var(--red)';
  }
}

function addHistory(otp) {
  histCount++;
  if (histCount > 8) return; // Keep last 8
  const list = document.getElementById('historyList');
  if (!list) return;
  const item = document.createElement('div');
  item.className = 'hist-item';
  item.innerHTML = `<span class="hist-otp">${otp}</span><span class="hist-time">${new Date().toLocaleTimeString()}</span>`;
  list.insertBefore(item, list.firstChild);
  // Trim old
  while (list.children.length > 8) list.removeChild(list.lastChild);
}

async function refreshOTP() {
  try {
    const form = new FormData();
    form.append('secret', SECRET);
    form.append('digits', DIGITS);
    form.append('ajax', '1');
    const r = await fetch(window.location.href, { method:'POST', body: new URLSearchParams(form) });
    const data = await r.json();
    if (data.otp) {
      const el = document.getElementById('otpValue');
      if (el) {
        el.style.opacity = '0';
        setTimeout(() => { el.textContent = data.otp; el.style.opacity = '1'; }, 300);
      }
      addHistory(data.otp);
    }
  } catch(e) { console.error('Refresh failed', e); }
}

updateRing(countdown);
cntEl.textContent = countdown;

const ticker = setInterval(() => {
  countdown--;
  if (countdown < 0) { countdown = 29; refreshOTP(); }
  cntEl.textContent = countdown;
  updateRing(countdown);
}, 1000);
<?php endif; ?>

// ── QUOTES ───────────────────────────────────────────────────────────────────
const QUOTES = [
  "The best way to predict the future is to create it. — Drucker",
  "Security is not a product, but a process. — Bruce Schneier",
  "In God we trust; all others bring data. — W. Edwards Deming",
  "The only truly secure system is one that is powered off. — Gene Spafford",
  "Simplicity is the ultimate sophistication. — da Vinci",
  "Knowledge is power. Power is security. — Anonymous",
  "Good code is its own best documentation. — Steve McConnell",
  "The secret of getting ahead is getting started. — Mark Twain",
  "Every great developer you know got there by solving problems they were unqualified to solve.",
  "Cryptography is the last remaining form of non-violent direct action.",
];

const qEl = document.getElementById('quoteTicker');
let qi = -1;
function nextQuote() {
  let ni = Math.floor(Math.random() * QUOTES.length);
  while (ni === qi) ni = Math.floor(Math.random() * QUOTES.length);
  qi = ni;
  qEl.style.opacity = 0;
  setTimeout(() => { qEl.textContent = `"${QUOTES[qi]}"`; qEl.style.opacity = 1; }, 500);
}
nextQuote();
setInterval(nextQuote, 12000);

// Keyboard shortcut: Ctrl+Shift+C to copy OTP
document.addEventListener('keydown', e => {
  if (e.ctrlKey && e.shiftKey && e.key === 'C') { e.preventDefault(); copyOTP(); }
});
</script>
</body>
</html>

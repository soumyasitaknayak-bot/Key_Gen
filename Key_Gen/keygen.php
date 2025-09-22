<?php

function generateOTP($secret, $timeSlice = null) {
    if ($timeSlice === null) {
        $timeSlice = floor(time() / 30);
    }
    // Base32 decode the secret key
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper($secret);
    $l = strlen($b32);
    $n = 0;
    $j = 0;
    $binary = '';
    for ($i = 0; $i < $l; $i++) {
        $n = ($n << 5) + strpos($alphabet, $b32[$i]);
        $j += 5;
        if ($j >= 8) {
            $j -= 8;
            $binary .= chr(($n & (0xFF << $j)) >> $j);
        }
    }
    $secretKey = $binary;
    
    // Pack the current time slice as a 64-bit binary string
    $binaryTimestamp = pack('N*', 0) . pack('N*', $timeSlice);
    
    // Hash the timestamp with the secret key
    $hash = hash_hmac('sha1', $binaryTimestamp, $secretKey, true);
    
    // Get the last 4 bits of the hash as an offset
    $offset = ord(substr($hash, -1)) & 0x0F;
    
    // Extract a 4-byte string from the hash starting at the offset
    // and convert it to a 31-bit integer
    $otp = (
        ((ord($hash[$offset]) & 0x7f) << 24 ) |
        ((ord($hash[$offset + 1]) & 0xff) << 16 ) |
        ((ord($hash[$offset + 2]) & 0xff) << 8 ) |
        (ord($hash[$offset + 3]) & 0xff)
    ) % 1000000; // The OTP is the last 6 digits
    
    // Pad the OTP with leading zeros if necessary
    return str_pad($otp, 6, '0', STR_PAD_LEFT);
}


$secret = isset($_POST['secret']) ? trim($_POST['secret']) : '';
$otp = '';
if ($secret) {
    // A simple validation for Base32 characters
    if (preg_match('/^[A-Z2-7]+=*$/', strtoupper($secret))) {
        $otp = generateOTP($secret);
    } else {
        // Handle invalid secret key input if necessary
        $otp = 'Invalid Key';
    }
}
?>
<!DOCTYPE html>
<html>
<head>
    <title>OTP Key Gen</title>
    <link rel="icon" href="assets/favicon.png" type="image/x-icon">
    <style>
        body {
            margin: 0;
            height: 100vh;
            background: url('assets/panda_background.jpeg') no-repeat center center/cover;
            display: flex;
            justify-content: center;
            align-items: center;
            font-family: 'Comic Sans MS', cursive, sans-serif;
            overflow: hidden;
        }
        .container-wrapper { position: relative; width: 350px; }
        .container {
            background: rgba(255, 255, 255, 0.2);
            backdrop-filter: blur(8px);
            padding: 25px;
            border-radius: 20px;
            text-align: center;
            color: white;
            width: 320px;
            box-shadow: 0 0 15px rgba(255, 165, 0, 0.6);
            border: 1px solid rgba(255, 255, 255, 0.3);
            position: relative;
            z-index: 2;
        }
        h2 { margin-bottom: 10px; font-size: 24px; text-shadow: 2px 2px 5px black; }
        input {
            width: 90%; padding: 10px; margin: 12px 0;
            border-radius: 8px; border: none; outline: none; font-size: 14px;
        }
        button {
            background: linear-gradient(90deg, orange, gold);
            padding: 10px 20px; color: white; border: none;
            cursor: pointer; border-radius: 8px; font-weight: bold;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.3);
            transition: 0.3s; margin: 5px;
        }
        button:hover { transform: scale(1.05); box-shadow: 0 6px 15px rgba(255,165,0,0.6); }
        .otp-box {
            margin-top: 15px; padding: 20px; border-radius: 50%;
            width: 200px; height: 200px;
            margin-left: auto; margin-right: auto; position: relative;
        }
        .otp-value {
            position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%);
            font-size: 32px;
            font-weight: bold; color: black; text-align: center;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .otp-value button {
            background: transparent;
            border: none;
            cursor: pointer;
            font-size: 20px;
            padding: 0 5px;
            vertical-align: middle;
            box-shadow: none;
        }
        .otp-value button:hover {
            transform: scale(1.1);
            box-shadow: none;
        }
        .progress-ring { transform: rotate(-90deg); }
        .progress-ring__circle {
            stroke: green;
            stroke-width: 8; fill: transparent; stroke-linecap: round;
            transition: stroke-dashoffset 1s linear, stroke 0.5s ease;
        }
        .timer-text { margin-top: 10px; font-size: 14px; color: #333; }

        /* --- STATIC VINES --- */
        .vine {
            position: absolute;
            width: 150px;
            opacity: 0.9;
            transform-origin: bottom center;
            z-index: 1;
        }
        .vine-left { left:-40px; bottom:-20px; transform:rotate(-15deg) scale(1); }
        .vine-right { right:-70px; bottom:-20px; transform:rotate(15deg) scale(1); }

        /* --- SMALLER PANDAS WITH RANDOM PATHS --- */
        .flying-panda { 
            position:absolute; 
            width: 50px;
            z-index:3; 
        }
        .flying-panda img {
            width: 100%;
            height: auto;
        }
        .panda1 { left: -10%; animation: flyPath1 15s linear infinite, bounce1 3s ease-in-out infinite alternate; }
        .panda2 { left: -10%; animation: flyPath2 18s linear infinite, bounce2 4s ease-in-out infinite alternate; }
        .panda3 { left: -10%; animation: flyPath3 20s linear infinite, bounce3 5s ease-in-out infinite alternate; }
        @keyframes bounce1{0%{transform:translateY(0)}50%{transform:translateY(-20px)}100%{transform:translateY(0)}}
        @keyframes bounce2{0%{transform:translateY(0)}50%{transform:translateY(-25px)}100%{transform:translateY(0)}}
        @keyframes bounce3{0%{transform:translateY(0)}50%{transform:translateY(-30px)}100%{transform:translateY(0)}}
        @keyframes flyPath1 { 0% { left: -10%; bottom: 10%; } 20% { left: 20%; bottom: 25%; } 40% { left: 40%; bottom: 15%; } 60% { left: 60%; bottom: 30%; } 80% { left: 80%; bottom: 20%; } 100% { left: 110%; bottom: 25%; } }
        @keyframes flyPath2 { 0% { left: -10%; bottom: 40%; } 25% { left: 25%; bottom: 55%; } 50% { left: 50%; bottom: 35%; } 75% { left: 75%; bottom: 60%; } 100% { left: 110%; bottom: 50%; } }
        @keyframes flyPath3 { 0% { left: -10%; bottom: 60%; } 20% { left: 20%; bottom: 70%; } 50% { left: 50%; bottom: 50%; } 80% { left: 80%; bottom: 75%; } 100% { left: 110%; bottom: 65%; } }
        
        /* --- NEW STYLES for Quotes and Creator Credit --- */

        /* Animation for the quote's glow effect */
        @keyframes quote-glow {
            0%, 100% { text-shadow: 2px 2px 4px black; }
            50% { text-shadow: 2px 2px 10px #FFD700, 0 0 12px #FFA500; }
        }

        #quote-display {
            position: absolute;
            bottom: 60px;
            width: 100%;
            text-align: center;
            color: white;
            font-size: 18px;
            font-style: normal;
            text-shadow: 2px 2px 4px black;
            padding: 0 20px;
            box-sizing: border-box;
            z-index: 10;
            transition: opacity 0.5s ease-in-out;
            animation: quote-glow 4s ease-in-out infinite;
        }
        
        /* UPDATED: More elegant style for the creator credit */
        .creator-credit {
            position: fixed;
            bottom: 15px;
            right: 20px;
            font-family: 'Georgia', 'Times New Roman', serif; /* A more elegant font */
            font-size: 16px;
            font-style: regular;
            color: rgba(255, 255, 255, 0.9);
            text-shadow: 1px 1px 3px rgba(0,0,0,0.7);
            z-index: 999;
        }

    </style>
</head>
<body>

<div class="container-wrapper">
    <img src="assets/vine_left.png" class="vine vine-left" alt="Left Vine">
    <img src="assets/vine_right.png" class="vine vine-right" alt="Right Vine">

    <div class="container">
        <h2>🐼 OTP Gen</h2>
        <form method="POST">
            <input id="secretInput" type="text" name="secret" placeholder="Enter your secret key"
                   value="<?php echo htmlspecialchars($secret); ?>" required>
            <br>
            <button type="button" onclick="pasteFromClipboard()">📋 Paste</button>
            <button type="submit">Start</button>
        </form>

        <?php if ($otp): ?>
        <div class="otp-box">
            <svg class="progress-ring" width="200" height="200">
                <circle class="progress-ring__circle" r="90" cx="100" cy="100"/>
            </svg>
            <div class="otp-value">
                <div id="otpValue"><?php echo $otp; ?></div>
                <button id="copyBtn" onclick="copyOTP()">📋</button>
            </div>
        </div>
        <div class="timer-text">⏳ Refreshing in <span id="countdown"></span>s</div>
        <?php endif; ?>
    </div>
</div>

<div class="flying-panda panda1"><img src="assets/panda1.png" alt="Flying Panda"></div>
<div class="flying-panda panda2"><img src="assets/panda2.png" alt="Flying Panda"></div>
<div class="flying-panda panda3"><img src="assets/panda3.png" alt="Flying Panda"></div>

<div id="quote-display"></div>

<div class="creator-credit">Yours truly, Soumya</div>

<script>
async function pasteFromClipboard() {
    try {
        const text = await navigator.clipboard.readText();
        document.getElementById("secretInput").value = text;
    } catch (err) {
        console.error("Clipboard read failed:", err);
    }
}

function copyOTP() {
    const otpValue = document.getElementById("otpValue").innerText;
    const copyButton = document.getElementById("copyBtn");
    navigator.clipboard.writeText(otpValue).then(() => {
        const originalContent = copyButton.innerHTML;
        copyButton.innerHTML = "✅";
        copyButton.disabled = true;
        setTimeout(() => {
            copyButton.innerHTML = originalContent;
            copyButton.disabled = false;
        }, 2000);
    }).catch(err => {
        console.error("Failed to copy OTP:", err);
    });
}

<?php if ($otp && $otp !== 'Invalid Key'): ?>
const secret = "<?php echo $secret; ?>";
const circle = document.querySelector('.progress-ring__circle');
const radius = circle.r.baseVal.value;
const circumference = 2 * Math.PI * radius;
circle.style.strokeDasharray = `${circumference} ${circumference}`;
circle.style.strokeDashoffset = 0;

let countdown = 30 - (Math.floor(Date.now() / 1000) % 30);

function setProgress(timeLeft) {
    const percent = timeLeft / 30;
    circle.style.strokeDashoffset = circumference * (1 - percent);

    if (timeLeft > 20) {
        circle.style.stroke = "green";
    } else if (timeLeft > 10) {
        circle.style.stroke = "orange";
    } else {
        circle.style.stroke = "red";
    }
}

function updateCountdown() {
    document.getElementById("countdown").innerText = countdown;
    setProgress(countdown);
    countdown--;
    if (countdown < 0) {
        refreshOTP();
        countdown = 29;
    }
}

function refreshOTP() {
    fetch(window.location.href, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: "secret=" + encodeURIComponent(secret)
    })
    .then(res => res.text())
    .then(html => {
        const parser = new DOMParser();
        const doc = parser.parseFromString(html, "text/html");
        const newOtpElement = doc.getElementById("otpValue");
        if (newOtpElement) {
            const newOtp = newOtpElement.innerText;
            document.getElementById("otpValue").innerText = newOtp;
        }
    });
}

updateCountdown();
setInterval(updateCountdown, 1000);
<?php endif; ?>

// --- Quote Rotation Logic ---
const quotes = [
    "The best way to predict the future is to create it.",
    "Believe you can and you're halfway there.",
    "The only way to do great work is to love what you do.",
    "Success is not final, failure is not fatal: it is the courage to continue that counts.",
    "Your time is limited, so don't waste it living someone else's life.",
    "The journey of a thousand miles begins with a single step.",
    "Strive not to be a success, but rather to be of value.",
    "The secret of getting ahead is getting started."
];

const quoteElement = document.getElementById('quote-display');
let currentQuoteIndex = -1;

function displayNewQuote() {
    let newQuoteIndex = Math.floor(Math.random() * quotes.length);
    // Ensure we don't show the same quote twice in a row
    while (newQuoteIndex === currentQuoteIndex) {
        newQuoteIndex = Math.floor(Math.random() * quotes.length);
    }
    currentQuoteIndex = newQuoteIndex;

    // Fade out, change text, fade in for a smooth transition
    quoteElement.style.opacity = 0;
    setTimeout(() => {
        quoteElement.innerText = `"${quotes[currentQuoteIndex]}"`;
        quoteElement.style.opacity = 1;
    }, 500); // Wait for fade-out to complete
}

// Display a quote immediately on load and then refresh every 10 seconds
displayNewQuote();
setInterval(displayNewQuote, 10000);

</script>

</body>
</html>
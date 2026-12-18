import re
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

# Predefined knowledge base for the interactive chatbot
CHATBOT_KNOWLEDGE = {
    "otp": {
        "keywords": ["otp", "one time password", "verification code", "pin", "cvv", "code"],
        "response": (
            "🔐 **OTP & Verification Code Scams:**\n"
            "Scammers often pose as bank officials, courier agents, or customer support and ask for an OTP to 'cancel a transaction', 'update KYC', or 'deliver a parcel'.\n\n"
            "**Golden Rule:** No legitimate bank, government agency, or delivery company will EVER ask for your OTP, PIN, or CVV over a call, SMS, or WhatsApp."
        )
    },
    "banking": {
        "keywords": ["bank", "kyc", "account blocked", "account suspended", "debit card", "credit card", "net banking", "pan card", "sbi", "hdfc", "icici"],
        "response": (
            "🏦 **Banking & KYC Fraud:**\n"
            "Fraudsters send alarming messages claiming your bank account or SIM card will be blocked within 24 hours unless you click a link to update your KYC or PAN details.\n\n"
            "**How to stay safe:** Never click links in SMS/WhatsApp messages for banking. Always use your bank's official mobile app or visit your home branch directly."
        )
    },
    "lottery": {
        "keywords": ["lottery", "prize", "won", "winner", "jackpot", "reward", "cashback", "lucky draw", "kbc", "gift"],
        "response": (
            "🎁 **Lottery & Fake Prize Scams:**\n"
            "If you receive a message saying you won a lottery, car, or huge cash prize you never entered, it is a scam. Fraudsters will demand a 'processing fee', 'tax', or 'customs duty' before releasing the prize.\n\n"
            "**Remember:** You never have to pay money to receive a genuine prize."
        )
    },
    "job": {
        "keywords": ["job", "work from home", "part time", "part-time", "earn daily", "hiring", "recruitment", "salary", "data entry", "like videos", "telegram task"],
        "response": (
            "💼 **Fake Job & Task Scams:**\n"
            "Scammers offer easy 'work-from-home' jobs (like rating hotels, liking YouTube videos, or simple data entry) promising ₹2,000–₹5,000 daily. Initially, they may pay a small amount to gain trust, then demand a 'security deposit' or 'registration fee' for bigger tasks.\n\n"
            "**Warning Sign:** Legitimate employers pay you—they never ask you to pay to get hired."
        )
    },
    "phishing": {
        "keywords": ["link", "phishing", "url", "click", "bit.ly", "tinyurl", "apk", "download", "form", "login", "website"],
        "response": (
            "🎣 **Phishing Links & Malicious APKs:**\n"
            "Phishing links lead to fake websites that look identical to real banks, shopping sites, or government portals to steal your passwords. Some scammers also send `.apk` files on WhatsApp (like fake wedding invites or challan receipts) that hack your phone.\n\n"
            "**Tip:** Never install `.apk` files sent via chat, and always check the exact spelling of website URLs."
        )
    },
    "payment": {
        "keywords": ["upi", "paytm", "gpay", "google pay", "phonepe", "qr", "qr code", "refund", "payment", "olx", "collect request", "money"],
        "response": (
            "💳 **UPI & Online Payment Fraud:**\n"
            "A very common trick on resale platforms (like OLX) is sending a QR code or a 'Collect Request' claiming you need to scan it or enter your UPI PIN to *receive* money.\n\n"
            "**Crucial Fact:** You ONLY enter your UPI PIN to **SEND** money—never to receive money!"
        )
    },
    "whatsapp": {
        "keywords": ["whatsapp", "hijack", "video call", "blackmail", "sextortion", "customs", "fedex", "parcel", "courier", "police", "digital arrest"],
        "response": (
            "📱 **WhatsApp & 'Digital Arrest' Scams:**\n"
            "Common WhatsApp frauds include:\n"
            "1. **Fake Courier/Police Calls:** Claiming an illegal parcel was found in your name and threatening 'digital arrest' on video call.\n"
            "2. **Account Hijacking:** Tricking you into sharing your 6-digit WhatsApp verification code.\n"
            "3. **Friend in Emergency:** Impersonating a friend/relative asking for urgent money.\n\n"
            "**Action:** Hang up immediately, never transfer money under fear, and enable Two-Step Verification on WhatsApp."
        )
    },
    "social": {
        "keywords": ["instagram", "facebook", "social media", "telegram", "crypto", "trading", "investment", "double", "influencer", "copyright", "blue tick"],
        "response": (
            "🌐 **Social Media & Investment Scams:**\n"
            "Watch out for fake investment/crypto groups on Telegram and Instagram promising guaranteed 2x–5x returns, fake brand collaboration links, or 'copyright violation' messages trying to steal your Instagram login.\n\n"
            "**Tip:** Turn on Two-Factor Authentication (2FA) on all social accounts and ignore 'get-rich-quick' schemes."
        )
    }
}

# Rule-based scam detection lexicon with risk weights and plain-English explanations
SCAM_PATTERNS = {
    "high_risk_keywords": {
        "words": [
            "otp", "one time password", "cvv", "upi pin", "atm pin", "netbanking password",
            "kyc", "account blocked", "account suspended", "account will be closed",
            "lottery", "jackpot", "won a prize", "kbc", "lucky winner",
            "registration fee", "processing fee", "security deposit", "customs duty",
            "digital arrest", "cyber cell", "illegal parcel", "fedex", "narcotics",
            "scan qr to receive", "enter pin to receive", ".apk", "apk file",
            "guaranteed return", "double your money"
        ],
        "weight": 4
    },
    "medium_risk_keywords": {
        "words": [
            "urgent", "immediately", "within 24 hours", "act now", "expires today",
            "last warning", "final notice", "click here", "click the link", "verify now",
            "update now", "claim now", "work from home", "part time job", "earn daily",
            "cashback", "refund", "free gift", "congratulations", "selected", "reward",
            "telegram", "whatsapp only", "crypto", "trading profit", "loan approved",
            "no documents", "electricity disconnected", "bill overdue"
        ],
        "weight": 2
    }
}


def get_chatbot_reply(user_message: str) -> str:
    """Matches user query against predefined scam awareness topics."""
    msg = user_message.lower().strip()

    if not msg:
        return "Please type a question about online scams, such as OTP fraud, fake jobs, UPI scams, or phishing links."

    # Greetings
    if any(greet == msg or msg.startswith(greet + " ") for greet in ["hi", "hello", "hey", "namaste", "good morning", "good evening"]):
        return (
            "Hello! 👋 I am **ScamShield**, your online scam awareness assistant.\n\n"
            "You can ask me about:\n"
            "• **OTP & Banking Scams**\n"
            "• **UPI & QR Code Fraud**\n"
            "• **Fake Job Offers**\n"
            "• **Phishing Links & APKs**\n"
            "• **Lottery & Prize Scams**\n"
            "• **WhatsApp & Social Media Scams**\n\n"
            "What would you like to learn about today?"
        )

    # Help / Menu request
    if any(word in msg for word in ["help", "topics", "what can you do", "menu", "options"]):
        return (
            "I can explain how common cyber frauds work and how to stay safe. Try asking:\n"
            "1. *How do OTP scams work?*\n"
            "2. *What is a fake job scam?*\n"
            "3. *How to identify phishing links?*\n"
            "4. *Explain UPI payment fraud.*\n"
            "5. *What are WhatsApp scams?*\n\n"
            "You can also scroll down to the **Check Suspicious Message** tool to scan a suspicious SMS, email, or WhatsApp text!"
        )

    # Match against scam categories (pick category with highest keyword hits)
    best_topic = None
    max_hits = 0

    for topic, data in CHATBOT_KNOWLEDGE.items():
        hits = sum(1 for kw in data["keywords"] if kw in msg)
        if hits > max_hits:
            max_hits = hits
            best_topic = topic

    if best_topic and max_hits > 0:
        return CHATBOT_KNOWLEDGE[best_topic]["response"]

    # Default fallback response
    return (
        "I am trained to help you understand common digital frauds. I didn't catch a specific scam category in your question, "
        "but try asking about **OTP scams, banking KYC fraud, lottery prizes, fake jobs, phishing links, UPI payments, WhatsApp scams, or social media fraud**.\n\n"
        "💡 *Tip:* If you received a suspicious text and want it checked, paste it into the **Check Suspicious Message** scanner below!"
    )


def analyze_message_text(text: str) -> dict:
    """Performs rule-based keyword and pattern analysis on a user-submitted message."""
    clean_text = text.strip()
    lower_text = clean_text.lower()

    detected_keywords = []
    reasons = []
    score = 0

    # 1. Check High-Risk Keywords
    for kw in SCAM_PATTERNS["high_risk_keywords"]["words"]:
        if kw in lower_text:
            detected_keywords.append(kw)
            score += SCAM_PATTERNS["high_risk_keywords"]["weight"]

    # 2. Check Medium-Risk Keywords
    for kw in SCAM_PATTERNS["medium_risk_keywords"]["words"]:
        if kw in lower_text and kw not in detected_keywords:
            detected_keywords.append(kw)
            score += SCAM_PATTERNS["medium_risk_keywords"]["weight"]

    # 3. Pattern Detection: URLs / Shortened Links
    url_pattern = re.compile(r'(https?://\S+|www\.\S+|bit\.ly/\S+|tinyurl\.com/\S+|t\.me/\S+)', re.IGNORECASE)
    urls_found = url_pattern.findall(clean_text)
    if urls_found:
        score += 3
        reasons.append("Contains an external or shortened web link, which scammers often use to direct victims to fake phishing pages.")
        for u in urls_found[:2]:
            if u not in detected_keywords:
                detected_keywords.append(u)

    # 4. Pattern Detection: Money / Currency amounts
    money_pattern = re.compile(r'(₹|rs\.?|inr|\$|usd|eur|£)\s?\d+([,\.]\d+)*', re.IGNORECASE)
    if money_pattern.search(clean_text):
        score += 2
        reasons.append("Mentions specific monetary amounts, rewards, or fees—a common hook in lottery, refund, and job scams.")

    # 5. Pattern Detection: Phone numbers in message body
    phone_pattern = re.compile(r'(\+91[\-\s]?)?[6-9]\d{9}')
    if phone_pattern.search(clean_text):
        score += 1
        reasons.append("Includes a personal mobile number urging you to call or message back outside official customer care channels.")

    # 6. Pattern Detection: Excessive urgency punctuation (e.g., !!!)
    if "!!!" in clean_text or clean_text.count("!") >= 3:
        score += 1
        reasons.append("Uses excessive exclamation marks to create artificial excitement or panic.")

    # Generate specific explanations based on detected keywords
    kw_set = set(detected_keywords)
    if kw_set & {"otp", "one time password", "cvv", "upi pin", "atm pin", "netbanking password"}:
        reasons.append("Asks for or references sensitive credentials (OTP/PIN/CVV) that legitimate organizations never request.")
    if kw_set & {"kyc", "account blocked", "account suspended", "account will be closed", "electricity disconnected", "bill overdue"}:
        reasons.append("Uses fear of account suspension or service disconnection to pressure you into acting without thinking.")
    if kw_set & {"urgent", "immediately", "within 24 hours", "act now", "expires today", "last warning", "final notice"}:
        reasons.append("Creates false urgency so you rush into clicking a link or sharing details before verifying.")
    if kw_set & {"lottery", "jackpot", "won a prize", "kbc", "lucky winner", "free gift", "cashback"}:
        reasons.append("Promises unexpected prizes, rewards, or cashback—classic bait used in advance-fee scams.")
    if kw_set & {"registration fee", "processing fee", "security deposit", "customs duty", "work from home", "part time job", "earn daily"}:
        reasons.append("Combines easy-income job promises or upfront fee demands, which are strong indicators of employment/advance-fee fraud.")
    if kw_set & {"digital arrest", "cyber cell", "illegal parcel", "fedex", "narcotics"}:
        reasons.append("Mimics law enforcement or courier authorities to intimidate victims—a hallmark of 'Digital Arrest' scams.")
    if kw_set & {".apk", "apk file"}:
        reasons.append("References an Android application package (.apk) file, which can install spyware or banking trojans on your phone.")

    # Determine Risk Level
    if score >= 6:
        risk_level = "HIGH RISK"
        risk_code = "high"
        risk_summary = "HIGH RISK – Multiple serious scam warning signs detected."
        recommendations = [
            "Do NOT click any links, download files, or call numbers mentioned in this message.",
            "Never share your OTP, UPI PIN, CVV, or passwords with anyone.",
            "Do not transfer any money, registration fee, or tax.",
            "Block the sender immediately and report the message on the National Cyber Crime Portal (cybercrime.gov.in) or call 1930 (India) / your local cyber helpline."
        ]
    elif score >= 2:
        risk_level = "MEDIUM RISK"
        risk_code = "medium"
        risk_summary = "MEDIUM RISK – Some suspicious patterns detected."
        recommendations = [
            "Pause and verify the sender through an official website or trusted customer care number.",
            "Avoid clicking links directly inside the message; open the official app or website manually.",
            "Never share personal or financial details unless you are 100% certain of the recipient's identity.",
            "Ask a tech-savvy friend, family member, or teacher for a second opinion before responding."
        ]
    else:
        risk_level = "LOW RISK"
        risk_code = "low"
        risk_summary = "LOW RISK – No obvious warning signs detected."
        if not reasons:
            reasons.append("No common scam keywords, urgent threats, or suspicious link patterns were matched in this text.")
        recommendations = [
            "Even if no obvious red flags appeared, always remain cautious with unexpected messages from unknown senders.",
            "Never share OTPs, passwords, or PINs even if a message appears polite or harmless.",
            "Verify any financial or personal request independently before taking action."
        ]

    # Remove duplicate reasons while preserving order
    unique_reasons = list(dict.fromkeys(reasons))

    return {
        "risk_level": risk_level,
        "risk_code": risk_code,
        "risk_summary": risk_summary,
        "detected_keywords": detected_keywords,
        "reasons": unique_reasons,
        "recommendations": recommendations,
        "disclaimer": (
            "Important Notice: This automated scan relies on keyword and pattern matching to provide an initial awareness warning only. "
            "It is NOT a verified fraud determination—a 'Low Risk' result does not guarantee a message is completely safe, and sophisticated scams may evade basic keyword checks."
        )
    }


@app.route("/")
def home():
    """Renders the main ScamShield web interface."""
    return render_template("index.html")


@app.route("/api/chat", methods=["POST"])
def chat():
    """API endpoint for the interactive ScamShield chatbot."""
    data = request.get_json(silent=True) or {}
    user_message = data.get("message", "")
    reply = get_chatbot_reply(user_message)
    return jsonify({"reply": reply})


@app.route("/api/check-message", methods=["POST"])
def check_message():
    """API endpoint for analyzing suspicious messages."""
    data = request.get_json(silent=True) or {}
    message_text = data.get("message", "").strip()

    if not message_text:
        return jsonify({"error": "Please paste or type a message before clicking Check Message."}), 400

    analysis = analyze_message_text(message_text)
    return jsonify(analysis)


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
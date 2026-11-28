"""
analyzer.py - Scam Checker ka dimaag (bina AI, bina paise).

analyze(text) ek message leta hai aur ek dict lautata hai:
    score, level, level_en, reasons, reasons_en, advice, advice_en
(Hinglish ke liye level/reasons/advice, English ke liye *_en)
"""
import re
from urllib.parse import urlparse

# ---------- Data (yahan naye patterns aasani se jod sakte ho) ----------

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy",
    "is.gd", "goo.gl", "shorturl.at", "tiny.cc",
}

SUSPICIOUS_TLDS = (
    ".xyz", ".top", ".click", ".icu", ".vip",
    ".cfd", ".sbs", ".buzz", ".monster", ".rest",
)

# brand keyword -> uske asli (official) domains
BRANDS = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "irctc": ["irctc.co.in"],
}

# Ye bade, jaane-pehchaane sites ke links par "link hai" wala shak nahi karte
TRUSTED_HOSTS = (
    "meet.google.com", "zoom.us", "teams.microsoft.com",
    "youtube.com", "youtu.be", "wikipedia.org",
)

URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|in|net|org|xyz|top|click|icu|vip|co|info|live|"
    r"shop|online|site|app|link|cfd|sbs|buzz|me|ly|gl)\b(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)

# "Do not share your OTP" jaise safe sentences hum pehle hata dete hain
SAFE_PHRASE_RE = re.compile(
    r"(?:do not|don't|dont|never|mat|kabhi na)\s+(?:share|disclose|give|tell|batao|batana)[^.\n]*",
    re.IGNORECASE,
)

UTILITY = r"(?:electricity|power|bijli|gas|water)"
CUT = r"(?:disconnect\w*|cut off|will be cut|katega|kat jayegi|kat jaayegi)"
PRESSURE = r"(?:tonight|today|immediately|urgent|within|hours|call|contact|officer|mobile number)"


# ---------- Helper functions ----------

def _has_any(text, words):
    """Kya text mein in mein se koi bhi shabd/phrase poora-poora hai?"""
    for w in words:
        if re.search(r"\b" + re.escape(w) + r"\b", text):
            return True
    return False


def _find_urls(text):
    urls = []
    for m in URL_RE.finditer(text):
        u = m.group(0).rstrip(".,);:!?'\"")
        if u:
            urls.append(u)
    return urls


def _get_host(url):
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        host = ""
    return host.lower()


def _is_ip(host):
    return re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) is not None


def _is_official(host, official_domains):
    return any(host == d or host.endswith("." + d) for d in official_domains)


def _is_trusted(host):
    """Jaane-pehchaane site ya kisi brand ki asli website?"""
    if any(host == d or host.endswith("." + d) for d in TRUSTED_HOSTS):
        return True
    return any(_is_official(host, official) for official in BRANDS.values())


def _brand_lookalike(host):
    """Agar host mein brand ka naam hai par woh uska asli domain nahi hai."""
    tokens = re.split(r"[.\-]", host)
    for brand, official in BRANDS.items():
        if any(t == brand or t.startswith(brand) for t in tokens):
            if not _is_official(host, official):
                return brand
    return None


# ---------- Main function ----------

def analyze(text):
    original = text or ""
    lowered = original.lower()
    # "do not share your OTP" jaisi line scam ka sign nahi hai, hata do
    cleaned = SAFE_PHRASE_RE.sub(" ", lowered)

    hits = []  # (weight, hinglish_reason, english_reason)

    def add(weight, hi, en):
        hits.append((weight, hi, en))

    # 1) Sensitive cheez maangna
    sensitive = ["otp", "pin", "upi pin", "cvv", "password", "card number",
                 "aadhaar", "aadhar", "pan number", "net banking"]
    ask_verbs = ["share", "send", "provide", "reply", "tell", "give",
                 "forward", "batao", "bhejo", "bhejiye", "dijiye", "bataiye"]
    # Asli ride/delivery app ka "OTP 4821 driver ko batao" wala message safe hai
    in_person_otp = (
        re.search(r"\b(?:otp|code)\b\s*(?:is|:)?\s*\d{4,6}\b", cleaned)
        and re.search(r"\bwith\s+(?:your\s+|the\s+)?(?:driver|rider|captain|"
                      r"delivery\s+(?:partner|agent|executive|person|boy))\b", cleaned)
    )
    if _has_any(cleaned, sensitive) and _has_any(cleaned, ask_verbs) and not in_person_otp:
        add(40,
            "Message OTP/PIN/password jaisi private cheez maang raha hai. "
            "Asli bank ya company ye kabhi nahi maangti.",
            "This message asks for private details like an OTP, PIN or password. "
            "A real bank or company never asks for these.")

    # 2) UPI se paise "receive" karne ke liye PIN
    if re.search(r"(?:receive|refund|cashback).{0,60}\bpin\b|\bpin\b.{0,60}(?:receive|refund|cashback)", cleaned):
        add(55,
            "Paise 'receive' karne ke liye PIN daalne ko bola ja raha hai. "
            "PIN sirf paise bhejte waqt lagta hai, paise aate waqt kabhi nahi.",
            "You are told to enter your PIN to receive money. "
            "A PIN is only needed to send money, never to receive it.")

    # 3) Jhooti urgency / dhamki
    if _has_any(cleaned, ["urgent", "urgently", "immediately", "last chance", "expire",
                          "expires", "expired", "within 24 hours", "turant", "abhi",
                          "aaj hi", "final notice", "act now"]):
        add(20,
            "Jaldbaazi ka dabaav hai (urgent / turant / expire). "
            "Scammer chahte hain ki aap soch na paao.",
            "It pressures you to act fast (urgent / immediately / expires). "
            "Scammers want you to act before you think.")

    # 4) KYC / account band hone ki dhamki
    if _has_any(cleaned, ["kyc", "account will be blocked", "account will be suspended",
                          "account has been blocked", "account suspended", "account blocked",
                          "account will be closed", "card will be blocked", "sim will be blocked"]):
        add(25,
            "KYC ya account block hone ki dhamki di ja rahi hai. "
            "Bank aise SMS se link bhejkar KYC nahi karwate.",
            "It threatens that your account will be blocked or asks for a KYC update. "
            "Banks don't ask for KYC through links in messages.")

    # 5) Lottery / inaam
    if (_has_any(cleaned, ["lottery", "you have won", "you won", "winner", "lucky draw",
                           "prize", "jeet gaye", "inaam"])
            or (_has_any(cleaned, ["congratulations"])
                and _has_any(cleaned, ["won", "claim", "lakh", "reward", "gift card", "voucher"]))):
        add(30,
            "Inaam ya lottery jeetne ki baat hai. Jo contest aapne bhara hi nahi, "
            "wahan se inaam nahi milta.",
            "It claims you won a prize or lottery. "
            "You can't win a contest you never entered.")

    # 6) Fake job / aasaan kamai
    if (_has_any(cleaned, ["work from home", "part time job", "part-time job", "earn daily",
                           "daily income", "per task", "no experience", "like youtube videos",
                           "earn per day", "ghar baithe kamao"])
            or re.search(r"earn\s+(?:rs\.?|inr|₹)?\s*\d+", cleaned)):
        add(30,
            "Aasaan kamai / ghar baithe job ka lalach hai. "
            "Aise offers aksar fraud hote hain.",
            "It promises easy money or a work-from-home job. "
            "Offers like this are often frauds.")

    # 7) Advance fee
    if _has_any(cleaned, ["registration fee", "processing fee", "advance payment",
                          "security deposit", "pay a fee", "clearance fee", "customs fee"]):
        add(25,
            "Pehle paise (fee/deposit) maange ja rahe hain. "
            "Asli job, loan ya inaam ke liye pehle paise nahi lagte.",
            "It asks you to pay a fee or deposit first. "
            "Real jobs, loans or prizes don't ask for money upfront.")

    # 8) Sarkari agency ka dar / digital arrest
    if _has_any(cleaned, ["digital arrest", "cbi", "narcotics", "customs department",
                          "cyber crime department", "trai", "arrest warrant", "police case"]):
        add(55,
            "Police/CBI/customs jaisi agency ke naam se dara rahe hain. "
            "Koi sarkari agency phone ya message pe 'digital arrest' nahi karti.",
            "It uses the name of the police, CBI or customs to scare you. "
            "No agency does a 'digital arrest' over a call or message.")

    # 8b) "Kisi ko mat batana / call pe bane raho" (digital arrest ka tareeka)
    # Dhyan do: ye `lowered` pe check hota hai, kyunki "do not tell" wali line `cleaned` se hat jaati hai.
    if _has_any(lowered, ["do not tell anyone", "don't tell anyone", "dont tell anyone",
                          "kisi ko mat batana", "kisi ko mat batao", "kisi ko na batayein",
                          "keep this secret", "stay on the call", "stay on the video call",
                          "do not disconnect the call", "don't disconnect the call"]):
        add(35,
            "Aapko kisi ko batane se roka ja raha hai ya call pe bane rehne ko bola ja raha hai. "
            "Ye 'digital arrest' scam ka tareeka hai.",
            "It tells you not to tell anyone or to stay on the call. "
            "This is a typical 'digital arrest' scam tactic.")

    # 8c) "Aapka number kisi illegal cheez se juda hai"
    if re.search(r"linked to (?:an?\s+)?(?:illegal|money laundering|fraud|crime|criminal)", cleaned):
        add(35,
            "Kaha ja raha hai ki aapka number/account kisi gair-kanooni kaam se juda hai. "
            "Ye dara ke paise ya jaankari lene ka tareeka hai.",
            "It says your number or account is linked to something illegal. "
            "Scammers use this fear to get money or information.")

    # 9) Remote-access app install karwana
    if _has_any(cleaned, ["anydesk", "teamviewer", "quicksupport", "apk", "remote access"]):
        add(40,
            "Koi app/APK install karne ya screen share karne ko bola ja raha hai. "
            "Isse scammer aapke phone/bank ko control kar sakta hai.",
            "It asks you to install an app/APK or share your screen. "
            "This can let a scammer take control of your phone or bank.")

    # 10) Parcel / courier ka bahana
    if _has_any(cleaned, ["parcel", "courier", "delivery failed", "redelivery",
                          "package held", "package on hold", "customs"]):
        add(15,
            "Parcel/courier ka bahana hai. Agar aapne kuch mangwaya hi nahi, "
            "toh ye fraud ho sakta hai.",
            "It uses a parcel or courier excuse. "
            "If you didn't order anything, this may be a fraud.")

    # 11) Loan ka lalach
    if _has_any(cleaned, ["instant loan", "pre-approved loan", "loan approved", "loan offer",
                          "no documents", "without cibil"]):
        add(20,
            "Turant loan ka offer hai. Fake loan apps aksar data chura lete hain "
            "aur dhamkaate hain.",
            "It offers an instant loan. "
            "Fake loan apps often steal data and then threaten people.")

    # 12) Bijli/gas/paani ka connection kat jaane ki dhamki
    if (re.search(UTILITY + r"[\s\S]{0,80}" + CUT, cleaned)
            or re.search(CUT + r"[\s\S]{0,80}" + UTILITY, cleaned)) \
            and re.search(PRESSURE, cleaned):
        add(35,
            "Bijli/gas/paani ka connection kat jaane ki dhamki hai. "
            "Asli company aise message mein number dekar turant call karne ko nahi kehti. "
            "Apne bill ki jaankari company ki official app ya website se dekho.",
            "It threatens to cut your electricity, gas or water connection. "
            "A real company doesn't ask you to call a number urgently. "
            "Check your bill on the official app or website.")

    # 13) "Galti se paise bhej diye, wapas kar do"
    if (re.search(r"(?:by mistake|galti se|accidentally|wrongly)[\s\S]{0,80}"
                  r"(?:return|send back|refund|wapas|vapas)", cleaned)
            or re.search(r"(?:return|send back|refund|wapas|vapas)[\s\S]{0,80}"
                         r"(?:by mistake|galti se|wrongly)", cleaned)):
        add(35,
            "Kaha ja raha hai ki 'galti se' paise bhej diye, wapas karo. "
            "Pehle apne bank statement mein dekho ki paise asal mein aaye bhi hain ya nahi.",
            "It says money was sent 'by mistake' and asks you to return it. "
            "First check your own bank statement to see if any money actually arrived.")

    # 13b) "Maa/papa/dost ka naya number, paise bhejo" (ghar wala ban ke thagi)
    if (_has_any(cleaned, ["new number", "naya number", "lost my phone", "phone lost",
                           "phone kho gaya", "phone toot gaya", "changed my number"])
            and re.search(r"(?:\brs\.?\s*\d|₹\s*\d|\binr\b|\brupees?\b|\bupi\b|\bgpay\b|"
                          r"\bphonepe\b|\bpaytm\b|\bpaise\b|\bmoney\b|\btransfer\b)", cleaned)):
        add(35,
            "Koi apna ban ke 'naya number' ya 'phone kho gaya' bolkar paise maang raha hai. "
            "Pehle us insaan ko uske purane number pe call karke confirm karo.",
            "Someone says they have a new number or lost their phone and asks for money. "
            "Call the person on their old number to confirm first.")

    # 14) Paisa nivesh / pakka munafa
    if ((_has_any(cleaned, ["guaranteed", "assured", "risk free", "risk-free",
                            "sure shot", "double your money"])
         and _has_any(cleaned, ["profit", "profits", "returns", "return", "income"])
         and _has_any(cleaned, ["invest", "investment", "trading", "crypto",
                                "forex", "bitcoin", "stock", "stocks"]))
            or re.search(r"\d+\s*(?:%|percent)\s*(?:profit|returns?)\s*"
                         r"(?:daily|per day|every day|weekly)", cleaned)):
        add(35,
            "Pakka/guaranteed munafe ka vaada hai. Share ya crypto mein koi bhi "
            "pakka munafa nahi de sakta, ye nivesh fraud ka bada sign hai.",
            "It promises guaranteed profit. No one can guarantee profit in shares or crypto, "
            "so this is a big sign of investment fraud.")

    # 15) Links
    urls = _find_urls(cleaned)
    untrusted = [u for u in urls if not _is_trusted(_get_host(u))]
    if untrusted:
        add(10,
            "Message mein link hai. Link pe click karne se pehle uska asli naam jaanch lo.",
            "The message has a link. Check the real website name before clicking.")
    seen_short = seen_tld = seen_ip = False
    brand_hit = None
    for u in urls:
        host = _get_host(u)
        if not host:
            continue
        if host in SHORTENERS:
            seen_short = True
        if host.endswith(SUSPICIOUS_TLDS):
            seen_tld = True
        if _is_ip(host):
            seen_ip = True
        b = _brand_lookalike(host)
        if b and not brand_hit:
            brand_hit = (b, host)
    if seen_short:
        add(25,
            "Chhota (shortened) link hai, jisme asli website chhupi rehti hai.",
            "It is a shortened link, which hides the real website.")
    if seen_tld:
        add(20,
            "Link ka ant ajeeb hai (.xyz, .top, .click jaisa), jo scam sites mein aam hai.",
            "The link ends in something unusual (.xyz, .top, .click), which is common on scam sites.")
    if seen_ip:
        add(30,
            "Link mein website ke naam ki jagah number (IP address) hai.",
            "The link uses a number (IP address) instead of a website name.")
    if brand_hit:
        add(35,
            f"Link mein '{brand_hit[0]}' ka naam hai par ye uski asli website nahi hai "
            f"({brand_hit[1]}). Ye nakli (lookalike) site ho sakti hai.",
            f"The link contains '{brand_hit[0]}' but it is not the official website "
            f"({brand_hit[1]}). It may be a fake lookalike site.")

    # ---------- Score aur level ----------
    score = min(100, sum(w for w, _, _ in hits))
    if score >= 55:
        level, level_en = "Khatarnak", "Dangerous"
        advice = [
            "Link pe click mat karo, koi jawab mat do, aur koi app install mat karo.",
            "OTP, PIN, password ya card ki details kisi ko mat batao.",
            "Agar paise ya data de diya hai, turant apne bank ko call karke card/account block karwao.",
            "India mein cyber fraud ki shikayat 1930 helpline ya cybercrime.gov.in pe karo.",
        ]
        advice_en = [
            "Don't click any link, don't reply, and don't install any app.",
            "Never share your OTP, PIN, password or card details with anyone.",
            "If you already sent money or data, call your bank right away to block your card/account.",
            "In India, report cyber fraud on the 1930 helpline or at cybercrime.gov.in.",
        ]
    elif score >= 25:
        level, level_en = "Shak wala", "Suspicious"
        advice = [
            "Is message pe bharosa karne se pehle ruk jao aur link pe click mat karo.",
            "Company ya bank se unki official app/website ya card ke peeche likhe number se khud contact karo.",
            "Kisi bade ya samajhdaar insaan ko dikha lo.",
        ]
        advice_en = [
            "Pause before trusting this message, and don't click the link.",
            "Contact the company or bank yourself through its official app, website or the number on your card.",
            "Show it to an older or trusted person.",
        ]
    else:
        level, level_en = "Kam risk", "Low risk"
        advice = [
            "Is message mein koi bada red flag nahi mila, par ye 100% guarantee nahi hai.",
            "Phir bhi, kisi ko OTP/PIN mat batao aur anjaan links pe dhyan se click karo.",
        ]
        advice_en = [
            "No major red flag was found in this message, but this is not a 100% guarantee.",
            "Still, never share your OTP/PIN, and be careful with unknown links.",
        ]

    return {
        "score": score,
        "level": level,
        "level_en": level_en,
        "reasons": [h for _, h, _ in hits],
        "reasons_en": [e for _, _, e in hits],
        "advice": advice,
        "advice_en": advice_en,
    }

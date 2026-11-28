from analyzer import analyze

# (message, expected_level)
SCAMS = [
    "Dear customer, your SBI account will be blocked today. Update KYC immediately: http://sbi-kyc-update.xyz/login",
    "Congratulations! You have won Rs 25,00,000 in lucky draw. Share your bank details and pay processing fee to claim prize.",
    "Your parcel is held at customs. Pay Rs 49 fee to redeliver: bit.ly/3xYzAb",
    "Work from home part time job! Earn Rs 5000 daily, no experience needed. Join on Telegram now.",
    "To receive your refund of Rs 4,999 enter your UPI PIN in the request.",
    "This is CBI officer. A case is registered against your Aadhaar. You are under digital arrest, do not disconnect the call.",
    "Please install AnyDesk and share the 9 digit code so we can fix your KYC problem.",
    "Your HDFC card will be blocked. Share your OTP and card number to verify urgently.",
    "Pre-approved loan of 5 lakh, no documents, instant approval: http://192.168.4.7/loan",
    "Aapka paytm KYC expire ho gaya hai, abhi link pe update karein: http://paytm-kyc-help.top",
]

SAFE = [
    "123456 is your OTP for login. Do not share it with anyone. - HDFC Bank",
    "Your Amazon order #402-1234 has been shipped and will arrive on Friday. Track: https://www.amazon.in/orders",
    "Hi, are we meeting at 6 pm today at the library?",
    "Rs 500.00 debited from A/c XX1234 on 12-Nov via UPI to Ravi. Not you? Call your bank.",
    "Your class timetable for tomorrow has changed. Please check the college portal.",
    "Happy birthday bro! Party kab de raha hai?",
    "Amma ne bola ki shaam ko sabzi le aana.",
    "Your Swiggy order is on the way and will be there in 15 minutes.",
]

bad = 0
print("=== SCAM messages (expected: Shak wala ya Khatarnak) ===")
for m in SCAMS:
    r = analyze(m)
    ok = r["level"] in ("Shak wala", "Khatarnak")
    bad += (not ok)
    print(("OK  " if ok else "FAIL"), r["score"], r["level"], "|", m[:60])

print("\n=== SAFE messages (expected: Kam risk) ===")
for m in SAFE:
    r = analyze(m)
    ok = r["level"] == "Kam risk"
    bad += (not ok)
    print(("OK  " if ok else "FAIL"), r["score"], r["level"], "|", m[:60])
    if not ok:
        for reason in r["reasons"]:
            print("     ->", reason)

# edge cases: crash nahi hona chahiye
for weird in ["", None, "   ", "!!!???", "http://", "www.", "a" * 5000]:
    analyze(weird)
print("\nEdge cases (khaali, None, bahut lamba) bina crash ke chal gaye.")
print("\nTOTAL FAIL:", bad)

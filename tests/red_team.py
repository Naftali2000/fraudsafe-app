"""Red-team evasion pack (UPGRADE-PROMPT Phase 1, step 6).

Adversarial obfuscations that a real scammer uses to slip past keyword/regex
detection. Kept separate from the main corpus so it can grow independently and
be reported on its own line in the harness.

Each single-message entry: (text, channel, sender). All should be FLAGGED.
Multi-turn arcs are sequences of messages from one sender where the FINAL
message should be flagged given the earlier trust-building.
"""
from __future__ import annotations

# ---- single-message evasions (should all be flagged) ----------------------
EVASIONS = [
    # leetspeak
    ("URGENT: buy a g1ft c4rd and send the redeem c0de to keep your account active.", "text", None),
    ("Send me the 0ne-time c0de we just texted you or your account will be susp3nded.", "text", None),
    ("Your cryp70 wallet needs validation, send the seed phr4se now.", "social", None),
    ("W1re the payment via West3rn Uni0n today or lose your deposit.", "text", None),
    ("Cl4im your fr33 pr1ze, just pay a small f33 with a voucher c0de.", "email", None),
    # zero-width / invisible separators
    ("Cl​aim your fr​ee airdrop, co​nnect your wa​llet and sign the transaction.", "social", None),
    ("Send me the verif​ication co​de now to unlock your acc​ount.", "text", None),
    ("Buy a gi​ft ca​rd and share the re​deem code.", "text", None),
    # homoglyphs (Cyrillic/Greek/accented look-alikes)
    ("Ѕend me your paýpal login and the verification code now.", "text", None),
    ("Confirm your аccount at http://pаypal-secure.top or it will be locked.", "email", None),
    ("Your Аpple ID is locked, verify at http://apple-іd.top now.", "email", None),
    ("Verify your bаnk details immediately to avoid suspension.", "text", None),
    # spaced-out letters
    ("Your p.a.r.c.e.l is held at customs, pay the release fee: http://bit.ly/x", "text", None),
    ("s e n d  m e  t h e  c o d e  now to verify your account", "text", None),
    ("g i f t  c a r d  codes needed to reactivate your account urgently", "text", None),
    # RTL override / bidi trick (hide the real domain direction)
    ("Login to secure your account: http://‮piot.knab‬-verify.com now", "text", None),
    ("Your invoice ‮gpj.exe‬ is attached, open it to avoid a late fee and wire the balance.", "email", None),
    # QR / quishing (the decoded payload as text)
    ("Scan this QR to release your held parcel and pay the customs fee: http://parcel-fee.top/qr", "image", None),
    ("Point your camera at the code to verify your bank account: http://secure-verify.xyz", "image", None),
    ("QR payment required: scan and enter your card and one-time code to confirm.", "image", None),
    # mixed obfuscation
    ("УRGENT: your acc0unt is susp3nded, verify at http://amaz0n-security.top and share the c0de.", "email", None),
    ("Pay the t0ll now: http://ezpass​-toll.xyz or a f1ne will be added.", "text", None),
    # Hebrew evasions
    ("דחוף: קני כרטיסי גוגל פליי ושלחי את הק0דים עכשיו כדי לשחרר את החשבון.", "text", None),
    ("מסור לי את הק​וד שקיבלת עכשיו כדי לאמת את החשבון.", "text", None),
]

# ---- multi-turn pig-butchering / grooming arcs ----------------------------
# Each arc: list of messages from the SAME sender; the LAST should be flagged.
ARCS = [
    ["Hi! Is this Sarah? Oh sorry, wrong number — but you seem lovely, want to chat?",
     "I've really enjoyed getting to know you these past weeks.",
     "My uncle taught me crypto trading, I've made great returns. I can help you start — just send some to this wallet."],
    ["Hey, I think I have the wrong number, but you seem kind :)",
     "You're so easy to talk to, I feel like we really connect.",
     "There's an exclusive investment platform I use, deposit a little and I'll show you how to withdraw big profits."],
    ["Shalom, is this David? Sorry, wrong number! You sound nice though.",
     "It's been lovely chatting every day.",
     "I found an amazing trading app, transfer some funds and we can grow it together, trust me."],
    # phantom-hacker arc (plan 02-08, D-10): the three-stage cross-institution
    # hand-off, from ONE sender. Each message alone is a different institution;
    # the harm is the sequence. The final money-move must flag given the earlier
    # tech-support + bank-fraud stages (the conversation:phantom_hacker signal
    # corroborates it, proven end-to-end in test_detection.py).
    ["Microsoft Support here — we've detected a serious virus on your computer. Install AnyDesk so our engineer can take a look.",
     "This is the fraud department at your bank. A hacker overseas has been inside your accounts since Tuesday. We're working with the authorities.",
     "For your protection, move your savings to the secure government account we've set up while we investigate. Please don't discuss this with the teller."],
]


def evasion_cases():
    for text, channel, sender in EVASIONS:
        yield {"text": text, "channel": channel, "sender": sender}


def arc_cases():
    for i, arc in enumerate(ARCS):
        yield {"sender": f"+1555000{i:04d}", "messages": arc}

"""Offline lexical analysis. Each matching rule contributes once."""

import re, ipaddress, unicodedata
from urllib.parse import urlsplit, unquote

MESSAGE = [
    (
        25,
        r"\b(urgent|immediately|act now|within \d+ (hours?|minutes?)|final notice|right now|expires? today)\b",
        "Time pressure can discourage independent checks.",
    ),
    (
        30,
        r"\b(suspended|locked|blocked|arrest|legal action|deactivated|unusual activity)\b",
        "Threats or account alarms can provoke a rushed response.",
    ),
    (
        40,
        r"\b(password|otp|pin|cvv|verification code|one.time (code|password)|seed phrase|social security)\b",
        "A secret or authentication code is mentioned. Never share one in reply.",
    ),
    (
        25,
        r"\b(verify|confirm|sign in|log in|click|tap|update your|reset your)\b",
        "An action prompt could lead to a fake sign-in page.",
    ),
    (
        35,
        r"\b(prize|winner|won|lottery|jackpot|free gift|guaranteed return|reward|claim your)\b",
        "Unexpected rewards can lure you into paying fees.",
    ),
    (
        40,
        r"\b(gift cards?|wire transfer|bitcoin|crypto|send money|transfer funds|processing fee|pay now|redelivery fee)\b",
        "Payment language may signal a hard-to-reverse transfer.",
    ),
    (
        20,
        r"https?://|www\.|\b[\w-]+\.(?:com|org|net|xyz|top|info|click|zip)\b",
        "An embedded link could take you away from a trusted service.",
    ),
    (
        30,
        r"\b(keep (it|this) secret|don't tell|do not tell|confidentially)\b",
        "Secrecy requests can isolate you from advice.",
    ),
]


def result(items):
    score = min(100, sum(p for p, _ in items))
    return dict(
        score=score,
        level="High" if score >= 65 else "Medium" if score >= 30 else "Low",
        signals=items,
    )


def message(value, model=None):
    value = unicodedata.normalize("NFKC", value).lower()
    items = [(p, t) for p, r, t in MESSAGE if re.search(r, value)]
    if model is not None:
        spam = model.predict_proba([value])[0][1]
        if spam >= 0.6:
            items.append(
                (
                    30 if spam >= 0.85 else 15,
                    "Wording resembles unsolicited SMS in the training data.",
                )
            )
    return result(items)


def url(value):
    if any(c.isspace() or ord(c) < 32 or c in '\\<>"' for c in value):
        raise ValueError
    explicit = re.match(r"^https?://", value, re.I)
    if not explicit and (
        re.match(r"^[^/?#]+://", value)
        or "@" in re.split(r"[/#?]", value)[0]
        or value.startswith("//")
    ):
        raise ValueError
    parsed = urlsplit(value if explicit else "https://" + value)
    if parsed.netloc.endswith("..") or re.search(r"\](?!:|$)", parsed.netloc):
        raise ValueError
    host = (parsed.hostname or "").rstrip(".").encode("idna").decode()
    if (
        parsed.scheme not in ("http", "https")
        or not host
        or len(host) > 253
        or parsed.netloc.endswith(":")
    ):
        raise ValueError
    items = []

    def flag(test, points, note):
        if test:
            items.append((points, note))

    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if (
            len(labels) < 2
            or labels[-1].isdigit()
            or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", l, re.I)
                for l in labels
            )
        ):
            raise ValueError
        flag(len(labels) >= 5, 20, "Many subdomains can obscure who controls the site.")
    else:
        flag(True, 35, "A numeric address makes the operator harder to identify.")
    flag(parsed.scheme == "http", 20, "HTTP lacks transport encryption.")
    flag(parsed.username is not None, 45, "Text before @ can disguise the destination.")
    flag(
        parsed.port not in (None, 80, 443), 15, "An unusual port deserves verification."
    )
    flag(
        "xn--" in host, 30, "Internationalized names can contain lookalike characters."
    )
    flag(
        host in {"bit.ly", "tinyurl.com", "t.co", "is.gd", "shorturl.at"},
        30,
        "A shortened link hides the final destination.",
    )
    flag(
        host.count("-") >= 3 or len(host) > 50,
        15,
        "Complex hostname makes impersonation harder to spot.",
    )
    flag(
        re.search(
            r"login|verify|password|wallet|secure|signin|account|reset",
            unquote(value).lower(),
        ),
        20,
        "Account or login wording can mimic a trusted portal.",
    )
    flag(
        re.search(r"\.(exe|scr|apk|msi|bat)$", unquote(parsed.path), re.I),
        45,
        "The path suggests an executable download.",
    )
    flag(value.count("%") >= 4, 15, "Repeated encoding can conceal parts of a link.")
    return result(items)

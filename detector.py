"""Rule-based URL risk analyzer.

This tool inspects URL text only. It does NOT visit the submitted website,
download content, execute scripts, or certify that a website is safe.
The scoring rules are educational heuristics, not a trained ML model.
"""
import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit, unquote

MAX_URL_LENGTH = 2048

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly",
    "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "goo.gl",
    "tiny.cc", "rb.gy", "t.ly",
}

# Whole-word matches only (so "supportive.com" does not match "support").
SUSPICIOUS_WORDS = {
    "login", "logon", "verify", "verification", "account", "update",
    "secure", "security", "password", "signin", "banking",
    "wallet", "payment", "confirm", "recover", "support", "billing",
    "suspended", "unlock",
}

# Words common in game-currency / cheat / pirated-download scams.
SCAM_WORDS = {
    "free", "hack", "hacks", "hacked", "cheat", "cheats", "generator",
    "giveaway", "robux", "vbucks", "gems", "coins", "unlimited",
    "crack", "cracked", "keygen", "mod", "apk", "claim", "reward",
}

# Sites that mainly distribute cracked / repacked ("free download") games. These
# installers are a common malware vector, so they are flagged even though the
# URL text itself looks clean. Extend this list as needed.
RISKY_GAME_DOWNLOAD_SITES = {
    "ankergames.net", "igg-games.com", "steamunlocked.net", "fitgirl-repacks.site",
    "skidrowreloaded.com", "oceanofgames.com", "gog-games.to", "dodi-repacks.site",
    "elamigos.site", "game3rb.com", "pcgamestorrents.com", "repack-games.com",
    "freegogpcgames.com", "gamesdrive.net", "cracked-games.org", "getfreegamez.net",
    "crohasit.com", "nosteamgames.ro", "the-eye.eu",
}

PIRACY_HOST_WORDS = {
    "repack", "repacks", "skidrow", "fitgirl", "codex", "warez", "torrent",
    "torrents", "cracked", "crack", "keygen", "nulled", "unlocked",
}

RISKY_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov",
    "country", "kim", "work", "loan", "men", "icu", "buzz", "rest",
    "support", "cam", "monster",
}

RISKY_EXTENSIONS = (
    ".exe", ".apk", ".msi", ".scr", ".bat", ".cmd", ".jar", ".vbs",
    ".dmg", ".iso", ".ps1", ".lnk",
)

# Legitimate registered domains for well-known brands (including popular game
# brands). A brand name appearing in any *other* domain is suspicious.
# Extend this table to cover more brands.
BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.in", "google.co.uk", "googleapis.com",
               "gstatic.com", "googleusercontent.com", "goo.gl", "youtube.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com",
                  "office.com", "xbox.com", "windows.com", "bing.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de",
               "amazonaws.com", "amazon.co.jp"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "outlook": {"outlook.com", "outlook.live.com", "office.com", "microsoft.com"},
    "roblox": {"roblox.com", "rbxcdn.com"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamstatic.com"},
    "steampowered": {"steampowered.com"},
    "steamcommunity": {"steamcommunity.com"},
    "epicgames": {"epicgames.com", "unrealengine.com", "fortnite.com"},
    "fortnite": {"fortnite.com", "epicgames.com"},
    "minecraft": {"minecraft.net", "mojang.com", "minecraftservices.com"},
    "discord": {"discord.com", "discord.gg", "discordapp.com", "discord.media"},
    "playstation": {"playstation.com", "sony.com"},
    "nintendo": {"nintendo.com", "nintendo.net"},
    "supercell": {"supercell.com", "supercell.net"},
    "riotgames": {"riotgames.com", "leagueoflegends.com", "valorant.com"},
    "blizzard": {"blizzard.com", "battle.net"},
    "anker": {"anker.com", "anker.in", "ankerjapan.com"},
}

# Multi-part public suffixes (small built-in list; no external dependency).
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.in", "net.in", "org.in", "ac.in", "gov.in", "co.jp", "com.br",
    "com.cn", "co.nz", "co.za", "com.mx", "com.sg", "com.tr", "com.hk",
}

LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})

_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
_SCHEME_NO_SLASHES_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):(?!\d+(?:[/?#]|$))")
_NUMERIC_PART_RE = re.compile(r"^(0x[0-9a-f]+|\d+)$", re.I)


def _is_ip(hostname):
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _is_obfuscated_ipv4(hostname):
    """Detect decimal / hex / octal / short IPv4 forms such as 3232235777."""
    parts = hostname.split(".")
    if not all(_NUMERIC_PART_RE.match(p) for p in parts):
        return False
    try:
        socket.inet_aton(hostname)
        return True
    except OSError:
        return False


def _registered_domain(host):
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _edit_distance_is_one(a, b):
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    for i in range(len(long_)):
        if long_[:i] + long_[i + 1:] == short:
            return True
    return False


def _tokens(text):
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def analyze_url(raw_url):
    """Return a structured, explainable risk assessment for a URL string."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return {"valid": False, "error": "Enter a URL to scan."}

    candidate = raw_url.strip()
    if len(candidate) > MAX_URL_LENGTH:
        return {"valid": False, "error": "URL is too long (maximum 2,048 characters)."}
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in candidate):
        return {"valid": False, "error": "The URL contains spaces or unsupported control characters."}

    # Reject non-web schemes (javascript:, data:, mailto:, file:...) with a clear message.
    if "://" not in candidate and _SCHEME_NO_SLASHES_RE.match(candidate):
        return {"valid": False, "error": "Only HTTP and HTTPS URLs can be analyzed."}

    # A hostname entered without a scheme is analyzed as HTTPS (not penalized for HTTP).
    assumed_scheme = "://" not in candidate
    to_parse = "https://" + candidate if assumed_scheme else candidate

    try:
        parts = urlsplit(to_parse)
        scheme = parts.scheme.lower()
        hostname = (parts.hostname or "").lower().rstrip(".")
        port = parts.port  # also validates malformed / out-of-range ports
    except ValueError:
        return {"valid": False, "error": "The URL format is invalid. Check its hostname and port."}

    if scheme not in {"http", "https"}:
        return {"valid": False, "error": "Only HTTP and HTTPS URLs can be analyzed."}
    if not hostname:
        return {"valid": False, "error": "Enter a complete domain (for example, example.com)."}

    is_ip = _is_ip(hostname)
    is_obf_ip = (not is_ip) and _is_obfuscated_ipv4(hostname)

    if not is_ip and not is_obf_ip:
        if "." not in hostname:
            return {"valid": False, "error": "Enter a complete domain (for example, example.com)."}
        try:
            ascii_host = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            return {"valid": False, "error": "The domain name could not be interpreted."}
        labels = ascii_host.split(".")
        if len(ascii_host) > 253 or not all(_LABEL_RE.match(l) for l in labels):
            return {"valid": False, "error": "The domain name contains invalid characters or labels."}
        tld = labels[-1]
        if not (tld.startswith("xn--") or (tld.isalpha() and len(tld) >= 2)):
            return {"valid": False, "error": "The domain ends with an invalid top-level domain."}
    else:
        ascii_host = hostname

    normalized = urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, parts.fragment))

    score = 0
    reasons = []

    def add(points, message):
        nonlocal score
        score += points
        reasons.append(f"+{points}: {message}")

    host = ascii_host
    decoded_rest = unquote(parts.path + " " + parts.query + " " + parts.fragment).lower()
    host_is_name = not (is_ip or is_obf_ip)
    reg_domain = _registered_domain(host) if host_is_name else host
    subdomain_part = host[: -len(reg_domain)].rstrip(".") if host_is_name else ""
    sld_label = reg_domain.split(".")[0] if host_is_name else ""

    trusted_brands = {b for b, doms in BRAND_DOMAINS.items() if reg_domain in doms}
    is_trusted = bool(trusted_brands)

    if host_is_name and reg_domain in RISKY_GAME_DOWNLOAD_SITES:
        add(40, "This domain is a known free game-download (cracked/pirated games) site. "
                "Such sites often bundle malware, adware or fake installers, and downloading "
                "paid games for free may be illegal.")
    elif host_is_name and set(_tokens(host)) & PIRACY_HOST_WORDS:
        add(20, "The hostname contains words associated with cracked/pirated software distribution.")

    if scheme != "https":
        add(10, "The URL uses HTTP rather than HTTPS. This alone does not prove phishing.")

    if is_ip:
        add(25, "The hostname is an IP address instead of a conventional domain.")
    elif is_obf_ip:
        add(35, "The hostname is an obfuscated (decimal/hex/octal) IP address.")

    if "@" in parts.netloc:
        add(25, "The URL contains an @ symbol in its authority section, which can obscure the destination.")
        if parts.username and "." in parts.username:
            add(10, "The text before the @ looks like a domain name, which is a common disguise technique.")

    if port is not None and port not in (80, 443):
        add(10, f"The URL uses a non-standard port ({port}).")

    if len(candidate) >= 100:
        add(10, "The URL is unusually long (100 or more characters).")
    elif len(candidate) >= 75:
        add(5, "The URL is relatively long (75 or more characters).")

    if host_is_name:
        if host.count(".") >= 4:
            add(10, "The hostname contains an unusually large number of subdomain levels.")

        if host.replace("xn--", "").count("-") >= 2:
            add(5, "The hostname contains multiple hyphens; inspect it carefully.")

        if reg_domain.rsplit(".", 1)[-1] in RISKY_TLDS:
            add(10, "The domain uses a top-level domain frequently abused in low-cost phishing campaigns.")

        if any(host == s or host.endswith("." + s) for s in SHORTENER_DOMAINS):
            add(15, "The domain is a known URL-shortening service, so the final destination is obscured.")

        if "xn--" in host or any(ord(c) > 127 for c in hostname):
            add(20, "The hostname uses punycode / non-ASCII characters, which can create visually deceptive domains.")

        # Brand impersonation: look-alike spellings, then brand names in unrelated domains.
        host_tokens = [t for t in re.split(r"[.\-]", host) if t]
        flagged_brands = set()
        for brand, domains in BRAND_DOMAINS.items():
            if reg_domain in domains:
                continue
            for token in host_tokens:
                if len(token) < 6 or token == brand:
                    continue
                normal = token.translate(LEET)
                if token != normal and normal == brand:
                    add(30, f"The hostname resembles the brand '{brand}' using look-alike characters ('{token}').")
                    flagged_brands.add(brand)
                    break
                if len(brand) >= 6 and _edit_distance_is_one(normal, brand):
                    add(25, f"The hostname looks like a misspelling of the brand '{brand}' ('{token}').")
                    flagged_brands.add(brand)
                    break

        for brand, domains in BRAND_DOMAINS.items():
            if brand in flagged_brands or reg_domain in domains or brand in trusted_brands:
                continue
            in_sub = any(t == brand or (len(brand) >= 6 and brand in t) for t in _tokens(subdomain_part))
            in_sld = any(t == brand or (len(brand) >= 6 and brand in t) for t in _tokens(sld_label))
            if in_sub and not in_sld:
                add(30, f"The brand name '{brand}' appears in a subdomain of an unrelated domain ({reg_domain}). Verify the real domain.")
                flagged_brands.add(brand)
            elif in_sld or in_sub:
                add(20, f"The domain contains the brand name '{brand}' but is not the brand's official domain.")
                flagged_brands.add(brand)
            if flagged_brands:
                break  # score a single brand mismatch once

    # Whole-word keyword checks (skipped for a recognized official brand domain).
    if not is_trusted:
        host_words = set(_tokens(host if host_is_name else ""))
        rest_words = set(_tokens(decoded_rest))
        host_hits = sorted(host_words & SUSPICIOUS_WORDS)
        path_hits = sorted((rest_words & SUSPICIOUS_WORDS) - set(host_hits))
        if host_hits:
            add(10, "The hostname contains account-related terms: " + ", ".join(host_hits[:5]) + ".")
        elif path_hits:
            add(5, "The URL path contains account-related terms: " + ", ".join(path_hits[:5]) + ".")

        scam_hits = sorted((host_words | rest_words) & SCAM_WORDS)
        if scam_hits and (len(scam_hits) >= 2 or host_words & SCAM_WORDS):
            add(10, "The URL contains wording common in game-currency, cheat or pirated-download scams: "
                    + ", ".join(scam_hits[:5]) + ".")

    path_only = parts.path.lower()
    if path_only.endswith(RISKY_EXTENSIONS):
        add(10, "The URL points directly to a downloadable program/installer file type.")

    if re.search(r"%[0-9a-fA-F]{2}", candidate):
        add(5, "The URL contains percent-encoded characters; inspect the decoded destination.")

    score = min(score, 100)
    if score >= 50:
        verdict = "High Risk"
        summary = "Several warning signs were detected. Do not enter credentials or payment details."
    elif score >= 25:
        verdict = "Suspicious"
        summary = "Some warning signs were detected. Verify the destination independently."
    else:
        verdict = "Low Risk"
        summary = "Few heuristic warning signs were detected. This is not proof that the site is safe."

    if not reasons:
        reasons.append("No configured warning rules were triggered.")
    if assumed_scheme:
        reasons.append("Note: no scheme was entered, so HTTPS was assumed for analysis.")

    return {
        "valid": True,
        "original_url": raw_url,
        "normalized_url": normalized,
        "hostname": host,
        "scheme": scheme,
        "risk_score": score,
        "verdict": verdict,
        "summary": summary,
        "reasons": reasons,
        "disclaimer": "Heuristic assessment only. PhishGuard does not visit the URL and cannot guarantee safety.",
    }

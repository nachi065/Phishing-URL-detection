"""Hand-curated word and domain lists used by the feature extractor.

These lists are written from general knowledge of how phishing URLs look,
not derived from the test data, so they do not leak test labels.
"""

# Words that often appear in phishing URLs (credential / payment lures).
SUSPICIOUS_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "logon", "verify", "verification",
    "secure", "security", "account", "update", "confirm", "banking", "bank",
    "password", "passwd", "credential", "wallet", "unlock", "suspend",
    "restore", "recover", "support", "billing", "invoice", "payment", "webscr",
    "ebayisapi", "auth", "authenticate", "validate", "alert", "limited",
    "refund", "claim", "reward", "bonus", "free", "gift", "prize", "kyc",
    "airdrop", "metamask", "seed", "token", "mfa", "otp", "helpdesk",
]

# Brands that phishers commonly impersonate. Seeing one of these OUTSIDE the
# registered domain (e.g. paypal.com.secure-check.xyz) is a strong signal.
BRANDS = [
    "paypal", "apple", "icloud", "microsoft", "office", "office365", "outlook",
    "hotmail", "live", "onedrive", "sharepoint", "amazon", "netflix", "google",
    "gmail", "facebook", "instagram", "whatsapp", "meta", "linkedin", "twitter",
    "ebay", "dhl", "fedex", "ups", "usps", "chase", "wellsfargo", "bankofamerica",
    "citi", "hsbc", "barclays", "santander", "sbi", "hdfc", "icici", "axis",
    "paytm", "phonepe", "emirates", "emiratesnbd", "adcb", "mashreq", "binance",
    "coinbase", "metamask", "blockchain", "steam", "roblox", "adobe", "dropbox",
    "docusign", "wetransfer", "yahoo", "aol", "att", "verizon", "spotify",
    "uniswap", "opensea", "trustwallet", "ledger", "aramex", "etisalat", "du",
    # official multi-word brand domains, so they are not counted as "brand mixed in"
    "hdfcbank", "icicibank", "axisbank", "onlinesbi", "sbicard", "paypalobjects",
]

# Public URL-shortening services.
SHORTENERS = {
    "bit.ly", "bitly.com", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly",
    "tiny.cc", "v.gd", "s.id", "shorte.st", "adf.ly", "bl.ink", "lnkd.in",
    "qrco.de", "u.to", "v.ht", "in.mt", "clck.ru", "soo.gd", "x.co", "y2u.be",
    "trib.al", "short.io", "surl.li", "urlz.fr", "2no.co", "gg.gg", "linktr.ee",
}

# Free web-hosting, site-builder, serverless and dynamic-DNS platforms where
# anyone can publish a page under a sub-domain. Legitimate brands rarely host
# their login pages here, but phishers do, because it is free and quick.
HOSTING_PLATFORMS = {
    "web.app", "firebaseapp.com", "repl.co", "replit.app", "replit.dev",
    "weebly.com", "weeblysite.com", "wixsite.com", "wix.com", "square.site",
    "godaddysites.com", "github.io", "gitlab.io", "netlify.app", "vercel.app",
    "herokuapp.com", "pages.dev", "workers.dev", "glitch.me", "ipfs.io",
    "dweb.link", "cf-ipfs.com", "cloudflare-ipfs.com", "fleek.co",
    "pantheonsite.io", "000webhostapp.com", "blogspot.com", "wordpress.com",
    "myportfolio.com", "mybluehost.me", "webwave.dev", "duckdns.org",
    "no-ip.com", "ddns.net", "hopto.org", "zapto.org", "ngrok.io", "ngrok-free.app",
    "azurewebsites.net", "windows.net", "web.core.windows.net", "appspot.com",
    "sites.google.com", "forms.gle", "page.link", "yolasite.com", "jimdosite.com",
    "strikingly.com", "carrd.co", "webflow.io", "tilda.ws", "bubbleapps.io",
    "framer.app", "framer.website", "onrender.com", "fly.dev", "surge.sh",
    "xsph.ru", "tw1.ru", "site123.me", "mystrikingly.com", "wcomhost.com",
    "translate.goog", "s3.amazonaws.com", "amazonaws.com", "r2.dev",
    "backblazeb2.com", "storage.googleapis.com", "firebasestorage.googleapis.com",
    # user-content areas of big platforms (file shares, forms, docs)
    "docs.google.com", "drive.google.com", "forms.office.com", "sharepoint.com",
    "onedrive.live.com", "1drv.ms", "dl.dropboxusercontent.com", "notion.site",
    "atwebpages.com", "freewebhostmost.com", "epizy.com", "rf.gd", "infinityfreeapp.com",
}

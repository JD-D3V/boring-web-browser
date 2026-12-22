// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/login_impersonation.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/scam/lookalike_brands.h"

namespace boring {

namespace {

using View = std::string_view;

constexpr size_t kMaxFieldBytes = 512;
constexpr size_t kMaxLogoAlts = 16;

struct BrandEntry {
  View name;
  View domain;
};

constexpr BrandEntry kBrands[] = {
#include "components/boring/scam/lookalike_brands.inc"
};

struct PairMapping {
  View key;
  View value;
};

// Everyday words in lookalike_brands.inc that frequently appear in legitimate
// login/checkout pages (e.g. "Hotel Booking Login", "Visa Application Login",
// "Office Portal", "Halifax Public Library"). These require either an explicit
// qualified brand phrase (e.g. "chase bank", "booking.com", "verified by visa")
// or multi-surface corroboration as a standalone brand identity.
constexpr View kEverydayWordBrands[] = {
    "blockchain", "booking",    "chase",   "discover", "exodus",
    "halifax",    "ledger",     "live",    "messenger", "nationwide",
    "norton",     "office",     "outlook", "phantom",  "rogers",
    "steam",      "stripe",     "target",  "uber",     "visa",
    "wise",       "zoom",
};

// Brands commonly displayed as accepted payment badges on merchant checkouts.
// Never trigger on logo/button mention alone on a generic checkout page.
constexpr View kPaymentNetworkBrands[] = {
    "afterpay", "alipay",          "americanexpress", "apple",
    "discover", "google",          "interac",         "klarna",
    "mastercard", "mercadopago",   "paypal",          "stripe",
    "venmo",    "visa",            "wechat",
};

// Human-friendly display labels for brands whose canonical key is multi-word,
// an acronym, or camel-cased.
constexpr PairMapping kDisplayNames[] = {
    {"abnamro", "ABN AMRO"},
    {"aliexpress", "AliExpress"},
    {"aliorbank", "Alior Bank"},
    {"americanexpress", "American Express"},
    {"anpost", "An Post"},
    {"anydesk", "AnyDesk"},
    {"auspost", "Australia Post"},
    {"axisbank", "Axis Bank"},
    {"bancochile", "Banco de Chile"},
    {"bancoestado", "BancoEstado"},
    {"bankid", "BankID"},
    {"bankofamerica", "Bank of America"},
    {"bendigobank", "Bendigo Bank"},
    {"bestbuy", "Best Buy"},
    {"bnpparibas", "BNP Paribas"},
    {"caixabank", "CaixaBank"},
    {"canadapost", "Canada Post"},
    {"capitalone", "Capital One"},
    {"cibc", "CIBC"},
    {"citibank", "Citibank"},
    {"commbank", "CommBank"},
    {"commerzbank", "Commerzbank"},
    {"consorsbank", "Consorsbank"},
    {"creditagricole", "Credit Agricole"},
    {"danskebank", "Danske Bank"},
    {"deutschebank", "Deutsche Bank"},
    {"deutschepost", "Deutsche Post"},
    {"digid", "DigiD"},
    {"docusign", "DocuSign"},
    {"doordash", "DoorDash"},
    {"ebay", "eBay"},
    {"etrade", "E*TRADE"},
    {"fedex", "FedEx"},
    {"finecobank", "FinecoBank"},
    {"gcash", "GCash"},
    {"github", "GitHub"},
    {"godaddy", "GoDaddy"},
    {"hdfcbank", "HDFC Bank"},
    {"homedepot", "Home Depot"},
    {"hrblock", "H&R Block"},
    {"hsbc", "HSBC"},
    {"icicibank", "ICICI Bank"},
    {"icloud", "iCloud"},
    {"ikea", "IKEA"},
    {"inpost", "InPost"},
    {"intesasanpaolo", "Intesa Sanpaolo"},
    {"kasikornbank", "Kasikornbank"},
    {"kucoin", "KuCoin"},
    {"laposte", "La Poste"},
    {"linkedin", "LinkedIn"},
    {"lloydsbank", "Lloyds Bank"},
    {"mbank", "mBank"},
    {"mcafee", "McAfee"},
    {"mercadolibre", "Mercado Libre"},
    {"mercadopago", "Mercado Pago"},
    {"metamask", "MetaMask"},
    {"mitid", "MitID"},
    {"mondialrelay", "Mondial Relay"},
    {"mufg", "MUFG"},
    {"myetherwallet", "MyEtherWallet"},
    {"natwest", "NatWest"},
    {"navyfederal", "Navy Federal"},
    {"nzpost", "NZ Post"},
    {"ocbc", "OCBC"},
    {"onedrive", "OneDrive"},
    {"opensea", "OpenSea"},
    {"pancakeswap", "PancakeSwap"},
    {"paypal", "PayPal"},
    {"paypay", "PayPay"},
    {"paytm", "Paytm"},
    {"phonepe", "PhonePe"},
    {"pkobp", "PKO Bank Polski"},
    {"pocztapolska", "Poczta Polska"},
    {"posteitaliane", "Poste Italiane"},
    {"postfinance", "PostFinance"},
    {"postnl", "PostNL"},
    {"postnord", "PostNord"},
    {"protonmail", "Proton"},
    {"rbcroyalbank", "RBC Royal Bank"},
    {"royalmail", "Royal Mail"},
    {"scotiabank", "Scotiabank"},
    {"singpost", "SingPost"},
    {"smbc", "SMBC"},
    {"societegenerale", "Societe Generale"},
    {"starlingbank", "Starling Bank"},
    {"swisspost", "Swiss Post"},
    {"teamviewer", "TeamViewer"},
    {"tiktok", "TikTok"},
    {"trustwallet", "Trust Wallet"},
    {"unicredit", "UniCredit"},
    {"usbank", "U.S. Bank"},
    {"usps", "USPS"},
    {"virginmoney", "Virgin Money"},
    {"wechat", "WeChat"},
    {"wellsfargo", "Wells Fargo"},
    {"westernunion", "Western Union"},
    {"whatsapp", "WhatsApp"},
    {"youtube", "YouTube"},
};

// Multi-word and well-known brand aliases mapped to canonical keys in
// lookalike_brands.inc. Every alias value MUST exist in kBrands.
// Each entry is matched on normalized word boundaries.
struct AliasEntry {
  View phrase;
  View brand_key;
  bool strong_qualifier;  // Qualifies an everyday-word brand on its own.
};

constexpr AliasEntry kBrandAliases[] = {
    {"abn amro", "abnamro", true},
    {"alior bank", "aliorbank", true},
    {"american express", "americanexpress", true},
    {"amex", "americanexpress", true},
    {"an post", "anpost", true},
    {"apple id", "apple", true},
    {"apple account", "apple", true},
    {"australia post", "auspost", true},
    {"axis bank", "axisbank", true},
    {"banco de chile", "bancochile", true},
    {"banco estado", "bancoestado", true},
    {"banco sabadell", "sabadell", true},
    {"bank of america", "bankofamerica", true},
    {"bendigo bank", "bendigobank", true},
    {"best buy", "bestbuy", true},
    {"blockchain com", "blockchain", true},
    {"blockchain wallet", "blockchain", true},
    {"bnp paribas", "bnpparibas", true},
    {"bofa", "bankofamerica", true},
    {"booking com", "booking", true},
    {"canada post", "canadapost", true},
    {"capital one", "capitalone", true},
    {"charles schwab", "schwab", true},
    {"chase bank", "chase", true},
    {"chase online", "chase", true},
    {"citi bank", "citibank", true},
    {"citigroup", "citibank", true},
    {"commonwealth bank", "commbank", true},
    {"credit agricole", "creditagricole", true},
    {"danske bank", "danskebank", true},
    {"deutsche bank", "deutschebank", true},
    {"deutsche post", "deutschepost", true},
    {"die post", "swisspost", true},
    {"discover bank", "discover", true},
    {"discover card", "discover", true},
    {"discover online", "discover", true},
    {"e trade", "etrade", true},
    {"exodus wallet", "exodus", true},
    {"facebook messenger", "messenger", true},
    {"fineco bank", "finecobank", true},
    {"google account", "google", true},
    {"google mail", "gmail", true},
    {"h r block", "hrblock", true},
    {"halifax bank", "halifax", true},
    {"halifax online", "halifax", true},
    {"hdfc bank", "hdfcbank", true},
    {"home depot", "homedepot", true},
    {"icici bank", "icicibank", true},
    {"impots gouv", "impots", true},
    {"intesa sanpaolo", "intesasanpaolo", true},
    {"jp morgan chase", "chase", true},
    {"jpmorgan chase", "chase", true},
    {"kasikorn bank", "kasikornbank", true},
    {"kbank", "kasikornbank", true},
    {"la poste", "laposte", true},
    {"la poste suisse", "swisspost", true},
    {"ledger live", "ledger", true},
    {"lloyds bank", "lloydsbank", true},
    {"mastercard id check", "mastercard", true},
    {"mastercard identity check", "mastercard", true},
    {"mercado libre", "mercadolibre", true},
    {"mercado pago", "mercadopago", true},
    {"microsoft 365", "microsoft", true},
    {"microsoft account", "microsoft", true},
    {"microsoft office", "office", true},
    {"microsoft outlook", "outlook", true},
    {"mizuho bank", "mizuho", true},
    {"mondial relay", "mondialrelay", true},
    {"mufg bank", "mufg", true},
    {"my ether wallet", "myetherwallet", true},
    {"nationwide bank", "nationwide", true},
    {"nationwide building society", "nationwide", true},
    {"navy federal", "navyfederal", true},
    {"new zealand post", "nzpost", true},
    {"norton 360", "norton", true},
    {"norton account", "norton", true},
    {"nortonlifelock", "norton", true},
    {"office 365", "office", true},
    {"outlook com", "outlook", true},
    {"outlook live", "outlook", true},
    {"outlook web", "outlook", true},
    {"paypal account", "paypal", true},
    {"phantom wallet", "phantom", true},
    {"pko bank polski", "pkobp", true},
    {"pko bp", "pkobp", true},
    {"poczta polska", "pocztapolska", true},
    {"poste italiane", "posteitaliane", true},
    {"postes canada", "canadapost", true},
    {"proton account", "protonmail", true},
    {"proton mail", "protonmail", true},
    {"rbc online", "rbcroyalbank", true},
    {"rbc royal bank", "rbcroyalbank", true},
    {"rogers bank", "rogers", true},
    {"rogers wireless", "rogers", true},
    {"royal bank of canada", "rbcroyalbank", true},
    {"royal mail", "royalmail", true},
    {"singapore post", "singpost", true},
    {"societe generale", "societegenerale", true},
    {"starling bank", "starlingbank", true},
    {"steam account", "steam", true},
    {"steam community", "steam", true},
    {"steam guard", "steam", true},
    {"stripe account", "stripe", true},
    {"stripe dashboard", "stripe", true},
    {"sumitomo mitsui", "smbc", true},
    {"swiss post", "swisspost", true},
    {"target circle", "target", true},
    {"target redcard", "target", true},
    {"transferwise", "wise", true},
    {"trust wallet", "trustwallet", true},
    {"u s bank", "usbank", true},
    {"u s postal service", "usps", true},
    {"uber account", "uber", true},
    {"uber eats", "uber", true},
    {"united states postal service", "usps", true},
    {"us bank", "usbank", true},
    {"us postal service", "usps", true},
    {"verified by visa", "visa", true},
    {"virgin money", "virginmoney", true},
    {"visa online", "visa", true},
    {"visa secure", "visa", true},
    {"wells fargo", "wellsfargo", true},
    {"western union", "westernunion", true},
    {"wise account", "wise", true},
    {"wise transfer", "wise", true},
    {"zoom meetings", "zoom", true},
    {"zoom workplace", "zoom", true},
};

// Official sibling and regional domains mapped to canonical brand keys (or
// shared corporate families). Visiting any of these domains (or a subdomain)
// while claiming that brand is ALWAYS legitimate.
constexpr PairMapping kBrandSiblingDomains[] = {
    // Microsoft family
    {"live.com", "microsoft"},
    {"microsoftonline.com", "microsoft"},
    {"office.com", "microsoft"},
    {"office365.com", "microsoft"},
    {"outlook.com", "microsoft"},
    {"hotmail.com", "microsoft"},
    {"skype.com", "microsoft"},
    {"xbox.com", "microsoft"},
    {"msn.com", "microsoft"},
    {"microsoft.com", "outlook"},
    {"live.com", "outlook"},
    {"office.com", "outlook"},
    {"office365.com", "outlook"},
    {"microsoftonline.com", "outlook"},
    {"microsoft.com", "office"},
    {"live.com", "office"},
    {"office365.com", "office"},
    {"microsoftonline.com", "office"},
    {"microsoft.com", "hotmail"},
    {"live.com", "hotmail"},
    {"outlook.com", "hotmail"},
    {"microsoft.com", "skype"},
    {"live.com", "skype"},
    // Google family
    {"google.com", "gmail"},
    {"google.com", "youtube"},
    {"gmail.com", "google"},
    {"youtube.com", "google"},
    {"withgoogle.com", "google"},
    {"google.co.uk", "google"},
    {"google.de", "google"},
    {"google.fr", "google"},
    {"google.ca", "google"},
    {"google.co.jp", "google"},
    // Apple family
    {"apple.com", "icloud"},
    {"icloud.com", "apple"},
    {"me.com", "apple"},
    {"me.com", "icloud"},
    // Meta family
    {"meta.com", "facebook"},
    {"fb.com", "facebook"},
    {"messenger.com", "facebook"},
    {"facebook.com", "messenger"},
    {"meta.com", "messenger"},
    {"meta.com", "instagram"},
    {"facebook.com", "instagram"},
    {"meta.com", "whatsapp"},
    {"facebook.com", "whatsapp"},
    // Amazon regional domains
    {"amazon.co.uk", "amazon"},
    {"amazon.de", "amazon"},
    {"amazon.fr", "amazon"},
    {"amazon.ca", "amazon"},
    {"amazon.co.jp", "amazon"},
    {"amazon.com.au", "amazon"},
    {"amazon.com.br", "amazon"},
    {"amazon.in", "amazon"},
    {"amazon.es", "amazon"},
    {"amazon.it", "amazon"},
    {"amazon.nl", "amazon"},
    {"amazon.se", "amazon"},
    {"amazon.pl", "amazon"},
    {"amazon.com.mx", "amazon"},
    {"amazon.sg", "amazon"},
    // PayPal / Venmo
    {"paypal.co.uk", "paypal"},
    {"paypal.de", "paypal"},
    {"paypal.fr", "paypal"},
    {"paypal.ca", "paypal"},
    {"paypal.com.au", "paypal"},
    {"paypal.me", "paypal"},
    {"paypal.com", "venmo"},
    // North America / UK / EU / APAC / LATAM bank & postal siblings
    {"jpmorgan.com", "chase"},
    {"jpmorganchase.com", "chase"},
    {"chase.ca", "chase"},
    {"bofa.com", "bankofamerica"},
    {"merrilledge.com", "bankofamerica"},
    {"citi.com", "citibank"},
    {"citibanamex.com", "banamex"},
    {"amex.com", "americanexpress"},
    {"rbc.com", "rbcroyalbank"},
    {"royalbank.com", "rbcroyalbank"},
    {"hsbc.co.uk", "hsbc"},
    {"hsbc.ca", "hsbc"},
    {"hsbc.com.hk", "hsbc"},
    {"hsbc.com.au", "hsbc"},
    {"hsbc.us", "hsbc"},
    {"barclays.com", "barclays"},
    {"barclaycard.co.uk", "barclays"},
    {"lloydsbank.co.uk", "lloydsbank"},
    {"natwest.co.uk", "natwest"},
    {"santander.co.uk", "santander"},
    {"santander.es", "santander"},
    {"santander.de", "santander"},
    {"santander.com.br", "santander"},
    {"monzo.me", "monzo"},
    {"revolut.eu", "revolut"},
    {"klarna.de", "klarna"},
    {"klarna.se", "klarna"},
    {"klarna.co.uk", "klarna"},
    {"deutschebank.de", "deutschebank"},
    {"commerzbank.com", "commerzbank"},
    {"sparkasse.at", "sparkasse"},
    {"raiffeisen.at", "raiffeisen"},
    {"bnpparibas.fr", "bnpparibas"},
    {"creditagricole.fr", "creditagricole"},
    {"rabobank.com", "rabobank"},
    {"nordea.se", "nordea"},
    {"nordea.fi", "nordea"},
    {"nordea.dk", "nordea"},
    {"nordea.no", "nordea"},
    {"swedbank.lt", "swedbank"},
    {"swedbank.lv", "swedbank"},
    {"swedbank.ee", "swedbank"},
    {"westpac.co.nz", "westpac"},
    {"clearpay.co.uk", "afterpay"},
    {"rakuten.com", "rakuten"},
    {"paytm.in", "paytm"},
    {"hdfcbank.co.in", "hdfcbank"},
    {"icicibank.co.in", "icicibank"},
    {"axisbank.co.in", "axisbank"},
    {"maybank.com", "maybank"},
    {"nubank.com.mx", "nubank"},
    {"nubank.com.co", "nubank"},
    {"itau.cl", "itau"},
    {"mercadopago.com.br", "mercadopago"},
    {"mercadopago.com.ar", "mercadopago"},
    {"mercadopago.com.mx", "mercadopago"},
    {"mercadolibre.com.ar", "mercadolibre"},
    {"mercadolibre.com.mx", "mercadolibre"},
    {"mercadolibre.cl", "mercadolibre"},
    {"mercadolibre.com.co", "mercadolibre"},
    {"desjardins.ca", "desjardins"},
    {"transferwise.com", "wise"},
    {"intuit.ca", "intuit"},
    {"turbotax.com", "intuit"},
    {"quickbooks.com", "intuit"},
    // Postal & tax siblings
    {"canadapost.ca", "canadapost"},
    {"royalmail.co.uk", "royalmail"},
    {"laposte.net", "laposte"},
    {"postnord.dk", "postnord"},
    {"postnord.no", "postnord"},
    {"postnord.fi", "postnord"},
    {"inpost.co.uk", "inpost"},
    {"inpost.it", "inpost"},
    {"correos.cl", "correos"},
    {"swisspost.ch", "swisspost"},
    {"bpost.cloud", "bpost"},
    {"fedex.ca", "fedex"},
    {"bankid.no", "bankid"},
    // Tech, retail, crypto, telecom siblings
    {"x.com", "twitter"},
    {"steamcommunity.com", "steam"},
    {"steampowered.com", "steam"},
    {"protonmail.com", "protonmail"},
    {"proton.me", "protonmail"},
    {"wal-mart.com", "walmart"},
    {"walmart.ca", "walmart"},
    {"ebay.co.uk", "ebay"},
    {"ebay.de", "ebay"},
    {"ebay.fr", "ebay"},
    {"ebay.ca", "ebay"},
    {"ebay.com.au", "ebay"},
    {"ebay.it", "ebay"},
    {"ebay.es", "ebay"},
    {"shopee.sg", "shopee"},
    {"shopee.co.id", "shopee"},
    {"shopee.co.th", "shopee"},
    {"shopee.vn", "shopee"},
    {"shopee.com.my", "shopee"},
    {"shopee.ph", "shopee"},
    {"shopee.com.br", "shopee"},
    {"costco.ca", "costco"},
    {"bestbuy.ca", "bestbuy"},
    {"homedepot.ca", "homedepot"},
    {"ikea.de", "ikea"},
    {"ikea.co.uk", "ikea"},
    {"adobelogin.com", "adobe"},
    {"adobe.io", "adobe"},
    {"docusign.net", "docusign"},
    {"force.com", "salesforce"},
    {"atlassian.net", "atlassian"},
    {"bitbucket.org", "atlassian"},
    {"discordapp.com", "discord"},
    {"discord.gg", "discord"},
    {"github.dev", "github"},
    {"githubusercontent.com", "github"},
    {"bitwarden.eu", "bitwarden"},
    {"fastmail.fm", "fastmail"},
    {"cloudflareaccess.com", "cloudflare"},
    {"nortonlifelock.com", "norton"},
    {"verizonwireless.com", "verizon"},
    {"comcast.net", "comcast"},
    {"xfinity.com", "comcast"},
    {"comcast.com", "xfinity"},
    {"telusmobility.com", "telus"},
    {"ubereats.com", "uber"},
    {"airbnb.co.uk", "airbnb"},
    {"airbnb.ca", "airbnb"},
    {"airbnb.de", "airbnb"},
    {"airbnb.fr", "airbnb"},
    {"expedia.co.uk", "expedia"},
    {"expedia.ca", "expedia"},
    {"yahoo.co.jp", "yahoo"},
    {"yahoo.co.uk", "yahoo"},
    {"binance.us", "binance"},
    {"binance.org", "binance"},
    {"coinbase.pro", "coinbase"},
    {"stripe.dev", "stripe"},
    {"myshopify.com", "shopify"},
    {"zoom.com", "zoom"},
};

// Generic words found in phishing domains that do NOT represent a real
// company's own brand identity.
constexpr View kGenericLureTokens[] = {
    "account",   "accounts",  "alert",     "app",       "apps",
    "auth",      "bank",      "banking",   "billing",   "card",
    "center",    "check",     "checkout",  "claim",     "client",
    "cloud",     "confirm",   "customer",  "delivery",  "express",
    "fee",       "form",      "help",      "home",      "host",
    "id",        "info",      "login",     "logon",     "mail",
    "member",    "mobile",    "my",        "net",       "notice",
    "online",    "order",     "package",   "page",      "pages",
    "panel",     "parcel",    "pay",       "payment",   "portal",
    "post",      "protect",   "recovery",  "redelivery","refund",
    "renew",     "reset",     "safe",      "secure",    "security",
    "server",    "service",   "services",  "shipping",  "shop",
    "sign",      "signin",    "site",      "store",     "support",
    "system",    "team",      "track",     "tracking",  "unlock",
    "update",    "user",      "validate",  "verify",    "verification",
    "wallet",    "web",       "webmail",   "workers",   "www",
};

// Free-hosting / tunnel suffixes frequently abused for credential phishing.
constexpr View kFreeHostingSuffixes[] = {
    "github.io",        "gitlab.io",          "pages.dev",
    "workers.dev",      "r2.dev",             "netlify.app",
    "vercel.app",       "web.app",            "firebaseapp.com",
    "appspot.com",      "azurewebsites.net",  "azurestaticapps.net",
    "herokuapp.com",    "onrender.com",       "fly.dev",
    "glitch.me",        "replit.app",         "surge.sh",
    "webflow.io",       "carrd.co",           "wixsite.com",
    "000webhostapp.com","duckdns.org",        "ngrok-free.app",
    "trycloudflare.com","user.fm",            "eth.limo",
};

// Auth/payment boilerplate tokens allowed alongside an everyday-word brand
// when checking if a title/heading claims ONLY that brand as its identity.
constexpr View kAuthAndPaymentBoilerplate[] = {
    "account",      "accounts",  "alert",        "app",
    "auth",         "authenticate", "authentication", "banking",
    "billing",      "business",  "card",         "cards",
    "center",       "centre",    "check",        "checkout",
    "client",       "com",       "confirm",      "confirmation",
    "continue",     "customer",  "dashboard",    "delivery",
    "details",      "enter",     "express",      "fee",
    "for",          "help",      "home",         "id",
    "identity",     "in",        "internet",     "into",
    "log",          "login",     "logon",        "manage",
    "member",       "mobile",    "my",           "net",
    "official",     "on",        "online",       "open",
    "order",        "package",   "page",         "parcel",
    "passcode",     "password",  "pay",          "payment",
    "payments",     "personal",  "pin",          "please",
    "portal",       "protect",   "protection",   "recovery",
    "redelivery",   "reschedule","reset",        "safe",
    "secure",       "security",  "service",      "services",
    "session",      "shipping",  "sign",         "signin",
    "sso",          "support",   "the",          "to",
    "track",        "tracking",  "transfer",     "unlock",
    "update",       "user",      "verification", "verify",
    "wallet",       "web",       "welcome",      "with",
    "your",
};

// Third-party reference prefixes ("sign in with Google", "powered by Stripe",
// "pay with PayPal", "connect your GitHub") that indicate an integration or
// comparison rather than first-party brand impersonation.
constexpr View kThirdPartyReferencePrefixes[] = {
    "sign in with",      "signin with",       "log in with",
    "login with",        "continue with",     "connect with",
    "connect your",      "link your",         "sync with",
    "import from",       "authorize with",    "authenticate with",
    "pay with",          "pay using",         "checkout with",
    "express checkout",  "powered by",        "payments by",
    "processed by",      "secured by",        "protected by",
    "hosted by",         "backed by",         "supported by",
    "we accept",         "accepted cards",    "download on",
    "get it on",         "follow us on",      "share on",
    "review of",         "compared to",       "alternative to",
    "integrate with",    "integration for",   "plugin for",
    "extension for",     "compatible with",   "works with",
    "built for",         "made for",          "connected to",
};

template <size_t N>
bool Contains(const View (&list)[N], View needle) {
  return std::find(std::begin(list), std::end(list), needle) != std::end(list);
}

char LowerAscii(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

std::string NormalizeHost(View host) {
  while (!host.empty() && (host.front() == ' ' || host.front() == '\t')) {
    host.remove_prefix(1);
  }
  while (!host.empty() &&
         (host.back() == ' ' || host.back() == '\t' || host.back() == '.')) {
    host.remove_suffix(1);
  }
  std::string out;
  out.reserve(host.size());
  for (char c : host) {
    out.push_back(LowerAscii(c));
  }
  return out;
}

bool HostIsOrSubdomainOf(View host, View domain) {
  if (host.empty() || domain.empty()) {
    return false;
  }
  if (host == domain) {
    return true;
  }
  return host.size() > domain.size() &&
         host.compare(host.size() - domain.size(), domain.size(), domain) ==
             0 &&
         host[host.size() - domain.size() - 1] == '.';
}

bool IsStrictSubdomainOf(View host, View suffix) {
  return host.size() > suffix.size() + 1 &&
         host.compare(host.size() - suffix.size(), suffix.size(), suffix) ==
             0 &&
         host[host.size() - suffix.size() - 1] == '.';
}

bool ParseIpv4Octets(View host, std::array<int, 4>* out) {
  if (host.empty()) {
    return false;
  }
  int idx = 0;
  size_t pos = 0;
  while (pos < host.size() && idx < 4) {
    size_t start = pos;
    int val = 0;
    while (pos < host.size() && IsAsciiDigit(host[pos])) {
      val = val * 10 + (host[pos] - '0');
      if (val > 255) {
        return false;
      }
      ++pos;
    }
    if (pos == start || pos - start > 3) {
      return false;
    }
    (*out)[idx++] = val;
    if (pos == host.size()) {
      break;
    }
    if (host[pos] != '.') {
      return false;
    }
    ++pos;
    if (pos == host.size()) {
      return false;
    }
  }
  return idx == 4 && pos == host.size();
}

bool IsPrivateOrLoopbackIpv4(const std::array<int, 4>& ip) {
  return ip[0] == 127 || ip[0] == 10 || ip[0] == 0 ||
         (ip[0] == 192 && ip[1] == 168) ||
         (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
         (ip[0] == 169 && ip[1] == 254) ||
         (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127);
}

bool IsLocalOrSafeDomain(View host, View registrable_domain) {
  if (host.empty()) {
    return true;
  }
  if (host == "localhost" || host == "::1" || host == "[::1]" ||
      HostIsOrSubdomainOf(host, "localhost")) {
    return true;
  }
  std::array<int, 4> ip{};
  if (ParseIpv4Octets(host, &ip)) {
    // Loopback, RFC1918 private LAN, CGNAT, and link-local addresses stay
    // exempt; public raw IPv4 hosts are NOT safe/local.
    return IsPrivateOrLoopbackIpv4(ip);
  }
  // Handle bracketed or bare IPv6 literals before the single-label dot check
  // so public IPv6 phishing hosts like [2001:db8::1] are inspected while
  // loopback, unspecified, link-local, and ULA IPv6 hosts stay exempt.
  View ipv6 = host;
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    ipv6 = host.substr(1, host.size() - 2);
  }
  if (ipv6.find(':') != View::npos) {
    if (ipv6 == "::1" || ipv6 == "::" || ipv6 == "0:0:0:0:0:0:0:1" ||
        ipv6 == "0:0:0:0:0:0:0:0") {
      return true;
    }
    // Unique Local (fc00::/7) and link-local (fe80::/10: fe8..feb).
    if (ipv6.size() >= 2 && ipv6[0] == 'f' &&
        (ipv6[1] == 'c' || ipv6[1] == 'd')) {
      return true;
    }
    if (ipv6.size() >= 3 && ipv6[0] == 'f' && ipv6[1] == 'e' &&
        (ipv6[2] == '8' || ipv6[2] == '9' || ipv6[2] == 'a' ||
         ipv6[2] == 'b')) {
      return true;
    }
    if (ipv6.starts_with("::ffff:")) {
      std::array<int, 4> mapped{};
      if (ParseIpv4Octets(ipv6.substr(7), &mapped)) {
        return IsPrivateOrLoopbackIpv4(mapped);
      }
    }
    return false;
  }
  if (host.find('.') == View::npos) {
    return true;  // Single-label intranet host.
  }
  static constexpr View kLocalAndSafeSuffixes[] = {
      "local",    "localhost", "internal", "lan",     "home",
      "home.arpa","arpa",      "intranet", "corp",    "localdomain",
      "gov",      "gov.uk",    "gov.au",   "gov.ca",  "gov.in",
      "gov.sg",   "gov.br",    "gov.za",   "gov.nz",  "gov.ie",
      "gouv.fr",  "gob.mx",    "gob.es",   "edu",     "edu.au",
      "edu.cn",   "edu.sg",    "edu.br",   "edu.hk",  "edu.tw",
      "ac.uk",    "ac.jp",     "ac.nz",    "ac.in",   "ac.kr",
      "mil",      "mil.uk",    "mil.au",
  };
  for (View suffix : kLocalAndSafeSuffixes) {
    if (HostIsOrSubdomainOf(host, suffix) ||
        HostIsOrSubdomainOf(registrable_domain, suffix)) {
      return true;
    }
  }
  return false;
}

bool IsFreeHostingOrRawIp(View host) {
  std::array<int, 4> ip{};
  if (ParseIpv4Octets(host, &ip)) {
    return true;
  }
  if (!host.empty() && host.front() == '[' && host.back() == ']' &&
      host.find(':') != View::npos) {
    return true;
  }
  for (View suffix : kFreeHostingSuffixes) {
    if (IsStrictSubdomainOf(host, suffix)) {
      return true;
    }
  }
  return false;
}

// Folds Latin diacritics in U+00C0..U+017F to plain lowercase ASCII so brands
// like "Crédit Agricole" or "Itaú" match cleanly.
char FoldLatinDiacritic(uint32_t cp) {
  static constexpr char kLatin1[] =
      "aaaaaaaceeeeiiiidnooooo-ouuuuy--"
      "aaaaaaaceeeeiiiidnooooo-ouuuuy-y";
  static constexpr char kLatinExtA[] =
      "aaaaaaccccccccddddeeeeeeeeeegggggggghhhhiiiiiiiiii--jjkkk"
      "llllllllllnnnnnnnnnoooooooorrrrrrssssssssttttttuuuuuuuuuuuu"
      "wwyyyzzzzzzs";
  if (cp >= 0xC0 && cp <= 0xFF) {
    const char c = kLatin1[cp - 0xC0];
    return c == '-' ? 0 : c;
  }
  if (cp >= 0x100 && cp <= 0x17F) {
    const char c = kLatinExtA[cp - 0x100];
    return c == '-' ? 0 : c;
  }
  return 0;
}

// Tokenizes UTF-8 text into lowercase ASCII alphanumeric words, folding Latin
// diacritics and ignoring zero-width characters.
std::vector<std::string> Tokenize(View raw) {
  if (raw.size() > kMaxFieldBytes) {
    raw = raw.substr(0, kMaxFieldBytes);
  }
  std::vector<std::string> tokens;
  std::string cur;

  auto flush = [&]() {
    if (!cur.empty()) {
      tokens.push_back(std::move(cur));
      cur.clear();
    }
  };

  for (size_t i = 0; i < raw.size();) {
    const unsigned char b0 = static_cast<unsigned char>(raw[i]);
    if (b0 < 0x80) {
      const char c = static_cast<char>(b0);
      if (IsAsciiAlpha(c) || IsAsciiDigit(c)) {
        cur.push_back(LowerAscii(c));
      } else {
        flush();
      }
      ++i;
      continue;
    }
    // UTF-8 2-byte sequence (Latin-1 / Latin Extended-A).
    if ((b0 & 0xE0) == 0xC0 && i + 1 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      if ((b1 & 0xC0) == 0x80) {
        const uint32_t cp =
            (static_cast<uint32_t>(b0 & 0x1F) << 6) | (b1 & 0x3F);
        if (cp == 0x00AD) {
          i += 2;  // Soft hyphen: skip without breaking word.
          continue;
        }
        const char folded = FoldLatinDiacritic(cp);
        if (folded != 0) {
          cur.push_back(folded);
        } else {
          flush();
        }
        i += 2;
        continue;
      }
    }
    // UTF-8 3-byte zero-width / BOM chars: skip transparently.
    if (b0 == 0xE2 && i + 2 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(raw[i + 2]);
      if ((b1 == 0x80 &&
           ((b2 >= 0x8B && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) ||
          (b1 == 0x81 && b2 >= 0xA0 && b2 <= 0xA9)) {
        i += 3;
        continue;
      }
    }
    if (b0 == 0xEF && i + 2 < raw.size() &&
        static_cast<unsigned char>(raw[i + 1]) == 0xBB &&
        static_cast<unsigned char>(raw[i + 2]) == 0xBF) {
      i += 3;
      continue;
    }
    flush();
    ++i;
  }
  flush();
  return tokens;
}

std::string JoinWithSpace(const std::vector<std::string>& tokens,
                          size_t from,
                          size_t count) {
  std::string out;
  for (size_t i = 0; i < count; ++i) {
    if (i > 0) {
      out.push_back(' ');
    }
    out.append(tokens[from + i]);
  }
  return out;
}

// Removes third-party integration/OAuth/checkout clauses ("sign in with
// google", "powered by stripe", "pay with paypal") from `tokens` so they never
// masquerade as first-party brand claims.
std::vector<std::string> ScrubThirdPartyClauses(
    const std::vector<std::string>& tokens) {
  if (tokens.empty()) {
    return {};
  }
  std::vector<bool> skip(tokens.size(), false);
  for (size_t i = 0; i < tokens.size(); ++i) {
    for (View prefix : kThirdPartyReferencePrefixes) {
      // Count words in prefix (2 or 3 words).
      const size_t sp1 = prefix.find(' ');
      const size_t sp2 =
          sp1 == View::npos ? View::npos : prefix.find(' ', sp1 + 1);
      const size_t word_count =
          sp1 == View::npos ? 1 : (sp2 == View::npos ? 2 : 3);
      if (i + word_count > tokens.size()) {
        continue;
      }
      if (JoinWithSpace(tokens, i, word_count) == prefix) {
        // Skip the prefix plus up to 3 following brand/object tokens.
        const size_t end = std::min(tokens.size(), i + word_count + 3);
        for (size_t k = i; k < end; ++k) {
          skip[k] = true;
        }
        break;
      }
    }
  }
  std::vector<std::string> cleaned;
  cleaned.reserve(tokens.size());
  for (size_t i = 0; i < tokens.size(); ++i) {
    if (!skip[i]) {
      cleaned.push_back(tokens[i]);
    }
  }
  return cleaned;
}

const BrandEntry* FindBrandByKey(View key) {
  for (const BrandEntry& entry : kBrands) {
    if (entry.name == key) {
      return &entry;
    }
  }
  return nullptr;
}

bool IsOfficialDomainForBrand(View host,
                              View registrable_domain,
                              const BrandEntry& brand) {
  if (HostIsOrSubdomainOf(host, brand.domain) ||
      HostIsOrSubdomainOf(registrable_domain, brand.domain)) {
    return true;
  }
  for (const PairMapping& sibling : kBrandSiblingDomains) {
    if (sibling.value == brand.name &&
        (HostIsOrSubdomainOf(host, sibling.key) ||
         HostIsOrSubdomainOf(registrable_domain, sibling.key))) {
      return true;
    }
  }
  return false;
}

bool IsProxyShowingBrand(View host,
                         View registrable_domain,
                         const BrandEntry& brand) {
  if (ShowsSite(host, registrable_domain, brand.domain)) {
    return true;
  }
  for (const PairMapping& sibling : kBrandSiblingDomains) {
    if (sibling.value == brand.name &&
        ShowsSite(host, registrable_domain, sibling.key)) {
      return true;
    }
  }
  return false;
}

struct FieldBrandHit {
  View brand_key;
  bool qualified = false;   // Matched explicit multi-word / domain alias.
  bool standalone = false;  // Entire field is brand + auth/payment boilerplate.
};

bool AllRemainingAreBoilerplate(const std::vector<std::string>& tokens,
                                size_t match_start,
                                size_t match_len) {
  if (tokens.size() > match_len + 6) {
    return false;
  }
  for (size_t i = 0; i < tokens.size(); ++i) {
    if (i >= match_start && i < match_start + match_len) {
      continue;
    }
    if (!Contains(kAuthAndPaymentBoilerplate, tokens[i])) {
      return false;
    }
  }
  return true;
}

// Extracts candidate brand claims from one scrubbed token list.
std::vector<FieldBrandHit> MatchBrandsInTokens(
    const std::vector<std::string>& tokens) {
  std::vector<FieldBrandHit> hits;
  if (tokens.empty()) {
    return hits;
  }

  auto record = [&](View key, bool qualified, bool standalone) {
    for (FieldBrandHit& existing : hits) {
      if (existing.brand_key == key) {
        existing.qualified = existing.qualified || qualified;
        existing.standalone = existing.standalone || standalone;
        return;
      }
    }
    hits.push_back(FieldBrandHit{key, qualified, standalone});
  };

  // 1. Explicit multi-word & qualified brand aliases (up to 4 words).
  for (size_t i = 0; i < tokens.size(); ++i) {
    for (size_t len = 1; len <= 4 && i + len <= tokens.size(); ++len) {
      const std::string phrase = JoinWithSpace(tokens, i, len);
      for (const AliasEntry& alias : kBrandAliases) {
        if (phrase == alias.phrase) {
          const bool standalone = AllRemainingAreBoilerplate(tokens, i, len);
          record(alias.brand_key, alias.strong_qualifier, standalone);
        }
      }
    }
  }

  // 2. Direct single-token and 2..3-token joined brand matches against all 242
  //    entries in lookalike_brands.inc (e.g. "wells" + "fargo" -> "wellsfargo",
  //    "bank" + "of" + "america" -> "bankofamerica").
  for (size_t i = 0; i < tokens.size(); ++i) {
    std::string joined;
    for (size_t len = 1; len <= 3 && i + len <= tokens.size(); ++len) {
      joined.append(tokens[i + len - 1]);
      if (joined.size() < 4) {
        continue;
      }
      if (const BrandEntry* brand = FindBrandByKey(joined)) {
        const bool is_multi_word = len >= 2;
        const bool standalone = AllRemainingAreBoilerplate(tokens, i, len);
        // Check if followed by the brand's TLD token (e.g. "booking" "com").
        bool has_domain_suffix = false;
        if (i + len < tokens.size()) {
          const size_t dot = brand->domain.find('.');
          if (dot != View::npos) {
            const View tld_first =
                brand->domain.substr(dot + 1,
                                     brand->domain.find('.', dot + 1) - dot - 1);
            if (tokens[i + len] == tld_first) {
              has_domain_suffix = true;
            }
          }
        }
        record(brand->name, is_multi_word || has_domain_suffix, standalone);
      }
    }
  }

  return hits;
}

// Extracts the site's own distinctive label from `registrable_domain` (empty if
// generic phishing words or free hosting).
std::string DistinctiveOwnDomainLabel(View registrable_domain) {
  const size_t dot = registrable_domain.find('.');
  const View first_label =
      dot == View::npos ? registrable_domain : registrable_domain.substr(0, dot);
  std::vector<std::string> parts = Tokenize(first_label);
  if (parts.empty()) {
    return {};
  }
  bool any_non_generic = false;
  std::string joined;
  for (const std::string& p : parts) {
    joined.append(p);
    if (p.size() >= 4 && !Contains(kGenericLureTokens, p)) {
      any_non_generic = true;
    }
  }
  if (!any_non_generic || joined.size() < 4 ||
      Contains(kGenericLureTokens, joined)) {
    return {};
  }
  return joined;
}

bool HostHasPhishingLureWord(View host) {
  const std::vector<std::string> parts = Tokenize(host);
  for (const std::string& p : parts) {
    if (p == "login" || p == "signin" || p == "verify" || p == "verification" ||
        p == "secure" || p == "security" || p == "account" || p == "update" ||
        p == "confirm" || p == "billing" || p == "parcel" || p == "delivery" ||
        p == "redelivery" || p == "tracking" || p == "wallet" || p == "unlock" ||
        p == "recovery" || p == "portal" || p == "auth" || p == "banking") {
      return true;
    }
  }
  return false;
}

bool OwnBrandAppearsInTokens(const std::vector<std::string>& tokens,
                             View own_label) {
  if (own_label.size() < 4 || tokens.empty()) {
    return false;
  }
  for (size_t i = 0; i < tokens.size(); ++i) {
    std::string joined;
    for (size_t len = 1; len <= 3 && i + len <= tokens.size(); ++len) {
      joined.append(tokens[i + len - 1]);
      if (joined == own_label) {
        return true;
      }
    }
  }
  return false;
}

std::string SanitizeDisplayHost(View site) {
  std::string out;
  out.reserve(std::min<size_t>(site.size(), 128));
  for (char c : site) {
    if (out.size() >= 128) {
      break;
    }
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
        c == '-' || c == ':' || c == '[' || c == ']') {
      out.push_back(c);
    }
  }
  return out;
}

struct BrandScore {
  int score = 0;
  int primary_hits = 0;
  int total_surfaces = 0;
  bool has_qualified_hit = false;
  bool has_standalone_primary = false;
};

}  // namespace

std::string DisplayNameForBrandKey(View brand_key) {
  for (const PairMapping& row : kDisplayNames) {
    if (row.key == brand_key) {
      return std::string(row.value);
    }
  }
  if (brand_key.empty()) {
    return {};
  }
  std::string pretty(brand_key);
  if (pretty[0] >= 'a' && pretty[0] <= 'z') {
    pretty[0] = static_cast<char>(pretty[0] - 'a' + 'A');
  }
  return pretty;
}

LoginImpersonationVerdict DetectLoginImpersonation(
    const LoginImpersonationSignals& signals) {
  LoginImpersonationVerdict verdict;

  // 1. Require structural presence of visible password or payment-card inputs.
  if (!signals.has_password_field && !signals.has_payment_field) {
    return verdict;
  }

  // 2. Browser-level and built-in exemptions (zero FP on official, top-10k,
  //    engaged, local/LAN, safe-TLD, and proxy/translator sites).
  if (signals.is_top_domain || signals.is_engaged_site ||
      signals.is_safe_or_local || signals.is_proxy_or_translator) {
    return verdict;
  }

  const std::string host = NormalizeHost(signals.host);
  const std::string reg_domain = signals.registrable_domain.empty()
                                     ? host
                                     : NormalizeHost(signals.registrable_domain);
  if (host.empty() || reg_domain.empty() ||
      IsLocalOrSafeDomain(host, reg_domain)) {
    return verdict;
  }

  const std::vector<std::string> title_tokens =
      ScrubThirdPartyClauses(Tokenize(signals.title));
  const std::vector<std::string> og_tokens =
      ScrubThirdPartyClauses(Tokenize(signals.og_site_name));
  const std::vector<std::string> heading_tokens =
      ScrubThirdPartyClauses(Tokenize(signals.primary_heading));
  const std::vector<std::string> form_tokens =
      ScrubThirdPartyClauses(Tokenize(signals.form_heading));
  const std::vector<std::string> submit_tokens =
      ScrubThirdPartyClauses(Tokenize(signals.submit_text));

  const std::string own_label =
      IsFreeHostingOrRawIp(host) ? std::string()
                                 : DistinctiveOwnDomainLabel(reg_domain);
  const bool own_brand_in_primary =
      !own_label.empty() &&
      (OwnBrandAppearsInTokens(title_tokens, own_label) ||
       OwnBrandAppearsInTokens(og_tokens, own_label) ||
       OwnBrandAppearsInTokens(heading_tokens, own_label));

  std::map<View, BrandScore> scores;

  auto score_surface = [&](const std::vector<std::string>& tokens,
                           int base_weight,
                           bool is_primary_surface) {
    const std::vector<FieldBrandHit> hits = MatchBrandsInTokens(tokens);
    // If a single surface mentions 2+ unrelated brands (e.g. a comparison or
    // multi-provider page), ignore it for impersonation scoring.
    if (hits.size() >= 2) {
      return;
    }
    for (const FieldBrandHit& hit : hits) {
      const bool everyday = Contains(kEverydayWordBrands, hit.brand_key);
      // Everyday words need either explicit qualification ("chase bank",
      // "booking.com") or a standalone identity ("Chase Sign In") to count
      // with full weight.
      int weight = base_weight;
      if (everyday && !hit.qualified && !hit.standalone) {
        continue;
      }
      if (everyday && !hit.qualified && hit.standalone) {
        weight = std::min(weight, 2);
      }
      BrandScore& st = scores[hit.brand_key];
      st.score += weight;
      ++st.total_surfaces;
      if (is_primary_surface) {
        ++st.primary_hits;
        if (hit.standalone) {
          st.has_standalone_primary = true;
        }
      }
      if (hit.qualified) {
        st.has_qualified_hit = true;
      }
    }
  };

  score_surface(title_tokens, 3, /*is_primary_surface=*/true);
  score_surface(og_tokens, 3, /*is_primary_surface=*/true);
  score_surface(heading_tokens, 3, /*is_primary_surface=*/true);
  score_surface(form_tokens, 3, /*is_primary_surface=*/true);
  score_surface(submit_tokens, 2, /*is_primary_surface=*/false);

  // Score logo <img alt> entries only when they point to a single consistent
  // brand (multi-brand badge strips like Visa + Mastercard + PayPal are normal
  // merchant checkouts and never count).
  std::set<View> logo_brands;
  std::map<View, bool> logo_qualified;
  const size_t logo_limit = std::min(signals.logo_alts.size(), kMaxLogoAlts);
  for (size_t i = 0; i < logo_limit; ++i) {
    const std::vector<std::string> logo_tokens =
        ScrubThirdPartyClauses(Tokenize(signals.logo_alts[i]));
    for (const FieldBrandHit& hit : MatchBrandsInTokens(logo_tokens)) {
      logo_brands.insert(hit.brand_key);
      logo_qualified[hit.brand_key] =
          logo_qualified[hit.brand_key] || hit.qualified || hit.standalone;
    }
  }
  if (logo_brands.size() == 1 && signals.distinct_payment_brand_badges < 2) {
    const View only_logo = *logo_brands.begin();
    const bool everyday = Contains(kEverydayWordBrands, only_logo);
    const bool payment_net = Contains(kPaymentNetworkBrands, only_logo);
    if ((!everyday || logo_qualified[only_logo]) &&
        !(payment_net && signals.has_payment_field &&
          !signals.has_password_field)) {
      BrandScore& st = scores[only_logo];
      st.score += 2;
      ++st.total_surfaces;
      if (logo_qualified[only_logo]) {
        st.has_qualified_hit = true;
      }
    }
  }

  if (scores.empty()) {
    return verdict;
  }

  const bool risky_host_context =
      IsFreeHostingOrRawIp(host) || HostHasPhishingLureWord(host);
  const bool asks_both =
      signals.has_password_field && signals.has_payment_field;

  // Pick the highest-scoring non-exempt impersonated brand.
  View best_key;
  int best_score = -1;
  const BrandEntry* best_brand = nullptr;
  for (const auto& [brand_key, st] : scores) {
    const BrandEntry* brand = FindBrandByKey(brand_key);
    if (!brand) {
      continue;
    }
    if (IsOfficialDomainForBrand(host, reg_domain, *brand) ||
        IsProxyShowingBrand(host, reg_domain, *brand)) {
      continue;
    }

    // If the site's own distinctive brand name is in its primary identity
    // (e.g. "AcmeShop - Checkout") and the candidate is not the standalone
    // identity, skip it (legitimate merchant/SaaS mentioning another brand).
    if (own_brand_in_primary && !st.has_standalone_primary) {
      continue;
    }

    // Payment-network brands on a payment-only page with multiple accepted
    // payment badges are merchant checkouts unless explicitly claiming to be
    // the payment brand itself (e.g. "Verified by Visa", "PayPal Checkout" as
    // standalone primary identity).
    const bool is_payment_net = Contains(kPaymentNetworkBrands, brand_key);
    if (is_payment_net && signals.has_payment_field &&
        !signals.has_password_field) {
      if (signals.distinct_payment_brand_badges >= 2 &&
          !st.has_standalone_primary && !st.has_qualified_hit) {
        continue;
      }
      if (st.primary_hits == 0) {
        continue;
      }
    }

    int effective = st.score;
    if (risky_host_context) {
      effective += 1;
    }
    if (asks_both) {
      effective += 1;
    }

    const bool everyday = Contains(kEverydayWordBrands, brand_key);
    bool meets_threshold = false;
    if (everyday) {
      // Everyday-word brands require either an explicit multi-word brand
      // qualifier ("chase bank", "office 365", "verified by visa") on a
      // primary surface, OR multi-surface standalone corroboration.
      meets_threshold =
          (st.has_qualified_hit && st.primary_hits >= 1 && effective >= 3) ||
          (st.has_standalone_primary && st.total_surfaces >= 2 &&
           effective >= 5);
    } else {
      // Distinctive brands (PayPal, Wells Fargo, HSBC, Royal Mail, USPS,
      // Coinbase, MetaMask, Netflix, etc.) require at least one primary
      // identity surface (or logo + submit agreement) and score >= 3.
      meets_threshold =
          (st.primary_hits >= 1 && effective >= 3) ||
          (st.total_surfaces >= 2 && effective >= 4);
    }

    if (meets_threshold && effective > best_score) {
      best_score = effective;
      best_key = brand_key;
      best_brand = brand;
    }
  }

  if (!best_brand) {
    return verdict;
  }

  verdict.is_impersonation = true;
  if (signals.has_password_field && signals.has_payment_field) {
    verdict.kind = ImpersonationKind::kFakeLoginAndPayment;
  } else if (signals.has_password_field) {
    verdict.kind = ImpersonationKind::kFakeLogin;
  } else {
    verdict.kind = ImpersonationKind::kFakePayment;
  }
  verdict.brand_key = std::string(best_brand->name);
  verdict.brand_display = DisplayNameForBrandKey(best_brand->name);
  verdict.official_domain = std::string(best_brand->domain);
  verdict.display_site = SanitizeDisplayHost(reg_domain);
  if (verdict.display_site.empty()) {
    verdict.display_site = SanitizeDisplayHost(host);
  }

  switch (verdict.kind) {
    case ImpersonationKind::kFakeLogin:
      verdict.warning_message =
          "This page asks for your password and looks like " +
          verdict.brand_display + ", but its real address is " +
          verdict.display_site + ". Do not sign in here.";
      verdict.reason = "Fake login form impersonating " +
                       verdict.brand_display + " on " + verdict.display_site +
                       ".";
      break;
    case ImpersonationKind::kFakePayment:
      verdict.warning_message =
          "This page asks for your payment details and looks like " +
          verdict.brand_display + ", but its real address is " +
          verdict.display_site + ". Do not pay here.";
      verdict.reason = "Fake payment form impersonating " +
                       verdict.brand_display + " on " + verdict.display_site +
                       ".";
      break;
    case ImpersonationKind::kFakeLoginAndPayment:
      verdict.warning_message =
          "This page asks for your password and payment details and looks "
          "like " +
          verdict.brand_display + ", but its real address is " +
          verdict.display_site + ". Do not enter your details here.";
      verdict.reason = "Fake login and payment form impersonating " +
                       verdict.brand_display + " on " + verdict.display_site +
                       ".";
      break;
    case ImpersonationKind::kNone:
      break;
  }

  return verdict;
}

}  // namespace boring

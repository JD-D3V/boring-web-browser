// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/login_impersonation.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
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

constexpr uint64_t Fnv1a64(View s) {
  uint64_t h = 14695981039346656037ULL;
  for (char c : s) {
    h ^= static_cast<uint64_t>(static_cast<unsigned char>(c));
    h *= 1099511628211ULL;
  }
  return h;
}

template <size_t Capacity>
struct ViewHashSet {
  static_assert((Capacity & (Capacity - 1)) == 0);
  std::array<View, Capacity> slots{};

  void Insert(View key) {
    if (key.empty()) {
      return;
    }
    size_t idx = static_cast<size_t>(Fnv1a64(key)) & (Capacity - 1);
    while (!slots[idx].empty()) {
      if (slots[idx] == key) {
        return;
      }
      idx = (idx + 1) & (Capacity - 1);
    }
    slots[idx] = key;
  }

  bool Contains(View key) const {
    if (key.empty()) {
      return false;
    }
    size_t idx = static_cast<size_t>(Fnv1a64(key)) & (Capacity - 1);
    while (!slots[idx].empty()) {
      if (slots[idx] == key) {
        return true;
      }
      idx = (idx + 1) & (Capacity - 1);
    }
    return false;
  }
};

template <size_t Capacity, typename Value>
struct ViewHashMap {
  static_assert((Capacity & (Capacity - 1)) == 0);
  struct Slot {
    View key;
    Value value{};
  };
  std::array<Slot, Capacity> slots{};

  void Insert(View key, Value value) {
    if (key.empty()) {
      return;
    }
    size_t idx = static_cast<size_t>(Fnv1a64(key)) & (Capacity - 1);
    while (!slots[idx].key.empty()) {
      if (slots[idx].key == key) {
        return;
      }
      idx = (idx + 1) & (Capacity - 1);
    }
    slots[idx].key = key;
    slots[idx].value = value;
  }

  void InsertMax(View key, Value value) {
    if (key.empty()) {
      return;
    }
    size_t idx = static_cast<size_t>(Fnv1a64(key)) & (Capacity - 1);
    while (!slots[idx].key.empty()) {
      if (slots[idx].key == key) {
        if (value > slots[idx].value) {
          slots[idx].value = value;
        }
        return;
      }
      idx = (idx + 1) & (Capacity - 1);
    }
    slots[idx].key = key;
    slots[idx].value = value;
  }

  const Value* Find(View key) const {
    if (key.empty()) {
      return nullptr;
    }
    size_t idx = static_cast<size_t>(Fnv1a64(key)) & (Capacity - 1);
    while (!slots[idx].key.empty()) {
      if (slots[idx].key == key) {
        return &slots[idx].value;
      }
      idx = (idx + 1) & (Capacity - 1);
    }
    return nullptr;
  }
};

struct IndexedBrand {
  const BrandEntry* entry = nullptr;
  View tld_first;
  bool is_everyday = false;
  bool is_payment_net = false;
};

struct ParsedThirdPartyPrefix {
  View w1;
  View w2;
  View w3;
  uint8_t word_count = 0;
};

struct IndexRange {
  uint16_t start = 0;
  uint16_t count = 0;
};

// Pre-indexed lookup tables built once via an immortal heap-allocated
// singleton (zero exit-time destructors and zero //base dependency so
// login_impersonation stays pure C++20 for standalone tests and benchmarks).
struct BrandLookupIndex {
  ViewHashMap<1024, IndexedBrand> brands;
  ViewHashMap<512, const AliasEntry*> aliases;
  ViewHashMap<256, uint8_t> alias_first_word_max_len;
  ViewHashSet<256> boilerplate;
  ViewHashSet<64> everyday_brands;
  ViewHashSet<64> payment_brands;
  ViewHashSet<256> generic_lure_tokens;
  ViewHashMap<256, View> display_names;

  std::array<ParsedThirdPartyPrefix, std::size(kThirdPartyReferencePrefixes)>
      third_party_prefixes{};
  ViewHashMap<128, IndexRange> third_party_by_first_word;

  std::array<PairMapping, std::size(kBrandSiblingDomains)>
      siblings_by_brand{};
  ViewHashMap<512, IndexRange> sibling_range_by_brand;

  BrandLookupIndex() {
    for (View v : kEverydayWordBrands) {
      everyday_brands.Insert(v);
    }
    for (View v : kPaymentNetworkBrands) {
      payment_brands.Insert(v);
    }
    for (View v : kAuthAndPaymentBoilerplate) {
      boilerplate.Insert(v);
    }
    for (View v : kGenericLureTokens) {
      generic_lure_tokens.Insert(v);
    }
    for (const PairMapping& row : kDisplayNames) {
      display_names.Insert(row.key, row.value);
    }

    for (const BrandEntry& entry : kBrands) {
      IndexedBrand info;
      info.entry = &entry;
      info.is_everyday = everyday_brands.Contains(entry.name);
      info.is_payment_net = payment_brands.Contains(entry.name);
      const size_t dot = entry.domain.find('.');
      if (dot != View::npos) {
        const size_t next_dot = entry.domain.find('.', dot + 1);
        info.tld_first =
            next_dot == View::npos
                ? entry.domain.substr(dot + 1)
                : entry.domain.substr(dot + 1, next_dot - dot - 1);
      }
      brands.Insert(entry.name, info);
    }

    for (const AliasEntry& alias : kBrandAliases) {
      aliases.Insert(alias.phrase, &alias);
      const size_t sp = alias.phrase.find(' ');
      const View first_word =
          sp == View::npos ? alias.phrase : alias.phrase.substr(0, sp);
      uint8_t words = 1;
      for (char c : alias.phrase) {
        if (c == ' ') {
          ++words;
        }
      }
      alias_first_word_max_len.InsertMax(first_word, words);
    }

    // Group third-party reference prefixes by first word for O(1) rejection.
    size_t tp_idx = 0;
    for (View prefix : kThirdPartyReferencePrefixes) {
      ParsedThirdPartyPrefix parsed;
      const size_t sp1 = prefix.find(' ');
      if (sp1 == View::npos) {
        parsed.w1 = prefix;
        parsed.word_count = 1;
      } else {
        parsed.w1 = prefix.substr(0, sp1);
        const size_t sp2 = prefix.find(' ', sp1 + 1);
        if (sp2 == View::npos) {
          parsed.w2 = prefix.substr(sp1 + 1);
          parsed.word_count = 2;
        } else {
          parsed.w2 = prefix.substr(sp1 + 1, sp2 - sp1 - 1);
          parsed.w3 = prefix.substr(sp2 + 1);
          parsed.word_count = 3;
        }
      }
      third_party_prefixes[tp_idx++] = parsed;
    }
    std::stable_sort(
        third_party_prefixes.begin(), third_party_prefixes.end(),
        [](const ParsedThirdPartyPrefix& a, const ParsedThirdPartyPrefix& b) {
          return a.w1 < b.w1;
        });
    for (size_t i = 0; i < third_party_prefixes.size();) {
      const View key = third_party_prefixes[i].w1;
      size_t j = i + 1;
      while (j < third_party_prefixes.size() &&
             third_party_prefixes[j].w1 == key) {
        ++j;
      }
      third_party_by_first_word.Insert(
          key,
          IndexRange{static_cast<uint16_t>(i), static_cast<uint16_t>(j - i)});
      i = j;
    }

    // Group sibling domains by brand key so official/proxy domain checks scan
    // only the candidate brand's own siblings instead of all 160+ entries.
    std::copy(std::begin(kBrandSiblingDomains), std::end(kBrandSiblingDomains),
              siblings_by_brand.begin());
    std::stable_sort(siblings_by_brand.begin(), siblings_by_brand.end(),
                     [](const PairMapping& a, const PairMapping& b) {
                       return a.value < b.value;
                     });
    for (size_t i = 0; i < siblings_by_brand.size();) {
      const View brand = siblings_by_brand[i].value;
      size_t j = i + 1;
      while (j < siblings_by_brand.size() &&
             siblings_by_brand[j].value == brand) {
        ++j;
      }
      sibling_range_by_brand.Insert(
          brand,
          IndexRange{static_cast<uint16_t>(i), static_cast<uint16_t>(j - i)});
      i = j;
    }
  }
};

const BrandLookupIndex& GetBrandLookupIndex() {
  static const BrandLookupIndex* const kIndex = new BrandLookupIndex();
  return *kIndex;
}

// Stack-backed token buffer (kMaxFieldBytes = 512 -> at most 256 tokens).
// Eliminates per-token std::string and std::vector heap allocations on every
// call to DetectLoginImpersonation().
struct TokenizedField {
  struct Span {
    uint16_t offset = 0;
    uint16_t len = 0;
  };
  static constexpr size_t kMaxTokens = kMaxFieldBytes / 2 + 1;

  std::array<char, kMaxFieldBytes> buf{};
  size_t buf_len = 0;
  std::array<Span, kMaxTokens> spans{};
  size_t count = 0;

  void Clear() {
    buf_len = 0;
    count = 0;
  }

  bool empty() const { return count == 0; }
  size_t size() const { return count; }

  View at(size_t i) const {
    return View(buf.data(), buf_len).substr(spans[i].offset, spans[i].len);
  }
};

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

// Tokenizes UTF-8 text into lowercase ASCII alphanumeric words in a fixed
// stack buffer, folding Latin diacritics and ignoring zero-width characters.
void TokenizeInto(View raw, TokenizedField* out) {
  out->Clear();
  if (raw.size() > kMaxFieldBytes) {
    raw = raw.substr(0, kMaxFieldBytes);
  }
  size_t token_start = 0;
  bool in_token = false;

  auto flush = [&]() {
    if (in_token && out->count < TokenizedField::kMaxTokens) {
      out->spans[out->count++] = TokenizedField::Span{
          static_cast<uint16_t>(token_start),
          static_cast<uint16_t>(out->buf_len - token_start)};
      in_token = false;
    }
  };

  auto push_char = [&](char ch) {
    if (out->buf_len >= kMaxFieldBytes) {
      return;
    }
    if (!in_token) {
      token_start = out->buf_len;
      in_token = true;
    }
    out->buf[out->buf_len++] = ch;
  };

  for (size_t i = 0; i < raw.size();) {
    const unsigned char b0 = static_cast<unsigned char>(raw[i]);
    if (b0 < 0x80) {
      const char c = static_cast<char>(b0);
      if (IsAsciiAlpha(c) || IsAsciiDigit(c)) {
        push_char(LowerAscii(c));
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
          push_char(folded);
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
}

// Removes third-party integration/OAuth/checkout clauses ("sign in with
// google", "powered by stripe", "pay with paypal") from `tokens` in-place
// using direct token-slice comparisons (zero heap allocations).
void ScrubThirdPartyClausesInPlace(TokenizedField* tokens,
                                   const BrandLookupIndex& index) {
  if (tokens->empty()) {
    return;
  }
  std::array<uint8_t, TokenizedField::kMaxTokens> skip{};
  bool any_skipped = false;
  const size_t n = tokens->size();
  for (size_t i = 0; i < n; ++i) {
    const IndexRange* range =
        index.third_party_by_first_word.Find(tokens->at(i));
    if (!range) {
      continue;
    }
    for (size_t r = 0; r < range->count; ++r) {
      const ParsedThirdPartyPrefix& prefix =
          index.third_party_prefixes[range->start + r];
      if (i + prefix.word_count > n) {
        continue;
      }
      if (prefix.word_count >= 2 && tokens->at(i + 1) != prefix.w2) {
        continue;
      }
      if (prefix.word_count == 3 && tokens->at(i + 2) != prefix.w3) {
        continue;
      }
      // Skip the prefix plus up to 3 following brand/object tokens.
      const size_t end = std::min(n, i + prefix.word_count + 3);
      for (size_t k = i; k < end; ++k) {
        skip[k] = 1;
      }
      any_skipped = true;
      break;
    }
  }
  if (!any_skipped) {
    return;
  }
  size_t out_count = 0;
  for (size_t i = 0; i < n; ++i) {
    if (!skip[i]) {
      tokens->spans[out_count++] = tokens->spans[i];
    }
  }
  tokens->count = out_count;
}

bool IsOfficialDomainForBrand(View host,
                              View registrable_domain,
                              const BrandEntry& brand,
                              const BrandLookupIndex& index) {
  if (HostIsOrSubdomainOf(host, brand.domain) ||
      HostIsOrSubdomainOf(registrable_domain, brand.domain)) {
    return true;
  }
  if (const IndexRange* range = index.sibling_range_by_brand.Find(brand.name)) {
    for (size_t r = 0; r < range->count; ++r) {
      const PairMapping& sibling = index.siblings_by_brand[range->start + r];
      if (HostIsOrSubdomainOf(host, sibling.key) ||
          HostIsOrSubdomainOf(registrable_domain, sibling.key)) {
        return true;
      }
    }
  }
  return false;
}

bool IsProxyShowingBrand(View host,
                         View registrable_domain,
                         const BrandEntry& brand,
                         const BrandLookupIndex& index) {
  if (ShowsSite(host, registrable_domain, brand.domain)) {
    return true;
  }
  if (const IndexRange* range = index.sibling_range_by_brand.Find(brand.name)) {
    for (size_t r = 0; r < range->count; ++r) {
      const PairMapping& sibling = index.siblings_by_brand[range->start + r];
      if (ShowsSite(host, registrable_domain, sibling.key)) {
        return true;
      }
    }
  }
  return false;
}

struct FieldBrandHit {
  View brand_key;
  const IndexedBrand* info = nullptr;
  bool qualified = false;   // Matched explicit multi-word / domain alias.
  bool standalone = false;  // Entire field is brand + auth/payment boilerplate.
};

struct FieldBrandHits {
  // Callers discard surfaces with >= 2 distinct brands (multi-brand badge
  // strips / comparisons), so tracking up to 2 distinct hits is lossless.
  std::array<FieldBrandHit, 2> items{};
  size_t count = 0;
  bool overflowed = false;

  void Record(View key,
              const IndexedBrand* info,
              bool qualified,
              bool standalone) {
    for (size_t i = 0; i < count; ++i) {
      if (items[i].brand_key == key) {
        items[i].qualified = items[i].qualified || qualified;
        items[i].standalone = items[i].standalone || standalone;
        return;
      }
    }
    if (count < items.size()) {
      items[count++] = FieldBrandHit{key, info, qualified, standalone};
    } else {
      overflowed = true;
    }
  }

  size_t size() const { return overflowed ? items.size() + 1 : count; }
};

bool AllRemainingAreBoilerplate(const TokenizedField& tokens,
                                size_t match_start,
                                size_t match_len,
                                const BrandLookupIndex& index) {
  if (tokens.size() > match_len + 6) {
    return false;
  }
  for (size_t i = 0; i < tokens.size(); ++i) {
    if (i >= match_start && i < match_start + match_len) {
      continue;
    }
    if (!index.boilerplate.Contains(tokens.at(i))) {
      return false;
    }
  }
  return true;
}

// Extracts candidate brand claims from one scrubbed token list using
// pre-indexed hash tables and a single caller-owned stack scratch buffer.
FieldBrandHits MatchBrandsInTokens(const TokenizedField& tokens,
                                   const BrandLookupIndex& index,
                                   std::array<char, kMaxFieldBytes>* scratch) {
  FieldBrandHits hits;
  if (tokens.empty()) {
    return hits;
  }
  const size_t n = tokens.size();

  // 1. Explicit multi-word & qualified brand aliases (up to 4 words).
  for (size_t i = 0; i < n; ++i) {
    const View first = tokens.at(i);
    const uint8_t* max_words = index.alias_first_word_max_len.Find(first);
    if (!max_words) {
      continue;
    }
    const size_t limit = std::min<size_t>(*max_words, n - i);
    size_t pos = 0;
    for (size_t len = 1; len <= limit; ++len) {
      const View tok = tokens.at(i + len - 1);
      const size_t needed = (len > 1 ? 1 : 0) + tok.size();
      if (pos + needed > scratch->size()) {
        break;
      }
      if (len > 1) {
        (*scratch)[pos++] = ' ';
      }
      std::memcpy(scratch->data() + pos, tok.data(), tok.size());
      pos += tok.size();
      const View phrase(scratch->data(), pos);
      if (const AliasEntry* const* alias_ptr = index.aliases.Find(phrase)) {
        const AliasEntry* alias = *alias_ptr;
        const bool standalone =
            AllRemainingAreBoilerplate(tokens, i, len, index);
        hits.Record(alias->brand_key, index.brands.Find(alias->brand_key),
                    alias->strong_qualifier, standalone);
      }
    }
  }

  // 2. Direct single-token and 2..3-token joined brand matches against all
  //    entries in lookalike_brands.inc (e.g. "wells" + "fargo" -> "wellsfargo",
  //    "bank" + "of" + "america" -> "bankofamerica").
  for (size_t i = 0; i < n; ++i) {
    size_t pos = 0;
    const size_t max_len = std::min<size_t>(3, n - i);
    for (size_t len = 1; len <= max_len; ++len) {
      const View tok = tokens.at(i + len - 1);
      if (pos + tok.size() > scratch->size()) {
        break;
      }
      std::memcpy(scratch->data() + pos, tok.data(), tok.size());
      pos += tok.size();
      if (pos < 4) {
        continue;
      }
      const View joined(scratch->data(), pos);
      if (const IndexedBrand* info = index.brands.Find(joined)) {
        const bool is_multi_word = len >= 2;
        const bool standalone =
            AllRemainingAreBoilerplate(tokens, i, len, index);
        // Check if followed by the brand's TLD token (e.g. "booking" "com").
        const bool has_domain_suffix =
            i + len < n && !info->tld_first.empty() &&
            tokens.at(i + len) == info->tld_first;
        hits.Record(info->entry->name, info, is_multi_word || has_domain_suffix,
                    standalone);
      }
    }
  }

  return hits;
}

// Extracts the site's own distinctive label from `registrable_domain` (empty if
// generic phishing words or free hosting) into `scratch`.
View DistinctiveOwnDomainLabel(View registrable_domain,
                               const BrandLookupIndex& index,
                               std::array<char, kMaxFieldBytes>* out_buf) {
  const size_t dot = registrable_domain.find('.');
  const View first_label =
      dot == View::npos ? registrable_domain : registrable_domain.substr(0, dot);
  TokenizedField parts;
  TokenizeInto(first_label, &parts);
  if (parts.empty()) {
    return {};
  }
  bool any_non_generic = false;
  size_t pos = 0;
  for (size_t i = 0; i < parts.size(); ++i) {
    const View p = parts.at(i);
    if (pos + p.size() <= out_buf->size()) {
      std::memcpy(out_buf->data() + pos, p.data(), p.size());
      pos += p.size();
    }
    if (p.size() >= 4 && !index.generic_lure_tokens.Contains(p)) {
      any_non_generic = true;
    }
  }
  const View joined(out_buf->data(), pos);
  if (!any_non_generic || joined.size() < 4 ||
      index.generic_lure_tokens.Contains(joined)) {
    return {};
  }
  return joined;
}

bool HostHasPhishingLureWord(View host) {
  TokenizedField parts;
  TokenizeInto(host, &parts);
  for (size_t i = 0; i < parts.size(); ++i) {
    const View p = parts.at(i);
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

bool OwnBrandAppearsInTokens(const TokenizedField& tokens,
                             View own_label,
                             std::array<char, kMaxFieldBytes>* scratch) {
  if (own_label.size() < 4 || tokens.empty()) {
    return false;
  }
  const size_t n = tokens.size();
  for (size_t i = 0; i < n; ++i) {
    size_t pos = 0;
    const size_t max_len = std::min<size_t>(3, n - i);
    for (size_t len = 1; len <= max_len; ++len) {
      const View tok = tokens.at(i + len - 1);
      if (pos + tok.size() > scratch->size()) {
        break;
      }
      std::memcpy(scratch->data() + pos, tok.data(), tok.size());
      pos += tok.size();
      if (pos == own_label.size() &&
          View(scratch->data(), pos) == own_label) {
        return true;
      }
      if (pos >= own_label.size()) {
        break;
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
  View brand_key;
  const IndexedBrand* info = nullptr;
  int score = 0;
  int primary_hits = 0;
  int total_surfaces = 0;
  bool has_qualified_hit = false;
  bool has_standalone_primary = false;
};

}  // namespace

std::string DisplayNameForBrandKey(View brand_key) {
  if (const View* pretty = GetBrandLookupIndex().display_names.Find(brand_key)) {
    return std::string(*pretty);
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

  const BrandLookupIndex& index = GetBrandLookupIndex();
  std::array<char, kMaxFieldBytes> scratch{};
  std::array<char, kMaxFieldBytes> own_label_buf{};

  const bool is_free_or_ip = IsFreeHostingOrRawIp(host);
  const View own_label =
      is_free_or_ip
          ? View()
          : DistinctiveOwnDomainLabel(reg_domain, index, &own_label_buf);

  // At most 6 surfaces (title, og, heading, form, submit, single logo) can
  // each contribute at most 1 distinct brand, so 8 stack slots always suffice.
  std::array<BrandScore, 8> scores{};
  size_t score_count = 0;

  auto find_or_add_score = [&](View key, const IndexedBrand* info) -> BrandScore* {
    for (size_t i = 0; i < score_count; ++i) {
      if (scores[i].brand_key == key) {
        return &scores[i];
      }
    }
    if (score_count < scores.size()) {
      scores[score_count] = BrandScore{};
      scores[score_count].brand_key = key;
      scores[score_count].info = info;
      return &scores[score_count++];
    }
    return nullptr;
  };

  TokenizedField tokens;
  bool own_brand_in_primary = false;

  auto score_surface = [&](View raw_text,
                           int base_weight,
                           bool is_primary_surface,
                           bool check_own_brand) {
    if (raw_text.empty()) {
      return;
    }
    TokenizeInto(raw_text, &tokens);
    ScrubThirdPartyClausesInPlace(&tokens, index);
    if (tokens.empty()) {
      return;
    }
    if (check_own_brand && !own_brand_in_primary && !own_label.empty()) {
      if (OwnBrandAppearsInTokens(tokens, own_label, &scratch)) {
        own_brand_in_primary = true;
      }
    }
    const FieldBrandHits hits = MatchBrandsInTokens(tokens, index, &scratch);
    // If a single surface mentions 2+ unrelated brands (e.g. a comparison or
    // multi-provider page), ignore it for impersonation scoring.
    if (hits.size() >= 2) {
      return;
    }
    for (size_t i = 0; i < hits.count; ++i) {
      const FieldBrandHit& hit = hits.items[i];
      const bool everyday = hit.info
                                ? hit.info->is_everyday
                                : index.everyday_brands.Contains(hit.brand_key);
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
      if (BrandScore* st = find_or_add_score(hit.brand_key, hit.info)) {
        st->score += weight;
        ++st->total_surfaces;
        if (is_primary_surface) {
          ++st->primary_hits;
          if (hit.standalone) {
            st->has_standalone_primary = true;
          }
        }
        if (hit.qualified) {
          st->has_qualified_hit = true;
        }
      }
    }
  };

  score_surface(signals.title, 3, /*is_primary_surface=*/true,
                /*check_own_brand=*/true);
  score_surface(signals.og_site_name, 3, /*is_primary_surface=*/true,
                /*check_own_brand=*/true);
  score_surface(signals.primary_heading, 3, /*is_primary_surface=*/true,
                /*check_own_brand=*/true);
  score_surface(signals.form_heading, 3, /*is_primary_surface=*/true,
                /*check_own_brand=*/false);
  score_surface(signals.submit_text, 2, /*is_primary_surface=*/false,
                /*check_own_brand=*/false);

  // Score logo <img alt> entries only when they point to a single consistent
  // brand (multi-brand badge strips like Visa + Mastercard + PayPal are normal
  // merchant checkouts and never count).
  if (signals.distinct_payment_brand_badges < 2 && !signals.logo_alts.empty()) {
    View only_logo;
    const IndexedBrand* only_logo_info = nullptr;
    bool multiple_logos = false;
    bool only_logo_qualified = false;
    const size_t logo_limit = std::min(signals.logo_alts.size(), kMaxLogoAlts);
    for (size_t i = 0; i < logo_limit && !multiple_logos; ++i) {
      if (signals.logo_alts[i].empty()) {
        continue;
      }
      TokenizeInto(signals.logo_alts[i], &tokens);
      ScrubThirdPartyClausesInPlace(&tokens, index);
      if (tokens.empty()) {
        continue;
      }
      const FieldBrandHits hits = MatchBrandsInTokens(tokens, index, &scratch);
      for (size_t h = 0; h < hits.count; ++h) {
        const FieldBrandHit& hit = hits.items[h];
        if (only_logo.empty()) {
          only_logo = hit.brand_key;
          only_logo_info = hit.info;
          only_logo_qualified = hit.qualified || hit.standalone;
        } else if (only_logo == hit.brand_key) {
          only_logo_qualified =
              only_logo_qualified || hit.qualified || hit.standalone;
        } else {
          multiple_logos = true;
          break;
        }
      }
      if (hits.overflowed) {
        multiple_logos = true;
      }
    }
    if (!only_logo.empty() && !multiple_logos) {
      const bool everyday = only_logo_info
                                ? only_logo_info->is_everyday
                                : index.everyday_brands.Contains(only_logo);
      const bool payment_net = only_logo_info
                                   ? only_logo_info->is_payment_net
                                   : index.payment_brands.Contains(only_logo);
      if ((!everyday || only_logo_qualified) &&
          !(payment_net && signals.has_payment_field &&
            !signals.has_password_field)) {
        if (BrandScore* st = find_or_add_score(only_logo, only_logo_info)) {
          st->score += 2;
          ++st->total_surfaces;
          if (only_logo_qualified) {
            st->has_qualified_hit = true;
          }
        }
      }
    }
  }

  if (score_count == 0) {
    return verdict;
  }

  const bool risky_host_context =
      is_free_or_ip || HostHasPhishingLureWord(host);
  const bool asks_both =
      signals.has_password_field && signals.has_payment_field;

  // Pick the highest-scoring non-exempt impersonated brand (breaking exact
  // score ties lexicographically by brand_key, matching std::map order).
  View best_key;
  int best_score = -1;
  const BrandEntry* best_brand = nullptr;
  for (size_t i = 0; i < score_count; ++i) {
    const BrandScore& st = scores[i];
    const View brand_key = st.brand_key;
    const IndexedBrand* info =
        st.info ? st.info : index.brands.Find(brand_key);
    if (!info || !info->entry) {
      continue;
    }
    const BrandEntry* brand = info->entry;
    if (IsOfficialDomainForBrand(host, reg_domain, *brand, index) ||
        IsProxyShowingBrand(host, reg_domain, *brand, index)) {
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
    if (info->is_payment_net && signals.has_payment_field &&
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

    bool meets_threshold = false;
    if (info->is_everyday) {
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

    if (meets_threshold &&
        (effective > best_score ||
         (effective == best_score && brand_key < best_key))) {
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

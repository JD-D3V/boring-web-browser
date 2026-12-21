// Copyright 2026 boring. BSD style license.

#include "components/boring/translate/language_detector.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace boring::translate {

namespace {

constexpr std::array<std::string_view, 20> kSupportedLanguages = {
    "en", "es", "fr", "de", "pt", "it", "nl", "pl", "ru", "uk",
    "tr", "ar", "hi", "ja", "ko", "zh", "vi", "id", "sv", "cs",
};

constexpr std::array<std::string_view, 13> kLatinLanguages = {
    "en", "es", "fr", "de", "pt", "it", "nl",
    "pl", "tr", "vi", "id", "sv", "cs",
};

enum LatinIndex : size_t {
  kEn = 0,
  kEs,
  kFr,
  kDe,
  kPt,
  kIt,
  kNl,
  kPl,
  kTr,
  kVi,
  kId,
  kSv,
  kCs,
  kLatinCount,
};

struct LanguageProfile {
  std::string_view code;
  std::span<const std::string_view> trigrams;
  std::span<const std::string_view> words;
};

// High-signal character trigrams (ordered roughly from highest to lower rank;
// rank weighting gives top trigrams slightly stronger influence).
constexpr std::array<std::string_view, 92> kTrigramsEn = {
    " th", "the", "he ", " an", "and", "nd ", "ing", "ng ", " in", "in ",
    " to", "to ", " of", "of ", "ion", "tio", "er ", "ed ", "es ", "is ",
    " is", " re", " co", " fo", "for", "or ", "tha", "hat", "at ", "on ",
    "ent", " wi", "wit", "ith", "th ", " ha", "as ", "at ", " be", " ar",
    "are", "re ", "en ", "al ", "st ", "le ", "ve ", "ly ", "you", "ou ",
    " yo", " wh", "whe", "whi", "his", "her", " fr", "fro", "rom", "om ",
    " th", "thi", "his", "hav", "ave", "not", "ot ", " no", " bu", "but",
    "ut ", " ca", "can", "all", "ll ", " al", " wa", "was", "oul", "uld",
    "ld ", "out", "ut ", "ab ", "abo", "bou", "mor", "ore", "hei", "eir",
    "ver", "ter",
};

constexpr std::array<std::string_view, 56> kWordsEn = {
    "the",   "and",    "that",  "have",  "for",   "not",    "with",  "you",
    "this",  "but",    "his",   "from",  "they",  "we",     "say",   "her",
    "she",   "will",   "one",   "all",   "would", "there",  "their", "what",
    "about", "which",  "when",  "make",  "can",   "like",   "time",  "just",
    "know",  "take",   "into",  "year",  "your",  "good",   "some",  "could",
    "them",  "other",  "than",  "then",  "now",   "only",   "also",  "back",
    "after", "use",    "how",   "our",   "work",  "should", "been",  "were",
};

constexpr std::array<std::string_view, 90> kTrigramsEs = {
    " de", "de ", " la", "la ", " el", "el ", " en", "en ", " qu", "que",
    "ue ", "os ", "as ", "es ", " lo", "los", "las", " co", "con", "on ",
    " un", "una", "na ", " po", "por", "or ", " pa", "par", "ara", "ra ",
    "del", " se", "se ", " al", "al ", "est", "ent", "nte", "ión", "ón ",
    "ció", "ado", "do ", "da ", "to ", "ta ", "nte", "men", "com", "omo",
    "mo ", "per", "ero", "ro ", "más", "ás ", " su", "sus", "tra", "pro",
    "pre", "ien", "end", "ndo", "aci", "cia", "ia ", "ian", "aba", "ían",
    "ued", "ede", "des", "esd", "sde", "sob", "obr", "bre", "ntr", "tre",
    "tie", "ien", "ene", "tod", "odo", "dos", "cua", "uan", "and", "ñ",
};

constexpr std::array<std::string_view, 54> kWordsEs = {
    "que",     "los",    "las",   "del",    "con",     "una",    "por",
    "para",    "como",   "pero",  "más",    "mas",     "también", "tambien",
    "este",    "esta",   "estos", "estas",  "está",    "están",  "sobre",
    "entre",   "puede",  "pueden", "desde", "tiene",   "tienen", "todos",
    "todas",   "cuando", "donde", "porque", "muy",     "sin",    "todo",
    "nos",     "hay",    "son",   "fue",    "ser",     "han",    "sus",
    "ese",     "esa",    "eso",   "hasta",  "hacia",   "durante", "según",
    "siempre", "ahora",  "después", "antes", "ciudad",
};

constexpr std::array<std::string_view, 90> kTrigramsFr = {
    " de", "de ", " le", "le ", " la", "la ", "les", "es ", "des", " qu",
    "que", "ue ", " en", "en ", " un", "une", "ne ", " et", "et ", "ent",
    "nt ", "ion", "tio", "on ", " po", "pou", "our", "ur ", " da", "dan",
    "ans", "ns ", " pa", "par", "ar ", "pas", "as ", " su", "sur", " av",
    "ave", "vec", "ec ", "est", "st ", " es", "son", "ont", "ait", "it ",
    "ais", "is ", "men", "eme", " du", "du ", " au", "aux", "ux ", " ce",
    "cet", "ett", "tte", " pl", "plu", "lus", "us ", " ma", "mai", "com",
    "omm", "mme", "tou", "out", "nou", "ous", "vou", "eur", "tre", "ère",
    "eau", "eux", "qu'", " l'", " d'", " c'", " n'", " s'", "trè", "rès",
};

constexpr std::array<std::string_view, 56> kWordsFr = {
    "les",   "des",   "une",   "dans",  "pour",  "avec",  "sur",   "pas",
    "plus",  "sont",  "mais",  "comme", "tout",  "tous",  "toute", "cette",
    "elle",  "elles", "nous",  "vous",  "leur",  "leurs", "aussi", "entre",
    "être",  "avoir", "fait",  "peut",  "très",  "après", "avant", "sans",
    "sous",  "aux",   "chez",  "donc",  "alors", "autre", "autres", "encore",
    "même",  "bien",  "dont",  "où",    "qui",   "que",   "est",   "aux",
    "depuis", "pendant", "chaque", "toujours", "jamais", "rien", "peu", "ici",
};

constexpr std::array<std::string_view, 90> kTrigramsDe = {
    " de", "der", "er ", " di", "die", "ie ", "en ", " un", "und", "nd ",
    "ch ", "ich", "sch", "ein", "in ", " ei", "den", " da", "das", "as ",
    "cht", "ung", "ng ", "ge ", "ge",  "ver", "ber", "ter", "ten", "gen",
    "che", "hen", "ine", "ne ", " au", "auf", "uf ", " mi", "mit", "it ",
    " ni", "nic", "ach", " fü", "für", "ür ", "ist", "st ", " is", " si",
    "sin", "ind", "sic", " vo", "von", "on ", " zu", "zu ", "zum", "zur",
    " we", "wer", "erd", "rde", " ka", "kan", "ann", "abe", "hab", "ben",
    "auc", "uch", "nac", "od ", "ode", "übe", "dur", "urc", "rch", "meh",
    "ehr", " hr", "aus", "bei", "vor", "wir", "sie", "ihr", "ß",   "äu",
};

constexpr std::array<std::string_view, 56> kWordsDe = {
    "der",   "die",    "das",   "und",    "den",   "dem",   "des",   "ein",
    "eine",  "einer",  "einen", "einem",  "nicht", "mit",   "sich",  "auf",
    "für",   "ist",    "sind",  "war",    "wird",  "werden", "auch", "als",
    "noch",  "nach",   "wie",   "über",   "aber",  "oder",  "wenn",  "durch",
    "kann",  "mehr",   "haben", "hat",    "bei",   "aus",   "zum",   "zur",
    "von",   "vor",    "wir",   "sie",    "ihr",   "nur",   "sehr",  "alle",
    "unter", "muss",   "immer", "schon",  "etwas", "wieder", "heute", "neue",
};

constexpr std::array<std::string_view, 90> kTrigramsPt = {
    " de", "de ", " da", "da ", " do", "do ", " qu", "que", "ue ", "os ",
    "as ", "es ", " co", "com", "om ", " um", "uma", "ma ", " pa", "par",
    "ara", "ra ", "em ", " em", " no", "no ", " na", "na ", "não", "ão ",
    "ção", "ões", "dos", "das", " se", "se ", " ao", "ao ", "est", "ent",
    "nte", "men", "por", "or ", " po", "pel", "elo", "ela", "mai", "ais",
    "is ", "tam", "amb", "mbé", "bém", "ém ", "com", "omo", "mo ", "stá",
    "tão", "sob", "obr", "bre", "ntr", "tre", "pod", "ode", "des", "sde",
    "tod", "odo", "qua", "uan", "and", "são", "voc", "ocê", "iss", "sso",
    "mui", "uit", "ito", "ain", "ind", "nda", "nha", "lho", "lha", "çõe",
};

constexpr std::array<std::string_view, 54> kWordsPt = {
    "que",    "não",    "nao",    "com",    "uma",    "para",   "dos",
    "das",    "pelo",   "pela",   "mais",   "também", "tambem", "como",
    "está",   "estão",  "sobre",  "entre",  "pode",   "podem",  "desde",
    "tem",    "têm",    "todos",  "todas",  "quando", "onde",   "porque",
    "são",    "você",   "isso",   "muito",  "ainda",  "depois", "agora",
    "sem",    "tudo",   "nos",    "foi",    "ser",    "seus",   "suas",
    "esse",   "essa",   "este",   "esta",   "até",    "apenas", "sempre",
    "antes",  "outro",  "outra",  "mesmo",  "cidade",
};

constexpr std::array<std::string_view, 90> kTrigramsIt = {
    " di", "di ", " de", "del", "ell", "lla", "la ", " ch", "che", "he ",
    " pe", "per", "er ", " in", "in ", " il", "il ", " un", "una", "na ",
    " co", "con", "on ", " no", "non", "on ", "le ", "li ", "ti ", "to ",
    "ta ", "te ", "re ", "ne ", "zio", "ion", "one", "ato", "ent", "nte",
    "ant", "all", "nel", "sul", "dal", "col", "gli", "gl ", "son", "ono",
    "com", "ome", "anc", "nch", "più", "può", "que", "ues", "est", "sto",
    "sta", "sti", "tut", "utt", "tti", "qua", "uan", "dov", "ove", "erc",
    "rch", "ché", "ess", "sse", "ser", "ere", "are", "ire", "han", "ann",
    "nno", "fat", "att", "tat", "ità", "tà ", "men", "nto", "d' ", "l'a",
};

constexpr std::array<std::string_view, 54> kWordsIt = {
    "che",     "per",    "con",    "una",    "del",     "della",  "degli",
    "delle",   "nel",    "nella",  "sul",    "sulla",   "non",    "sono",
    "come",    "anche",  "più",    "può",    "questo",  "questa", "questi",
    "queste",  "tutti",  "tutte",  "quando", "dove",    "perché", "essere",
    "hanno",   "fatto",  "stato",  "gli",    "alla",    "alle",   "dopo",
    "prima",   "molto",  "sempre", "ancora", "senza",   "tra",    "fra",
    "suo",     "sua",    "loro",   "ogni",   "altro",   "altra",  "oggi",
    "nuovo",   "nuova",  "tempo",  "anno",   "città",
};

constexpr std::array<std::string_view, 90> kTrigramsNl = {
    " de", "de ", "en ", " ee", "een", " he", "het", "et ", " va", "van",
    "an ", " in", "in ", " op", "op ", " te", "te ", " me", "met", " vo",
    "voo", "oor", "or ", " da", "dat", "at ", " di", "die", "ie ", " aa",
    "aan", "ing", "ng ", "ver", "den", "sch", "ijk", "jk ", " ni", "nie",
    "iet", " zi", "zij", "ijn", "jn ", " oo", "ook", "ok ", " ma", "maa",
    "aar", "ar ", " na", "naa", " bi", "bij", "ij ", " ui", "uit", "it ",
    " no", "nog", " we", "wel", "wer", "erd", "wor", "ord", "rde", "rdt",
    "hee", "eef", "eft", "heb", "ebb", "bbe", "dez", "eze", "ove", "doo",
    "mee", "eer", "tot", "ond", "nde", "der", "tus", "uss", "sse", "gee",
};

constexpr std::array<std::string_view, 54> kWordsNl = {
    "het",    "een",   "van",    "dat",    "die",    "met",    "voor",
    "zijn",   "niet",  "aan",    "ook",    "maar",   "naar",   "bij",
    "uit",    "nog",   "wel",    "werd",   "worden", "wordt",  "heeft",
    "hebben", "deze",  "over",   "door",   "meer",   "dan",    "tot",
    "onder",  "tussen", "waar",  "geen",   "alle",   "omdat",  "kunnen",
    "moeten", "zij",   "wij",    "hij",    "hun",    "ons",    "als",
    "veel",   "goed",  "nieuw",  "nieuwe", "grote",  "altijd", "nu",
    "hier",   "daar",  "hoe",    "wat",    "wie",
};

constexpr std::array<std::string_view, 96> kTrigramsPl = {
    " ni", "nie", "ie ", " si", "się", "ię ", " na", "na ", " do", "do ",
    " po", "po ", " pr", "prz", "rze", "ze ", " je", "jes", "est", "st ",
    " za", "za ", " od", "od ", " wy", " dl", "dla", "la ", " or", "ora",
    "raz", "az ", " ja", "jak", "ako", "ko ", " ty", "tyl", "ylk", "lko",
    " mo", "moż", "oże", "że ", " ba", "bar", "ard", "rdz", "dzo", " bę",
    "będ", "ędz", "dzi", "zie", "wsz", "szy", "zys", "yst", "stk", "kto",
    "któ", "tór", "tor", "óry", "óre", "óra", "ego", "go ", "ych", "ch ",
    "ach", "owi", "wie", "ści", "ci ", "czn", "zny", "nia", "ia ", "eni",
    "cze", "trz", "czy", "ani", "arz", "bez", "ez ", "str", "ron", "one",
    "owe", "owy", "ski", "ska", "kie", "ne ",
};

constexpr std::array<std::string_view, 58> kWordsPl = {
    "nie",      "się",    "sie",    "jest",     "oraz",   "przez",   "jako",
    "tylko",    "może",   "moze",   "bardzo",   "będzie", "bedzie",  "wszystkie",
    "które",    "ktore",  "który",  "ktory",    "która",  "ktora",   "których",
    "tego",     "także",  "takze",  "przed",    "między", "miedzy",  "podczas",
    "jednak",   "jeszcze", "został", "została", "można",  "mozna",   "trzeba",
    "ponieważ", "gdzie",  "kiedy",  "tutaj",    "teraz",  "dla",     "nad",
    "pod",      "bez",    "przy",   "lub",      "ale",    "czy",     "jak",
    "ten",      "tej",    "tym",    "ich",      "nas",    "nowy",    "czas",
    "rok",      "polski",
};

constexpr std::array<std::string_view, 90> kTrigramsTr = {
    " bi", "bir", "ir ", " ve", "ve ", " bu", "bu ", " iç", "içi", "çin",
    "in ", " il", "ile", "le ", " ol", "ola", "lan", "an ", "lar", "ler",
    "ar ", "er ", "rak", "ak ", " da", "dah", "aha", "ha ", " ço", "çok",
    "ok ", " an", "anc", "nca", "cak", " gi", "gib", "ibi", "bi ", " ka",
    "kad", "ada", "dar", " so", "son", "onr", "nra", "ra ", " ön", "önc",
    "nce", "ce ", " üz", "üze", "zer", "eri", "rin", "ind", "nde", "nda",
    "ara", "ras", "ası", "sın", " he", "her", " tü", "tüm", " ye", "yen",
    "eni", "ni ", " de", "değ", "eği", "ğil", " va", "var", " yo", "yok",
    "yor", "or ", "mak", "mek", "ek ", "dır", "dir", "tır", "tir", "nın",
};

constexpr std::array<std::string_view, 52> kWordsTr = {
    "bir",       "ve",      "bu",      "için",    "ile",      "olan",
    "olarak",    "daha",    "çok",     "ancak",   "gibi",     "kadar",
    "sonra",     "önce",    "üzerinde", "arasında", "her",    "tüm",
    "yeni",      "büyük",   "küçük",   "değil",   "var",      "yok",
    "oldu",      "olur",    "ediyor",  "yapılan", "tarafından", "şekilde",
    "zaman",     "şimdi",   "burada",  "nasıl",   "neden",    "hangi",
    "kendi",     "aynı",    "başka",   "ama",     "fakat",    "veya",
    "hem",       "bile",    "ise",     "böyle",   "şu",       "ben",
    "biz",       "siz",     "onlar",   "gün",
};

constexpr std::array<std::string_view, 90> kTrigramsVi = {
    "ng ", "nh ", "ch ", "tr ", "kh ", "th ", "ph ", " ng", " ch", " tr",
    " kh", " th", " ph", " củ", "của", "ủa ", " và", "và ", " cá", "các",
    "ác ", "tro", "ron", "ong", " là", "là ", " có", "có ", " đư", "đượ",
    "ược", "ợc ", "cho", "ho ", "khô", "hôn", "ông", "ngư", "gườ", "ười",
    "ời ", " mộ", "một", "ột ", " vớ", "với", "ới ", "nhữ", "hữn", "ững",
    " nà", "này", "ày ", "khi", "hi ", " để", "để ", " từ", "từ ", "trê",
    "rên", "ên ", " về", "về ", "như", "hư ", "nhi", "hiề", "iều", "ều ",
    "cũn", "ũng", "đan", "ang", "bằn", "ằng", "giữ", "iữa", "hoặ", "oặc",
    "nếu", "nên", "năm", "ngà", "gày", "thờ", "hời", "gia", "ian", "việ",
};

constexpr std::array<std::string_view, 54> kWordsVi = {
    "của",   "và",    "các",   "trong", "là",    "có",    "được",  "cho",
    "không", "người", "một",   "với",   "những", "này",   "khi",   "để",
    "từ",    "trên",  "về",    "như",   "nhưng", "theo",  "tại",   "sau",
    "trước", "nhiều", "rất",   "cũng",  "sẽ",    "đã",    "đang",  "bằng",
    "giữa",  "hoặc",  "nếu",   "vì",    "nên",   "mà",    "đó",    "đây",
    "năm",   "ngày",  "thời",  "gian",  "việt",  "nam",   "làm",   "biết",
    "hơn",   "mới",   "lớn",   "nhất",  "cần",   "phải",
};

constexpr std::array<std::string_view, 90> kTrigramsId = {
    "ang", "ng ", " ya", "yan", "kan", "an ", " da", "dan", " di", "di ",
    " me", "men", " be", "ber", " pe", "per", " te", "ter", "nya", "ya ",
    " un", "unt", "ntu", "tuk", "uk ", " de", "den", "eng", "nga", "gan",
    "dar", "ari", "ri ", " pa", "pad", "ada", "da ", "dal", "ala", "lam",
    "am ", " in", "ini", "ni ", " it", "itu", "tu ", " ti", "tid", "ida",
    "dak", "ak ", " ad", "lah", "ah ", " ak", "aka", " ju", "jug", "uga",
    "ga ", " at", "ata", "tau", "au ", " ol", "ole", "leh", "eh ", " bi",
    "bis", "isa", "dap", "apa", "pat", "tel", "ela", "sud", "uda", "dah",
    "leb", "ebi", "bih", "san", "gat", "seb", "eba", "bag", "agi", "kar",
};

constexpr std::array<std::string_view, 54> kWordsId = {
    "yang",    "dan",      "untuk",     "dengan",  "dari",    "pada",
    "dalam",   "ini",      "itu",       "tidak",   "adalah",  "akan",
    "juga",    "atau",     "oleh",      "bisa",    "dapat",   "telah",
    "sudah",   "lebih",    "sangat",    "sebagai", "karena",  "namun",
    "tetapi",  "antara",   "seperti",   "hanya",   "semua",   "setiap",
    "bahwa",   "saat",     "waktu",     "tahun",   "hari",    "baru",
    "besar",   "banyak",   "orang",     "negara",  "kami",    "kita",
    "mereka",  "anda",     "saya",      "harus",   "masih",   "belum",
    "selama",  "melalui",  "menjadi",   "memiliki", "melakukan", "tentang",
};

constexpr std::array<std::string_view, 90> kTrigramsSv = {
    " oc", "och", "ch ", " at", "att", "tt ", " de", "det", "et ", " so",
    "som", "om ", "en ", "er ", "ar ", " fö", "för", "ör ", " me", "med",
    "ed ", "den", " ti", "til", "ill", "ll ", " ha", "har", " in", "int",
    "nte", "te ", " et", "ett", " va", "var", " ja", "jag", "ag ", " ka",
    "kan", "an ", " ma", "man", "men", " vi", "vid", "id ", " fr", "frå",
    "rån", "ån ", " el", "ell", "lle", "ler", " oc", "ock", "cks", "kså",
    "så ", " sk", "ska", "kul", "ull", " ef", "eft", "fte", "ter", " un",
    "und", "nde", "der", "mel", "lan", " ut", "uta", "tan", " öv", "öve",
    "ver", " al", "all", "lla", " ba", "bar", "ing", "het", "ade", "igt",
};

constexpr std::array<std::string_view, 54> kWordsSv = {
    "och",    "att",   "det",    "som",    "för",    "med",    "den",
    "till",   "har",   "inte",   "ett",    "var",    "jag",    "kan",
    "man",    "men",   "vid",    "från",   "eller",  "också",  "ska",
    "skulle", "efter", "under",  "mellan", "utan",   "över",   "alla",
    "bara",   "sedan", "redan",  "när",    "här",    "där",    "hur",
    "vad",    "vem",   "mer",    "mycket", "även",   "blev",   "blir",
    "bli",    "nya",   "stor",   "stora",  "tid",    "år",     "dag",
    "mot",    "hos",   "genom",  "samt",   "dessa",
};

constexpr std::array<std::string_view, 90> kTrigramsCs = {
    " na", "na ", " je", "je ", " se", "se ", " pr", "pro", "ro ", " po",
    "po ", " za", "za ", " do", "do ", " ve", "ve ", " od", "od ", " ne",
    "nen", "ení", "ní ", " js", "jso", "sou", "ou ", "jse", "sem", "em ",
    " by", "byl", "yla", "ylo", "bud", "ude", " kt", "kte", "ter", "erý",
    "erá", "eré", "rý ", "rá ", "ré ", " ta", "tak", "aké", "ké ", " je",
    "ješ", "ešt", "ště", "tě ", " po", "pou", "ouz", "uze", " ve", "vel",
    "elm", "lmi", "neb", "ebo", "bo ", " al", "ale", "le ", " ab", "aby",
    "by ", " kd", "kdy", "dyž", "pře", "při", "ost", "ání", "ová", "ých",
    "eho", "ého", "pod", "dle", "mez", "ezi", "můž", "ůže", "moh", "oho",
};

constexpr std::array<std::string_view, 54> kWordsCs = {
    "jsou",    "jsem",    "není",   "byl",     "byla",    "bylo",   "bude",
    "budou",   "který",   "která",  "které",   "kteří",   "kterých", "také",
    "ještě",   "pouze",   "velmi",  "nebo",    "ale",     "aby",    "když",
    "protože", "podle",   "před",   "mezi",    "přes",    "proti",  "může",
    "mohou",   "mají",    "měli",   "tento",   "tato",    "toto",   "tyto",
    "jeho",    "její",    "jejich", "všechny", "kde",     "kdy",    "jak",
    "pro",     "při",     "nad",    "pod",     "bez",     "však",   "více",
    "nový",    "nové",    "čas",    "rok",     "české",
};

constexpr std::array<LanguageProfile, kLatinCount> kLatinProfiles = {{
    {"en", kTrigramsEn, kWordsEn},
    {"es", kTrigramsEs, kWordsEs},
    {"fr", kTrigramsFr, kWordsFr},
    {"de", kTrigramsDe, kWordsDe},
    {"pt", kTrigramsPt, kWordsPt},
    {"it", kTrigramsIt, kWordsIt},
    {"nl", kTrigramsNl, kWordsNl},
    {"pl", kTrigramsPl, kWordsPl},
    {"tr", kTrigramsTr, kWordsTr},
    {"vi", kTrigramsVi, kWordsVi},
    {"id", kTrigramsId, kWordsId},
    {"sv", kTrigramsSv, kWordsSv},
    {"cs", kTrigramsCs, kWordsCs},
}};

// Cyrillic trigram + word profiles for Russian vs Ukrainian.
constexpr std::array<std::string_view, 76> kTrigramsRu = {
    " чт", "что", "то ", "ого", "го ", "ени", "ние", "ие ", " пр", "про",
    "при", "ста", "ать", "ть ", "его", "ова", "тся", "ся ", "ост", "сть",
    " дл", "для", "ля ", " ил", "или", "ли ", " ка", "как", "ак ", " эт",
    "это", " не", "не ", " на", "на ", " по", "по ", " из", "из ", " от",
    "от ", " за", "за ", " до", "до ", " во", " вы", " мы", " он", " но",
    "все", "был", "под", "без", "так", "уже", "год", "раз", "бол", "нов",
    "вре", "рем", "чел", "стр", "ран", "ист", "пол", "раб", "сис", "тем",
    "дан", "ных", "ную", "ной", "ный", "ает",
};

constexpr std::array<std::string_view, 42> kWordsRu = {
    "что",     "это",     "как",    "для",    "или",    "при",    "было",
    "есть",    "может",   "также",  "только", "очень",  "после",  "через",
    "чтобы",   "когда",   "более",  "время",  "можно",  "нужно",  "если",
    "всех",    "этого",   "быть",   "были",   "будет",  "между",  "перед",
    "которые", "который", "которая", "однако", "сейчас", "здесь", "теперь",
    "потому",  "даже",    "уже",    "еще",    "ещё",    "этом",   "этой",
};

constexpr std::array<std::string_view, 76> kTrigramsUk = {
    " що", "що ", " дл", "для", "ля ", " пр", "про", "при", "ння", "ня ",
    "ати", "ти ", "ува", "ого", "го ", "ний", "ий ", "ної", "ої ", "них",
    "их ", "ною", "ою ", "іст", "сть", " ві", "від", "ід ", " пі", "під",
    "над", "без", "між", "або", "бо ", "ал ", "але", "ле ", "якщ", "кщо",
    "кол", "оли", "том", "ому", "яки", "кий", "ких", "яка", "яке", "цьо",
    "ьог", "цей", " це", "це ", "він", "вон", "она", "они", "наш", "ваш",
    "був", "бул", "буд", "мож", "пот", "трі", "ріб", "має", "ють", "ити",
    "ськ", "ьки", "ько", "ька", "кра", "аїн",
};

constexpr std::array<std::string_view, 42> kWordsUk = {
    "що",      "це",     "як",     "для",     "або",    "але",     "від",
    "під",     "при",    "було",   "буде",    "може",   "також",   "тільки",
    "дуже",    "після",  "через",  "щоб",     "коли",   "більше",  "час",
    "можна",   "потрібно", "який", "яка",     "яке",    "які",     "цього",
    "його",    "її",     "їх",     "вони",    "вона",   "він",     "якщо",
    "між",     "перед",  "зараз",  "тут",     "тепер",  "україни", "всіх",
};

char AsciiLower(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

// Decodes one UTF-8 codepoint starting at |input[pos]|, advancing |pos|.
// Returns false on invalid sequence (advancing |pos| by 1 byte).
bool DecodeUtf8(std::string_view input, size_t& pos, uint32_t& cp) {
  if (pos >= input.size()) {
    return false;
  }
  const uint8_t b0 = static_cast<uint8_t>(input[pos]);
  if (b0 < 0x80u) {
    cp = b0;
    pos += 1;
    return true;
  }
  if ((b0 & 0xE0u) == 0xC0u && pos + 1 < input.size()) {
    const uint8_t b1 = static_cast<uint8_t>(input[pos + 1]);
    if ((b1 & 0xC0u) == 0x80u) {
      const uint32_t val =
          ((static_cast<uint32_t>(b0 & 0x1Fu)) << 6) | (b1 & 0x3Fu);
      if (val >= 0x80u) {
        cp = val;
        pos += 2;
        return true;
      }
    }
  } else if ((b0 & 0xF0u) == 0xE0u && pos + 2 < input.size()) {
    const uint8_t b1 = static_cast<uint8_t>(input[pos + 1]);
    const uint8_t b2 = static_cast<uint8_t>(input[pos + 2]);
    if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
      const uint32_t val = ((static_cast<uint32_t>(b0 & 0x0Fu)) << 12) |
                           ((static_cast<uint32_t>(b1 & 0x3Fu)) << 6) |
                           (b2 & 0x3Fu);
      if (val >= 0x800u && !(val >= 0xD800u && val <= 0xDFFFu)) {
        cp = val;
        pos += 3;
        return true;
      }
    }
  } else if ((b0 & 0xF8u) == 0xF0u && pos + 3 < input.size()) {
    const uint8_t b1 = static_cast<uint8_t>(input[pos + 1]);
    const uint8_t b2 = static_cast<uint8_t>(input[pos + 2]);
    const uint8_t b3 = static_cast<uint8_t>(input[pos + 3]);
    if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u &&
        (b3 & 0xC0u) == 0x80u) {
      const uint32_t val = ((static_cast<uint32_t>(b0 & 0x07u)) << 18) |
                           ((static_cast<uint32_t>(b1 & 0x3Fu)) << 12) |
                           ((static_cast<uint32_t>(b2 & 0x3Fu)) << 6) |
                           (b3 & 0x3Fu);
      if (val >= 0x10000u && val <= 0x10FFFFu) {
        cp = val;
        pos += 4;
        return true;
      }
    }
  }
  pos += 1;
  cp = 0xFFFDu;
  return false;
}

void AppendUtf8(uint32_t cp, std::string& out) {
  if (cp < 0x80u) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800u) {
    out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp < 0x10000u) {
    out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else {
    out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  }
}

uint32_t LowercaseCodepoint(uint32_t cp) {
  // ASCII uppercase.
  if (cp >= 'A' && cp <= 'Z') {
    return cp + ('a' - 'A');
  }
  // Latin-1 Supplement uppercase (À..Ö, Ø..Þ).
  if ((cp >= 0x00C0u && cp <= 0x00D6u) || (cp >= 0x00D8u && cp <= 0x00DEu)) {
    return cp + 0x20u;
  }
  // Turkish dotted uppercase İ -> i.
  if (cp == 0x0130u) {
    return 'i';
  }
  // Latin Extended-A alternating upper/lower pairs (0x0100..0x017E).
  if (cp >= 0x0100u && cp <= 0x012Eu && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp >= 0x0132u && cp <= 0x0136u && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp >= 0x0139u && cp <= 0x0147u && (cp & 1u) == 1u) {
    return cp + 1u;
  }
  if (cp >= 0x014Au && cp <= 0x0176u && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp == 0x0178u) {
    return 0x00FFu;
  }
  if (cp >= 0x0179u && cp <= 0x017Du && (cp & 1u) == 1u) {
    return cp + 1u;
  }
  // Vietnamese Latin Extended-B Ơ/Ư.
  if (cp == 0x01A0u || cp == 0x01AFu) {
    return cp + 1u;
  }
  // Latin Extended Additional (Vietnamese precomposed tones 0x1EA0..0x1EF8).
  if (cp >= 0x1E00u && cp <= 0x1EFFu && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  // Cyrillic uppercase А..Я (0x0410..0x042F).
  if (cp >= 0x0410u && cp <= 0x042Fu) {
    return cp + 0x20u;
  }
  // Cyrillic extended uppercase Ё, Є, І, Ї, etc. (0x0400..0x040F).
  if (cp >= 0x0400u && cp <= 0x040Fu) {
    return cp + 0x50u;
  }
  // Ukrainian Ґ -> ґ.
  if (cp == 0x0490u) {
    return 0x0491u;
  }
  return cp;
}

bool IsLatinLetter(uint32_t cp) {
  if ((cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z')) {
    return true;
  }
  if (cp >= 0x00C0u && cp <= 0x00FFu && cp != 0x00D7u && cp != 0x00F7u) {
    return true;
  }
  if ((cp >= 0x0100u && cp <= 0x024Fu) || (cp >= 0x1E00u && cp <= 0x1EFFu)) {
    return true;
  }
  return false;
}

bool IsCyrillicLetter(uint32_t cp) {
  return (cp >= 0x0400u && cp <= 0x04FFu) || (cp >= 0x0500u && cp <= 0x052Fu);
}

bool IsArabicLetter(uint32_t cp) {
  // Exclude Arabic-Indic and Eastern Arabic-Indic digits.
  if ((cp >= 0x0660u && cp <= 0x0669u) || (cp >= 0x06F0u && cp <= 0x06F9u)) {
    return false;
  }
  return (cp >= 0x0600u && cp <= 0x06FFu) || (cp >= 0x0750u && cp <= 0x077Fu) ||
         (cp >= 0x08A0u && cp <= 0x08FFu) || (cp >= 0xFB50u && cp <= 0xFDFFu) ||
         (cp >= 0xFE70u && cp <= 0xFEFFu);
}

bool IsDevanagariLetter(uint32_t cp) {
  if (cp >= 0x0966u && cp <= 0x096Fu) {
    return false;
  }
  return (cp >= 0x0900u && cp <= 0x097Fu) || (cp >= 0xA8E0u && cp <= 0xA8FFu);
}

bool IsKana(uint32_t cp) {
  return (cp >= 0x3040u && cp <= 0x309Fu) || (cp >= 0x30A0u && cp <= 0x30FFu) ||
         (cp >= 0x31F0u && cp <= 0x31FFu) || (cp >= 0xFF66u && cp <= 0xFF9Fu);
}

bool IsHangul(uint32_t cp) {
  return (cp >= 0xAC00u && cp <= 0xD7AFu) || (cp >= 0x1100u && cp <= 0x11FFu) ||
         (cp >= 0x3130u && cp <= 0x318Fu);
}

bool IsHan(uint32_t cp) {
  return (cp >= 0x4E00u && cp <= 0x9FFFu) || (cp >= 0x3400u && cp <= 0x4DBFu) ||
         (cp >= 0xF900u && cp <= 0xFAFFu);
}

bool IsOtherScriptLetter(uint32_t cp) {
  // Greek, Hebrew, Thai, Georgian, Armenian, Bengali, Tamil, etc.
  return (cp >= 0x0370u && cp <= 0x03FFu) || (cp >= 0x0530u && cp <= 0x05FFu) ||
         (cp >= 0x0980u && cp <= 0x0EFFu) || (cp >= 0x10A0u && cp <= 0x10FFu);
}

// Strips URLs and email tokens so embedded ASCII links do not skew detection.
std::string StripUrlsAndEmails(std::string_view input) {
  const size_t limit = std::min(input.size(), kMaxDetectInputBytes);
  std::string out;
  out.reserve(limit);
  size_t i = 0;
  while (i < limit) {
    if (IsAsciiSpace(input[i])) {
      out.push_back(' ');
      ++i;
      continue;
    }
    const size_t start = i;
    while (i < limit && !IsAsciiSpace(input[i])) {
      ++i;
    }
    const std::string_view token = input.substr(start, i - start);
    bool skip = false;
    if (token.size() >= 7) {
      std::string prefix;
      const size_t plen = std::min<size_t>(token.size(), 8);
      prefix.reserve(plen);
      for (size_t k = 0; k < plen; ++k) {
        prefix.push_back(AsciiLower(token[k]));
      }
      if (prefix.starts_with("http://") || prefix.starts_with("https://") ||
          prefix.starts_with("www.") || prefix.starts_with("mailto:")) {
        skip = true;
      }
    }
    if (!skip && token.find('@') != std::string_view::npos &&
        token.find('.') != std::string_view::npos) {
      skip = true;
    }
    if (!skip) {
      out.append(token);
      out.push_back(' ');
    }
  }
  return out;
}

struct LatinTables {
  std::array<std::unordered_map<std::string_view, double>, kLatinCount>
      trigrams;
  std::array<std::unordered_map<std::string_view, double>, kLatinCount> words;
};

const LatinTables& GetLatinTables() {
  static const LatinTables* const tables = []() {
    auto* t = new LatinTables();
    for (size_t lang = 0; lang < kLatinCount; ++lang) {
      const auto& profile = kLatinProfiles[lang];
      const double n_tri = static_cast<double>(profile.trigrams.size());
      for (size_t i = 0; i < profile.trigrams.size(); ++i) {
        // Rank-decayed weight in [0.55, 1.45].
        const double w = 1.45 - 0.90 * (static_cast<double>(i) / n_tri);
        auto& slot = t->trigrams[lang][profile.trigrams[i]];
        if (w > slot) {
          slot = w;
        }
      }
      const double n_words = static_cast<double>(profile.words.size());
      for (size_t i = 0; i < profile.words.size(); ++i) {
        const double w = 2.6 - 1.2 * (static_cast<double>(i) / n_words);
        auto& slot = t->words[lang][profile.words[i]];
        if (w > slot) {
          slot = w;
        }
      }
    }
    return t;
  }();
  return *tables;
}

struct CyrillicTables {
  std::unordered_map<std::string_view, double> ru_tri;
  std::unordered_map<std::string_view, double> uk_tri;
  std::unordered_map<std::string_view, double> ru_words;
  std::unordered_map<std::string_view, double> uk_words;
};

const CyrillicTables& GetCyrillicTables() {
  static const CyrillicTables* const tables = []() {
    auto* t = new CyrillicTables();
    auto fill = [](auto& map, std::span<const std::string_view> items,
                   double hi, double span) {
      const double n = static_cast<double>(items.size());
      for (size_t i = 0; i < items.size(); ++i) {
        const double w = hi - span * (static_cast<double>(i) / n);
        auto& slot = map[items[i]];
        if (w > slot) {
          slot = w;
        }
      }
    };
    fill(t->ru_tri, kTrigramsRu, 1.45, 0.85);
    fill(t->uk_tri, kTrigramsUk, 1.45, 0.85);
    fill(t->ru_words, kWordsRu, 2.6, 1.1);
    fill(t->uk_words, kWordsUk, 2.6, 1.1);
    return t;
  }();
  return *tables;
}

bool IsVietnameseUniqueDiacritic(uint32_t cp) {
  if (cp == 0x0103u || cp == 0x0111u || cp == 0x01A1u || cp == 0x01B0u) {
    return true;  // ă, đ, ơ, ư
  }
  return cp >= 0x1EA0u && cp <= 0x1EF9u;  // Vietnamese precomposed tone vowels
}

void AccumulateDiacriticSignals(uint32_t cp,
                                std::array<double, kLatinCount>& bonus,
                                std::array<double, kLatinCount>& penalty) {
  // Vietnamese unique vowels / đ.
  if (IsVietnameseUniqueDiacritic(cp)) {
    bonus[kVi] += 6.0;
    for (size_t i = 0; i < kLatinCount; ++i) {
      if (i != kVi) penalty[i] += 1.5;
    }
    return;
  }
  switch (cp) {
    case 0x00DFu:  // ß (German)
      bonus[kDe] += 6.0;
      for (size_t i = 0; i < kLatinCount; ++i) {
        if (i != kDe) penalty[i] += 1.5;
      }
      break;
    case 0x00F1u:  // ñ (Spanish)
    case 0x00BFu:  // ¿
    case 0x00A1u:  // ¡
      bonus[kEs] += 5.5;
      for (size_t i = 0; i < kLatinCount; ++i) {
        if (i != kEs) penalty[i] += 1.2;
      }
      break;
    case 0x00E3u:  // ã (Portuguese)
    case 0x00F5u:  // õ (Portuguese)
      bonus[kPt] += 5.5;
      for (size_t i = 0; i < kLatinCount; ++i) {
        if (i != kPt) penalty[i] += 1.2;
      }
      break;
    case 0x0142u:  // ł (Polish)
    case 0x0105u:  // ą
    case 0x0119u:  // ę
    case 0x015Bu:  // ś
    case 0x017Au:  // ź
    case 0x017Cu:  // ż
    case 0x0107u:  // ć
    case 0x0144u:  // ń
      bonus[kPl] += 5.5;
      for (size_t i = 0; i < kLatinCount; ++i) {
        if (i != kPl) penalty[i] += 1.4;
      }
      break;
    case 0x0159u:  // ř (Czech)
    case 0x011Bu:  // ě
    case 0x016Fu:  // ů
    case 0x010Fu:  // ď
    case 0x0165u:  // ť
    case 0x0148u:  // ň
      bonus[kCs] += 6.0;
      for (size_t i = 0; i < kLatinCount; ++i) {
        if (i != kCs) penalty[i] += 1.4;
      }
      break;
    case 0x010Du:  // č (Czech)
    case 0x0161u:  // š
    case 0x017Eu:  // ž
      bonus[kCs] += 4.5;
      for (size_t i = 0; i < kLatinCount; ++i) {
        if (i != kCs) penalty[i] += 1.0;
      }
      break;
    case 0x011Fu:  // ğ (Turkish)
    case 0x0131u:  // ı (Turkish dotless i)
    case 0x015Fu:  // ş (Turkish)
      bonus[kTr] += 6.0;
      for (size_t i = 0; i < kLatinCount; ++i) {
        if (i != kTr) penalty[i] += 1.5;
      }
      break;
    case 0x00E5u:  // å (Swedish)
      bonus[kSv] += 6.0;
      for (size_t i = 0; i < kLatinCount; ++i) {
        if (i != kSv) penalty[i] += 1.5;
      }
      break;
    case 0x0153u:  // œ (French)
      bonus[kFr] += 5.0;
      break;
    case 0x00E7u:  // ç (French, Portuguese, Turkish)
      bonus[kFr] += 2.0;
      bonus[kPt] += 2.2;
      bonus[kTr] += 2.2;
      penalty[kEn] += 0.6;
      penalty[kDe] += 0.6;
      penalty[kSv] += 0.6;
      penalty[kId] += 0.6;
      break;
    case 0x00E4u:  // ä (German, Swedish)
    case 0x00F6u:  // ö (German, Swedish, Turkish)
      bonus[kDe] += 2.5;
      bonus[kSv] += 2.8;
      if (cp == 0x00F6u) {
        bonus[kTr] += 2.2;
      }
      penalty[kEn] += 0.5;
      penalty[kEs] += 0.5;
      penalty[kPt] += 0.5;
      penalty[kIt] += 0.5;
      penalty[kId] += 0.5;
      break;
    case 0x00FCu:  // ü (German, Turkish)
      bonus[kDe] += 2.4;
      bonus[kTr] += 2.6;
      penalty[kEn] += 0.4;
      penalty[kIt] += 0.4;
      penalty[kId] += 0.4;
      break;
    case 0x00E9u:  // é
      bonus[kFr] += 1.1;
      bonus[kEs] += 0.8;
      bonus[kPt] += 0.8;
      bonus[kCs] += 0.8;
      bonus[kIt] += 0.4;
      break;
    case 0x00E8u:  // è
    case 0x00E0u:  // à
    case 0x00F9u:  // ù
      bonus[kFr] += 1.3;
      bonus[kIt] += 1.3;
      break;
    case 0x00ECu:  // ì
    case 0x00F2u:  // ò
      bonus[kIt] += 1.5;
      break;
    case 0x00EAu:  // ê
    case 0x00F4u:  // ô
      bonus[kFr] += 1.2;
      bonus[kPt] += 1.3;
      break;
    case 0x00E1u:  // á
    case 0x00EDu:  // í
    case 0x00F3u:  // ó
    case 0x00FAu:  // ú
      bonus[kEs] += 0.9;
      bonus[kPt] += 0.8;
      bonus[kCs] += 0.9;
      if (cp == 0x00F3u) {
        bonus[kPl] += 1.0;
      }
      break;
    case 0x00FDu:  // ý (Czech)
      bonus[kCs] += 2.5;
      break;
    default:
      break;
  }
}

int FindLatinIndex(std::string_view code) {
  for (size_t i = 0; i < kLatinCount; ++i) {
    if (kLatinLanguages[i] == code) {
      return static_cast<int>(i);
    }
  }
  return -1;
}

DetectionResult DetectLatin(const std::vector<uint32_t>& codepoints,
                            size_t latin_count,
                            std::string_view hint) {
  DetectionResult result;
  const int hint_idx = FindLatinIndex(hint);

  // Require enough Latin letters to avoid false positives on tiny snippets.
  const size_t min_letters = (hint_idx >= 0) ? 8 : 12;
  if (latin_count < min_letters) {
    return result;
  }

  // Build space-delimited lowercase codepoint stream for codepoint trigrams,
  // plus word list and diacritic counts.
  std::vector<uint32_t> stream;
  stream.reserve(codepoints.size() + 2);
  stream.push_back(' ');

  std::vector<std::string> words;
  std::string current_word;
  std::array<double, kLatinCount> diacritic_bonus{};
  std::array<double, kLatinCount> diacritic_penalty{};
  bool prev_space = true;

  for (uint32_t raw_cp : codepoints) {
    const uint32_t cp = LowercaseCodepoint(raw_cp);
    // Keep Spanish inverted punctuation as diacritic signals.
    if (cp == 0x00BFu || cp == 0x00A1u) {
      AccumulateDiacriticSignals(cp, diacritic_bonus, diacritic_penalty);
      continue;
    }
    if (IsLatinLetter(cp)) {
      stream.push_back(cp);
      AppendUtf8(cp, current_word);
      if (cp >= 0x0080u) {
        AccumulateDiacriticSignals(cp, diacritic_bonus, diacritic_penalty);
      }
      prev_space = false;
    } else if (cp == '\'' || cp == 0x2019u) {
      // Preserve apostrophe in trigram stream for French/Italian ("l'", "qu'")
      // while separating words cleanly.
      if (!prev_space) {
        stream.push_back('\'');
      }
      if (!current_word.empty()) {
        words.push_back(std::move(current_word));
        current_word.clear();
      }
    } else {
      if (!current_word.empty()) {
        words.push_back(std::move(current_word));
        current_word.clear();
      }
      if (!prev_space) {
        stream.push_back(' ');
        prev_space = true;
      }
    }
  }
  if (!current_word.empty()) {
    words.push_back(std::move(current_word));
  }
  if (!prev_space) {
    stream.push_back(' ');
  }

  if (stream.size() < 4) {
    return result;
  }

  const LatinTables& tables = GetLatinTables();
  std::array<double, kLatinCount> tri_score{};
  std::array<size_t, kLatinCount> tri_hits{};
  std::array<double, kLatinCount> word_score{};
  std::array<size_t, kLatinCount> word_hits{};

  size_t total_trigrams = 0;
  std::string gram;
  gram.reserve(12);
  for (size_t i = 0; i + 2 < stream.size(); ++i) {
    // Skip triple-space or apostrophe-only noise.
    if (stream[i] == ' ' && stream[i + 1] == ' ') {
      continue;
    }
    gram.clear();
    AppendUtf8(stream[i], gram);
    AppendUtf8(stream[i + 1], gram);
    AppendUtf8(stream[i + 2], gram);
    ++total_trigrams;
    for (size_t lang = 0; lang < kLatinCount; ++lang) {
      auto it = tables.trigrams[lang].find(gram);
      if (it != tables.trigrams[lang].end()) {
        tri_score[lang] += it->second;
        tri_hits[lang] += 1;
      }
    }
  }

  size_t total_words = 0;
  for (const std::string& w : words) {
    if (w.size() < 2 || w.size() > 24) {
      continue;
    }
    ++total_words;
    for (size_t lang = 0; lang < kLatinCount; ++lang) {
      auto it = tables.words[lang].find(w);
      if (it != tables.words[lang].end()) {
        word_score[lang] += it->second;
        word_hits[lang] += 1;
      }
    }
  }

  if (total_trigrams == 0) {
    return result;
  }

  const double inv_tri = 1.0 / static_cast<double>(total_trigrams);
  const double inv_words =
      1.0 / static_cast<double>(std::max<size_t>(total_words, 1));
  const double inv_letters =
      1.0 / static_cast<double>(std::max<size_t>(latin_count, 1));

  std::array<double, kLatinCount> combined{};
  size_t best_idx = 0;
  size_t second_idx = 1;
  double best_score = -1e9;
  double second_score = -1e9;

  for (size_t lang = 0; lang < kLatinCount; ++lang) {
    const double t_norm = tri_score[lang] * inv_tri;
    const double w_norm = word_score[lang] * inv_words;
    const double d_norm =
        (diacritic_bonus[lang] - diacritic_penalty[lang]) * inv_letters;
    const double score = t_norm * 1.15 + w_norm * 0.95 + d_norm * 1.20;
    combined[lang] = score;
    if (score > best_score) {
      second_score = best_score;
      second_idx = best_idx;
      best_score = score;
      best_idx = lang;
    } else if (score > second_score) {
      second_score = score;
      second_idx = lang;
    }
  }
  (void)second_idx;

  // Evidence gate: reject random gibberish or strings with almost no real
  // trigrams/words matching any language profile.
  const double best_tri_rate =
      static_cast<double>(tri_hits[best_idx]) * inv_tri;
  const double best_word_rate =
      static_cast<double>(word_hits[best_idx]) * inv_words;
  const bool has_strong_diacritic =
      (diacritic_bonus[best_idx] >= 5.0 && best_tri_rate >= 0.08) ||
      (diacritic_bonus[best_idx] >= 15.0 &&
       diacritic_bonus[best_idx] > diacritic_penalty[best_idx] * 2.0 &&
       (best_tri_rate >= 0.02 || best_word_rate >= 0.05));

  if (best_score < 0.22 ||
      (best_tri_rate < 0.14 && best_word_rate < 0.12 &&
       !has_strong_diacritic)) {
    result.confidence = std::clamp(best_score * 0.8, 0.0, 0.35);
    return result;
  }

  size_t chosen_idx = best_idx;
  bool used_hint = false;

  const double denom = std::max(best_score, 0.001);
  const double raw_margin = std::max(0.0, (best_score - second_score) / denom);

  // Calibrate base confidence from evidence quality, margin, and text length.
  const double len_factor =
      std::min(1.0, static_cast<double>(latin_count) / 48.0);
  const double evidence_factor = std::min(1.0, best_score / 0.95);
  double confidence = 0.36 + 0.26 * evidence_factor + 0.28 * raw_margin +
                      0.08 * len_factor;

  // Honor <html lang> hint only when consistent with script and text evidence.
  if (hint_idx >= 0) {
    const size_t h = static_cast<size_t>(hint_idx);
    if (h == best_idx) {
      confidence = std::min(0.99, confidence + 0.08);
      used_hint = true;
    } else {
      const double hint_score = combined[h];
      const double ratio = hint_score / denom;
      // Only let hint break a close tie when hint has solid positive evidence
      // and is not contradicted by foreign diacritics.
      if (hint_score >= 0.25 && ratio >= 0.72 && raw_margin < 0.28 &&
          diacritic_penalty[h] <= diacritic_bonus[h] + 1.0) {
        chosen_idx = h;
        confidence = std::clamp(0.62 + 0.24 * ratio * len_factor, 0.62, 0.86);
        used_hint = true;
      }
    }
  }

  confidence = std::clamp(confidence, 0.0, 0.99);
  if (confidence < kDefaultMinDetectionConfidence) {
    result.confidence = confidence;
    return result;
  }

  result.language = std::string(kLatinLanguages[chosen_idx]);
  result.confidence = confidence;
  result.is_reliable = true;
  result.used_html_lang_hint = used_hint;
  return result;
}

DetectionResult DetectCyrillic(const std::vector<uint32_t>& codepoints,
                               size_t cyrillic_count,
                               std::string_view hint) {
  DetectionResult result;
  if (cyrillic_count < 8) {
    return result;
  }

  std::vector<uint32_t> stream;
  stream.reserve(codepoints.size() + 2);
  stream.push_back(' ');

  std::vector<std::string> words;
  std::string current_word;
  double ru_exclusive = 0.0;
  double uk_exclusive = 0.0;
  bool prev_space = true;

  for (uint32_t raw_cp : codepoints) {
    const uint32_t cp = LowercaseCodepoint(raw_cp);
    if (IsCyrillicLetter(cp)) {
      stream.push_back(cp);
      AppendUtf8(cp, current_word);
      prev_space = false;
      // Ukrainian-only letters: є (0x0454), і (0x0456), ї (0x0457), ґ (0x0491).
      if (cp == 0x0454u || cp == 0x0456u || cp == 0x0457u || cp == 0x0491u) {
        uk_exclusive += 1.0;
      }
      // Russian-only letters: ы (0x044B), ъ (0x044A), э (0x044D), ё (0x0451).
      if (cp == 0x044Bu || cp == 0x044Au || cp == 0x044Du || cp == 0x0451u) {
        ru_exclusive += 1.0;
      }
    } else {
      if (!current_word.empty()) {
        words.push_back(std::move(current_word));
        current_word.clear();
      }
      if (!prev_space) {
        stream.push_back(' ');
        prev_space = true;
      }
    }
  }
  if (!current_word.empty()) {
    words.push_back(std::move(current_word));
  }
  if (!prev_space) {
    stream.push_back(' ');
  }

  const CyrillicTables& tables = GetCyrillicTables();
  double ru_tri = 0.0;
  double uk_tri = 0.0;
  size_t ru_tri_hits = 0;
  size_t uk_tri_hits = 0;
  size_t total_tri = 0;
  std::string gram;
  gram.reserve(12);
  for (size_t i = 0; i + 2 < stream.size(); ++i) {
    if (stream[i] == ' ' && stream[i + 1] == ' ') {
      continue;
    }
    gram.clear();
    AppendUtf8(stream[i], gram);
    AppendUtf8(stream[i + 1], gram);
    AppendUtf8(stream[i + 2], gram);
    ++total_tri;
    if (auto it = tables.ru_tri.find(gram); it != tables.ru_tri.end()) {
      ru_tri += it->second;
      ++ru_tri_hits;
    }
    if (auto it = tables.uk_tri.find(gram); it != tables.uk_tri.end()) {
      uk_tri += it->second;
      ++uk_tri_hits;
    }
  }

  double ru_word = 0.0;
  double uk_word = 0.0;
  size_t total_words = 0;
  for (const std::string& w : words) {
    if (w.size() < 4) {  // 2 Cyrillic chars in UTF-8 = 4 bytes
      continue;
    }
    ++total_words;
    if (auto it = tables.ru_words.find(w); it != tables.ru_words.end()) {
      ru_word += it->second;
    }
    if (auto it = tables.uk_words.find(w); it != tables.uk_words.end()) {
      uk_word += it->second;
    }
  }

  if (total_tri == 0) {
    return result;
  }

  const double inv_tri = 1.0 / static_cast<double>(total_tri);
  const double inv_words =
      1.0 / static_cast<double>(std::max<size_t>(total_words, 1));
  const double inv_chars =
      1.0 / static_cast<double>(std::max<size_t>(cyrillic_count, 1));

  const double ru_score = (ru_tri * inv_tri) * 1.2 +
                          (ru_word * inv_words) * 1.0 +
                          (ru_exclusive * 8.0 - uk_exclusive * 4.0) * inv_chars;
  const double uk_score = (uk_tri * inv_tri) * 1.2 +
                          (uk_word * inv_words) * 1.0 +
                          (uk_exclusive * 8.0 - ru_exclusive * 4.0) * inv_chars;

  const double best_tri_rate =
      static_cast<double>(std::max(ru_tri_hits, uk_tri_hits)) * inv_tri;
  const double best_score = std::max(ru_score, uk_score);
  const double second_score = std::min(ru_score, uk_score);

  if (best_score < 0.18 && ru_exclusive == 0.0 && uk_exclusive == 0.0) {
    result.confidence = std::clamp(best_tri_rate, 0.0, 0.35);
    return result;
  }

  std::string chosen = (uk_score > ru_score) ? "uk" : "ru";
  const double denom = std::max(best_score, 0.001);
  const double margin = std::max(0.0, (best_score - second_score) / denom);
  const double len_factor =
      std::min(1.0, static_cast<double>(cyrillic_count) / 36.0);
  double confidence = 0.54 + 0.24 * std::min(1.0, best_score / 0.8) +
                      0.14 * margin + 0.06 * len_factor;

  bool used_hint = false;
  if (hint == "ru" || hint == "uk") {
    if (hint == chosen) {
      confidence = std::min(0.99, confidence + 0.07);
      used_hint = true;
    } else if (hint == "uk" && ru_exclusive == 0.0 && margin < 0.30) {
      chosen = "uk";
      confidence = std::clamp(0.68 + 0.15 * len_factor, 0.65, 0.88);
      used_hint = true;
    } else if (hint == "ru" && uk_exclusive == 0.0 && margin < 0.30) {
      chosen = "ru";
      confidence = std::clamp(0.68 + 0.15 * len_factor, 0.65, 0.88);
      used_hint = true;
    }
  }

  confidence = std::clamp(confidence, 0.0, 0.99);
  if (confidence < kDefaultMinDetectionConfidence) {
    result.confidence = confidence;
    return result;
  }
  result.language = std::move(chosen);
  result.confidence = confidence;
  result.is_reliable = true;
  result.used_html_lang_hint = used_hint;
  return result;
}

bool HostMatchesRule(std::string_view host, std::string_view rule) {
  if (host.empty() || rule.empty()) {
    return false;
  }
  std::string norm_rule = NormalizeSiteHost(rule);
  if (norm_rule.empty()) {
    // Allow leading-dot subdomain rules like ".example.com".
    if (rule.size() > 1 && rule.front() == '.') {
      norm_rule = NormalizeSiteHost(rule.substr(1));
    }
  }
  if (norm_rule.empty()) {
    return false;
  }
  if (host == norm_rule) {
    return true;
  }
  if (host.size() > norm_rule.size() + 1 && host.ends_with(norm_rule) &&
      host[host.size() - norm_rule.size() - 1] == '.') {
    return true;
  }
  return false;
}

}  // namespace

std::span<const std::string_view> SupportedLanguages() {
  return kSupportedLanguages;
}

std::string NormalizeLanguageCode(std::string_view raw_tag) {
  size_t begin = 0;
  size_t end = raw_tag.size();
  while (begin < end && IsAsciiSpace(raw_tag[begin])) {
    ++begin;
  }
  while (end > begin && IsAsciiSpace(raw_tag[end - 1])) {
    --end;
  }
  if (begin >= end) {
    return {};
  }
  const std::string_view trimmed = raw_tag.substr(begin, end - begin);
  size_t sep = 0;
  while (sep < trimmed.size() && trimmed[sep] != '-' && trimmed[sep] != '_') {
    ++sep;
  }
  const std::string_view primary = trimmed.substr(0, sep);
  if (primary.size() < 2 || primary.size() > 3) {
    return {};
  }
  std::string lowered;
  lowered.reserve(primary.size());
  for (char c : primary) {
    if (!IsAsciiAlpha(c)) {
      return {};
    }
    lowered.push_back(AsciiLower(c));
  }
  // Common legacy ISO-639 aliases.
  if (lowered == "in") {
    return "id";
  }
  if (lowered == "jp") {
    return "ja";
  }
  if (lowered == "und" || lowered == "zxx" || lowered == "mul") {
    return {};
  }
  if (lowered.size() != 2) {
    return {};
  }
  return lowered;
}

bool IsSupportedLanguage(std::string_view code) {
  const std::string norm = NormalizeLanguageCode(code);
  if (norm.empty()) {
    return false;
  }
  return std::find(kSupportedLanguages.begin(), kSupportedLanguages.end(),
                   norm) != kSupportedLanguages.end();
}

DetectionResult DetectLanguage(std::string_view text,
                               std::string_view html_lang_hint) {
  DetectionResult result;
  if (text.empty()) {
    return result;
  }

  const std::string norm_hint = NormalizeLanguageCode(html_lang_hint);
  const std::string_view valid_hint =
      IsSupportedLanguage(norm_hint) ? std::string_view(norm_hint) : "";

  const std::string cleaned = StripUrlsAndEmails(text);
  std::vector<uint32_t> codepoints;
  codepoints.reserve(cleaned.size());

  size_t latin_count = 0;
  size_t cyrillic_count = 0;
  size_t arabic_count = 0;
  size_t devanagari_count = 0;
  size_t kana_count = 0;
  size_t hangul_count = 0;
  size_t han_count = 0;
  size_t other_script_count = 0;

  size_t pos = 0;
  while (pos < cleaned.size()) {
    uint32_t cp = 0;
    if (!DecodeUtf8(cleaned, pos, cp)) {
      continue;
    }
    codepoints.push_back(cp);
    if (IsLatinLetter(cp)) {
      ++latin_count;
    } else if (IsCyrillicLetter(cp)) {
      ++cyrillic_count;
    } else if (IsArabicLetter(cp)) {
      ++arabic_count;
    } else if (IsDevanagariLetter(cp)) {
      ++devanagari_count;
    } else if (IsKana(cp)) {
      ++kana_count;
    } else if (IsHangul(cp)) {
      ++hangul_count;
    } else if (IsHan(cp)) {
      ++han_count;
    } else if (IsOtherScriptLetter(cp)) {
      ++other_script_count;
    }
  }

  const size_t total_letters = latin_count + cyrillic_count + arabic_count +
                               devanagari_count + kana_count + hangul_count +
                               han_count + other_script_count;
  if (total_letters == 0) {
    return result;
  }

  // Abstain when an unsupported script (e.g. Greek, Thai, Hebrew) dominates.
  if (other_script_count * 2 > total_letters) {
    return result;
  }

  // 1. CJK scripts: Japanese (ja), Korean (ko), Chinese (zh).
  const size_t cjk_count = kana_count + hangul_count + han_count;
  if (cjk_count >= 4 && cjk_count * 100 >= total_letters * 30) {
    const double len_boost =
        std::min(0.16, static_cast<double>(cjk_count) / 120.0);
    if (hangul_count >= 3 && hangul_count >= kana_count &&
        hangul_count * 3 >= cjk_count) {
      result.language = "ko";
      result.confidence = std::min(0.99, 0.80 + len_boost);
      result.is_reliable = true;
      if (valid_hint == "ko") {
        result.confidence = std::min(0.99, result.confidence + 0.04);
        result.used_html_lang_hint = true;
      }
      return result;
    }
    if (kana_count >= 2 || (kana_count >= 1 && han_count >= 3)) {
      result.language = "ja";
      result.confidence = std::min(0.99, 0.80 + len_boost);
      result.is_reliable = true;
      if (valid_hint == "ja") {
        result.confidence = std::min(0.99, result.confidence + 0.04);
        result.used_html_lang_hint = true;
      }
      return result;
    }
    if (han_count >= 4) {
      // Pure-Han headlines can be Japanese when explicitly tagged lang="ja".
      if (valid_hint == "ja") {
        result.language = "ja";
        result.confidence = std::min(0.90, 0.72 + len_boost);
        result.is_reliable = true;
        result.used_html_lang_hint = true;
        return result;
      }
      result.language = "zh";
      result.confidence = std::min(0.98, 0.78 + len_boost);
      result.is_reliable = true;
      if (valid_hint == "zh") {
        result.confidence = std::min(0.99, result.confidence + 0.05);
        result.used_html_lang_hint = true;
      }
      return result;
    }
  }

  // 2. Arabic script (ar).
  if (arabic_count >= 6 && arabic_count * 100 >= total_letters * 45) {
    const double len_boost =
        std::min(0.16, static_cast<double>(arabic_count) / 120.0);
    result.language = "ar";
    result.confidence = std::min(0.98, 0.78 + len_boost);
    result.is_reliable = true;
    if (valid_hint == "ar") {
      result.confidence = std::min(0.99, result.confidence + 0.04);
      result.used_html_lang_hint = true;
    }
    return result;
  }

  // 3. Devanagari script (hi).
  if (devanagari_count >= 6 && devanagari_count * 100 >= total_letters * 45) {
    const double len_boost =
        std::min(0.16, static_cast<double>(devanagari_count) / 120.0);
    result.language = "hi";
    result.confidence = std::min(0.98, 0.78 + len_boost);
    result.is_reliable = true;
    if (valid_hint == "hi") {
      result.confidence = std::min(0.99, result.confidence + 0.04);
      result.used_html_lang_hint = true;
    }
    return result;
  }

  // 4. Cyrillic script (ru vs uk).
  if (cyrillic_count >= 8 && cyrillic_count * 100 >= total_letters * 45) {
    return DetectCyrillic(codepoints, cyrillic_count, valid_hint);
  }

  // 5. Latin script (13 languages).
  if (latin_count * 100 >= total_letters * 55) {
    return DetectLatin(codepoints, latin_count, valid_hint);
  }

  return result;
}

std::string NormalizeSiteHost(std::string_view site_or_url) {
  size_t begin = 0;
  size_t end = site_or_url.size();
  while (begin < end && IsAsciiSpace(site_or_url[begin])) {
    ++begin;
  }
  while (end > begin && IsAsciiSpace(site_or_url[end - 1])) {
    --end;
  }
  if (begin >= end) {
    return {};
  }
  std::string_view s = site_or_url.substr(begin, end - begin);

  // Check for explicit scheme (e.g. "https://...", "chrome://...", "about:...").
  const size_t scheme_sep = s.find("://");
  if (scheme_sep != std::string_view::npos) {
    std::string scheme;
    scheme.reserve(scheme_sep);
    for (size_t i = 0; i < scheme_sep; ++i) {
      scheme.push_back(AsciiLower(s[i]));
    }
    if (scheme != "http" && scheme != "https") {
      return {};
    }
    s = s.substr(scheme_sep + 3);
  } else {
    // Reject non-hierarchical schemes like "about:blank", "data:...",
    // "javascript:...", "mailto:..." while allowing "host:port".
    const size_t colon = s.find(':');
    if (colon != std::string_view::npos) {
      const std::string_view after = s.substr(colon + 1);
      bool port_only = !after.empty();
      for (char c : after) {
        if (c == '/' || c == '?' || c == '#') {
          break;
        }
        if (c < '0' || c > '9') {
          port_only = false;
          break;
        }
      }
      if (!port_only) {
        return {};
      }
    }
  }

  // Strip path, query, fragment.
  const size_t slash = s.find_first_of("/?#");
  if (slash != std::string_view::npos) {
    s = s.substr(0, slash);
  }
  // Strip userinfo if present.
  const size_t at = s.rfind('@');
  if (at != std::string_view::npos) {
    s = s.substr(at + 1);
  }
  // Strip port (not inside IPv6 brackets).
  if (!s.empty() && s.front() != '[') {
    const size_t port = s.rfind(':');
    if (port != std::string_view::npos) {
      s = s.substr(0, port);
    }
  }
  // Strip trailing dot.
  while (!s.empty() && s.back() == '.') {
    s.remove_suffix(1);
  }
  if (s.empty() || s.size() > 253 || s.front() == '.') {
    return {};
  }

  std::string host;
  host.reserve(s.size());
  for (char c : s) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc <= 0x20u || uc >= 0x7Fu) {
      return {};
    }
    host.push_back(AsciiLower(c));
  }
  return host;
}

bool ShouldOfferTranslate(
    const DetectionResult& detected,
    std::string_view ui_lang,
    std::span<const std::string> never_translate_langs,
    std::span<const std::string> never_translate_sites,
    std::string_view page_host,
    double min_confidence) {
  if (!detected.is_reliable || detected.language.empty() ||
      detected.confidence < min_confidence) {
    return false;
  }

  const std::string norm_detected = NormalizeLanguageCode(detected.language);
  const std::string norm_ui = NormalizeLanguageCode(ui_lang);
  if (norm_detected.empty() || norm_ui.empty() ||
      !IsSupportedLanguage(norm_detected)) {
    return false;
  }
  if (norm_detected == norm_ui) {
    return false;
  }

  for (const std::string& blocked_lang : never_translate_langs) {
    if (NormalizeLanguageCode(blocked_lang) == norm_detected) {
      return false;
    }
  }

  if (!page_host.empty()) {
    const std::string norm_host = NormalizeSiteHost(page_host);
    if (norm_host.empty()) {
      return false;
    }
    for (const std::string& blocked_site : never_translate_sites) {
      if (HostMatchesRule(norm_host, blocked_site)) {
        return false;
      }
    }
  }

  return true;
}

}  // namespace boring::translate

// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_TRACKING_PARAMS_H_
#define COMPONENTS_BORING_PRIVACY_TRACKING_PARAMS_H_

#include <optional>
#include <string>
#include <string_view>

#include "url/gurl.h"

namespace boring {

// The same address with known tracking parameters (fbclid, gclid,
// msclkid and the rest of Brave's list) taken out of the query, or
// nothing when there were none. Everything else about the address is
// left exactly as it was. See tracking_params.cc, MPL-2.0.
std::optional<GURL> StripTrackingParams(const GURL& url);

// Strips click-IDs and campaign/share tracking parameters (utm_*, mtm_*,
// pk_*, hsa_*, mc_cid, mc_eid, fbclid, gclid, dclid, msclkid, twclid, yclid,
// ttclid, wickedid, oly_anon_id, oly_enc_id, vero_id, _hsenc, _hsmi, s_cid,
// plus domain-scoped trackers such as si on YouTube/Spotify, ei/ved on Google,
// igsh/igshid on Instagram, ref_src/ref_url on X/Twitter, and conditional
// email tokens like ck_subscriber_id/mkt_tok outside /unsubscribe paths) from
// HTTP(S) URLs when copying a link. Matches query keys ASCII case-insensitively
// (including empty-value tracking params), preserves functional query
// parameters and #fragments, and returns non-HTTP(S) and exempt URLs unchanged.
std::string StripTrackingParamsForCopy(std::string_view url);

// Same registrable domain, the test for "this site linking to itself".
bool IsSameSite(const GURL& a, const GURL& b);

}  // namespace boring

#endif  // COMPONENTS_BORING_PRIVACY_TRACKING_PARAMS_H_

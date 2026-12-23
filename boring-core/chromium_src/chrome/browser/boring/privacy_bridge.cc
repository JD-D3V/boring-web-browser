// Copyright 2026 boring. BSD style license.

// The chrome/browser half of components/boring/privacy/privacy_state.h,
// built as part of chrome/browser (see its sources in
// chrome/browser/BUILD.gn). No global, nothing runs before main.

#include "components/boring/privacy/privacy_state.h"

#include <optional>
#include <string>
#include <string_view>

#include "base/strings/string_util.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/net/secure_dns_config.h"
#include "chrome/browser/net/stub_resolver_config_reader.h"
#include "chrome/browser/net/system_network_context_manager.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/common/pref_names.h"
#include "components/boring/privacy/doh_providers.h"
#include "components/prefs/pref_service.h"
#include "content/public/browser/browser_context.h"
#include "net/dns/public/dns_over_https_config.h"
#include "net/dns/public/secure_dns_mode.h"

namespace boring {

PrivacyState GetPrivacyState(content::BrowserContext* context) {
  PrivacyState state;

  // Secure DNS is a machine-wide setting, kept in local state.
  PrefService* local_state =
      g_browser_process ? g_browser_process->local_state() : nullptr;
  if (local_state) {
    state.dns_mode = local_state->GetString(prefs::kDnsOverHttpsMode);
    state.dns_server = local_state->GetString(prefs::kDnsOverHttpsTemplates);
    state.dns_managed =
        local_state->IsManagedPreference(prefs::kDnsOverHttpsMode);
    state.dns_templates_managed =
        local_state->IsManagedPreference(prefs::kDnsOverHttpsTemplates);
    state.dns_provider_id = IdentifyDohProviderFromTemplate(state.dns_server);
  }
  // Only Quad9's filtering service blocks threats; its unfiltered
  // address (dns10.quad9.net) does not, and neither does anyone else's
  // resolver as far as we know, so nothing else is credited with it.
  // True only when the lookup really goes to Quad9 and nowhere else: secure
  // mode (not automatic, which can fall back to the system resolver), Quad9
  // the only server, and no policy or parental control in the way.
  SecureDnsConfig config = SystemNetworkContextManager::
      GetStubResolverConfigReader()->GetSecureDnsConfiguration(false);
  const bool os_or_env_managed =
      config.management_mode() != SecureDnsConfig::ManagementMode::kNoOverride;
  state.dns_managed = state.dns_managed || os_or_env_managed;
  const auto& servers = config.doh_servers().servers();
  state.dns_filters_threats =
      config.mode() == net::SecureDnsMode::kSecure && !os_or_env_managed &&
      !state.dns_managed && servers.size() == 1 &&
      base::StartsWith(servers[0].server_template(),
                       "https://dns.quad9.net/") &&
      !(local_state &&
        local_state->IsManagedPreference(prefs::kDnsOverHttpsTemplates));

  Profile* profile = Profile::FromBrowserContext(context);
  const PrefService* prefs = profile ? profile->GetPrefs() : nullptr;
  if (prefs) {
    state.https_first = prefs->GetBoolean(prefs::kHttpsOnlyModeEnabled);
    state.https_balanced = prefs->GetBoolean(prefs::kHttpsFirstBalancedMode);
    state.webrtc_policy = prefs->GetString(prefs::kWebRTCIPHandlingPolicy);
  }
  return state;
}

void SetSecureDnsEnabled(bool enabled) {
  PrefService* local_state =
      g_browser_process ? g_browser_process->local_state() : nullptr;
  if (!local_state ||
      local_state->IsManagedPreference(prefs::kDnsOverHttpsMode)) {
    return;
  }
  if (StubResolverConfigReader* reader =
          SystemNetworkContextManager::GetStubResolverConfigReader()) {
    if (reader->GetSecureDnsConfiguration(false).management_mode() !=
        SecureDnsConfig::ManagementMode::kNoOverride) {
      return;
    }
  }
  if (enabled &&
      local_state->GetString(prefs::kDnsOverHttpsTemplates).empty() &&
      !local_state->IsManagedPreference(prefs::kDnsOverHttpsTemplates)) {
    local_state->SetString(prefs::kDnsOverHttpsTemplates,
                           std::string(DefaultDohProvider().uri_template));
  }
  local_state->SetString(prefs::kDnsOverHttpsMode,
                         enabled ? "secure" : "off");
}

SetDohProviderResult SetSecureDnsProvider(content::BrowserContext* context,
                                          std::string_view provider_id,
                                          std::string_view custom_template) {
  SetDohProviderResult result;
  if (!context || context->IsOffTheRecord()) {
    result.error = "Change Secure DNS in a normal window.";
    return result;
  }
  PrefService* local_state =
      g_browser_process ? g_browser_process->local_state() : nullptr;
  if (!local_state) {
    result.error = "Secure DNS settings are unavailable.";
    return result;
  }
  bool os_managed = false;
  if (StubResolverConfigReader* reader =
          SystemNetworkContextManager::GetStubResolverConfigReader()) {
    os_managed =
        reader->GetSecureDnsConfiguration(false).management_mode() !=
        SecureDnsConfig::ManagementMode::kNoOverride;
  }
  if (local_state->IsManagedPreference(prefs::kDnsOverHttpsMode) ||
      local_state->IsManagedPreference(prefs::kDnsOverHttpsTemplates) ||
      os_managed) {
    result.error = "Secure DNS is managed by your organization's policy.";
    return result;
  }

  std::string_view candidate_template;
  if (provider_id == kDohProviderIdCustom) {
    candidate_template = custom_template;
  } else {
    const DohProviderPreset* preset = LookupDohProviderById(provider_id);
    if (!preset) {
      result.error = "Choose a supported Secure DNS provider or custom URL.";
      return result;
    }
    candidate_template = preset->uri_template;
  }

  // Validate with both Boring's strict HTTPS RFC 6570 validator and Chromium's
  // own net::DnsOverHttpsConfig::FromString() parser before mutating prefs.
  const DohTemplateValidationResult validated =
      ValidateCustomDohTemplate(candidate_template);
  if (!validated.valid) {
    result.error = validated.detail;
    return result;
  }
  const std::optional<net::DnsOverHttpsConfig> doh_config =
      net::DnsOverHttpsConfig::FromString(validated.normalized_template);
  if (!doh_config.has_value() || doh_config->servers().size() != 1) {
    result.error =
        "Enter a valid HTTPS DNS-over-HTTPS URI template (RFC 6570).";
    return result;
  }

  const std::string canonical = doh_config->ToString();
  local_state->SetString(prefs::kDnsOverHttpsTemplates, canonical);
  local_state->SetString(prefs::kDnsOverHttpsMode, "secure");

  result.ok = true;
  result.normalized_template = canonical;
  result.provider_id = IdentifyDohProviderFromTemplate(canonical);
  return result;
}

SetDohProviderResult ResetSecureDnsProvider(content::BrowserContext* context) {
  return SetSecureDnsProvider(context, DefaultDohProvider().id,
                              std::string_view());
}

}  // namespace boring

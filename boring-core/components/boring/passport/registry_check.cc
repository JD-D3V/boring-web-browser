// Copyright 2026 boring. BSD style license.

#include "components/boring/passport/registry_check.h"

#include <algorithm>
#include <string_view>
#include <utility>

#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/passport/passport_words.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/storage_partition.h"
#include "net/base/load_flags.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#include "net/base/url_util.h"
#include "net/http/http_response_headers.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/redirect_info.h"
#include "net/url_request/referrer_policy.h"
#include "services/network/public/cpp/resource_request.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "services/network/public/cpp/simple_url_loader.h"
#include "services/network/public/mojom/fetch_api.mojom.h"
#include "services/network/public/mojom/url_loader_factory.mojom.h"
#include "services/network/public/mojom/url_response_head.mojom.h"
#include "url/gurl.h"
#include "url/url_constants.h"

namespace boring::passport {

namespace {

// Points the question at a server on this machine, which is how
// smoke_passport.py answers it. Honoured only together with
// kPassportTestSwitch and only for https on the literal loopback address
// 127.0.0.1 or [::1]; ignored for anything else, so nothing can send the
// question to another host. The path stays the real one.
constexpr char kTestServerSwitch[] = "boring-rdap-test-base";

// Deeper than any answer of a registry.
constexpr size_t kMaxJsonDepth = 32;

std::optional<GURL> TestServer() {
  const base::CommandLine* command_line = base::CommandLine::ForCurrentProcess();
  if (!command_line->HasSwitch(kPassportTestSwitch) ||
      !command_line->HasSwitch(kTestServerSwitch)) {
    return std::nullopt;
  }
  GURL test(command_line->GetSwitchValueASCII(kTestServerSwitch));
  if (!test.is_valid() || !test.SchemeIs(url::kHttpsScheme) ||
      (test.host() != "127.0.0.1" && test.host() != "[::1]") ||
      test.has_username() || test.has_password()) {
    return std::nullopt;
  }
  return test;
}

int64_t Seconds(base::Time time) {
  return (time - base::Time::UnixEpoch()).InSeconds();
}

// The answer in a registry's reply: the date of its "registration" event
// (RFC 9083, 4.5) and nothing else. Of several, the latest. The reply is
// parsed here by base's own JSON reader, which is written in Rust and is
// what Chromium uses on untrusted text (docs/security/rule-of-2.md;
// data_decoder no longer parses JSON).
RegistryAnswer ReadAnswer(std::string_view body, int64_t now) {
  RegistryAnswer answer;
  std::optional<base::DictValue> reply =
      base::JSONReader::ReadDict(body, base::JSON_PARSE_RFC, kMaxJsonDepth);
  if (!reply) {
    return answer;
  }
  answer.kind = RegistryAnswer::Kind::kNoDate;
  const base::ListValue* events = reply->FindList("events");
  if (!events) {
    return answer;
  }
  for (const base::Value& event : *events) {
    const base::DictValue* fields = event.GetIfDict();
    const std::string* action =
        fields ? fields->FindString("eventAction") : nullptr;
    const std::string* date =
        fields ? fields->FindString("eventDate") : nullptr;
    if (!action || *action != "registration" || !date) {
      continue;
    }
    if (std::optional<int64_t> registered = ReadRegistrationDate(*date, now)) {
      answer.kind = RegistryAnswer::Kind::kDate;
      answer.registered = std::max(answer.registered, *registered);
    }
  }
  return answer;
}

}  // namespace

std::string RegistryDomainFor(const GURL& url) {
  using net::registry_controlled_domains::EXCLUDE_PRIVATE_REGISTRIES;
  using net::registry_controlled_domains::GetDomainAndRegistry;
  using net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES;
  if (!url.is_valid() || !url.SchemeIs(url::kHttpsScheme) ||
      url.HostIsIPAddress() || net::IsLocalhost(url) ||
      net::IsHostnameNonUnique(url.host())) {
    return std::string();
  }
  const std::string domain =
      GetDomainAndRegistry(url, EXCLUDE_PRIVATE_REGISTRIES);
  if (domain != GetDomainAndRegistry(url, INCLUDE_PRIVATE_REGISTRIES) ||
      RegistryAddressFor(domain).empty()) {
    return std::string();
  }
  return domain;
}

RegistryCheck::RegistryCheck() = default;
RegistryCheck::~RegistryCheck() = default;

void RegistryCheck::Start(content::BrowserContext* context,
                          const std::string& domain,
                          Callback callback) {
  callback_ = std::move(callback);

  net::NetworkTrafficAnnotationTag annotation =
      net::DefineNetworkTrafficAnnotation("boring_passport_registry", R"(
        semantics {
          sender: "boring Passport"
          description:
            "Asks the registry that runs a site's ending (.com, .shop) when "
            "the site's name was registered, with one RDAP request, and "
            "shows the date."
          trigger:
            "The person opens the Passport of a site that is new to them "
            "and presses Check registration date. One request per press, "
            "none otherwise."
          data:
            "The site's registrable name, such as shop-deals.xyz. Never the "
            "page's address. No cookies, no identifier, no referrer."
          destination: OTHER
          destination_other:
            "The registry's server in IANA's public list, or another "
            "registry's where the first one sends the question on."
        }
        policy {
          cookies_allowed: NO
          setting: "No setting. Nothing is sent unless the button is pressed."
          policy_exception_justification:
            "No policy of its own. It is only sent by a press of the button."
        })");

  auto request = std::make_unique<network::ResourceRequest>();
  request->url = GURL(RegistryAddressFor(domain));
  const std::optional<GURL> test_server = TestServer();
  if (test_server) {
    GURL::Replacements swap;
    swap.SetHostStr(test_server->host());
    swap.SetPortStr(test_server->port());
    request->url = request->url.ReplaceComponents(swap);
  }
  request->method = "GET";
  request->credentials_mode = network::mojom::CredentialsMode::kOmit;
  request->do_not_prompt_for_login = true;
  request->referrer_policy = net::ReferrerPolicy::NO_REFERRER;
  request->load_flags = net::LOAD_DISABLE_CACHE;
  request->headers.SetHeader("Accept",
                             "application/rdap+json, application/json");
  // The same for everyone, not the person's own languages. Only a date is
  // read.
  request->headers.SetHeader("Accept-Language", "en");

  loader_ = network::SimpleURLLoader::Create(std::move(request), annotation);
  loader_->SetTimeoutDuration(base::Seconds(kRegistryTimeoutSeconds));
  // Checked where the connection is made, so it also holds for a public name
  // that leads to a private address.
  loader_->SetURLLoaderFactoryOptions(
      network::mojom::kURLLoadOptionBlockAllCookies |
      (test_server ? network::mojom::kURLLoadOptionNone
                   : network::mojom::kURLLoadOptionBlockLocalRequest));
  // The loader is ours, so neither callback can outlive this object.
  loader_->SetOnRedirectCallback(base::BindRepeating(
      &RegistryCheck::OnRedirect, base::Unretained(this)));
  loader_->DownloadToString(
      context->GetDefaultStoragePartition()
          ->GetURLLoaderFactoryForBrowserProcess()
          .get(),
      base::BindOnce(&RegistryCheck::OnDownloaded, base::Unretained(this)),
      kMaxRegistryAnswerBytes);
}

void RegistryCheck::OnRedirect(const GURL& url_before_redirect,
                               const net::RedirectInfo& redirect,
                               const network::mojom::URLResponseHead& response,
                               std::vector<std::string>* removed_headers) {
  const GURL& to = redirect.new_url;
  const bool public_name = to.is_valid() && !to.HostIsIPAddress() &&
                           !net::IsLocalhost(to) &&
                           !net::IsHostnameNonUnique(to.host());
  const bool same_site = net::registry_controlled_domains::SameDomainOrHost(
      to, url_before_redirect,
      net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
  if (!RegistryHopAllowed(to.scheme(), to.host(), to.EffectiveIntPort(),
                          to.has_username() || to.has_password(), public_name,
                          same_site, ++hops_)) {
    // Dropping the loader here stops the request before it goes on.
    Finish(RegistryAnswer());
  }
}

void RegistryCheck::OnDownloaded(std::optional<std::string> body) {
  RegistryAnswer answer;
  const network::mojom::URLResponseHead* response = loader_->ResponseInfo();
  if (body) {
    answer = ReadAnswer(*body, Seconds(base::Time::Now()));
  } else if (response && response->headers &&
             response->headers->response_code() == 404) {
    // RFC 7480, 5.3: the registry has nothing on this name.
    answer.kind = RegistryAnswer::Kind::kNoDate;
  }
  Finish(answer);
}

void RegistryCheck::Finish(const RegistryAnswer& answer) {
  loader_.reset();
  // Last: this may delete the object.
  std::move(callback_).Run(answer);
}

}  // namespace boring::passport

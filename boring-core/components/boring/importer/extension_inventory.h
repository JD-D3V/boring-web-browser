// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_IMPORTER_EXTENSION_INVENTORY_H_
#define COMPONENTS_BORING_IMPORTER_EXTENSION_INVENTORY_H_

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Strictly read-only extension migration assistant.
//
// Reads only metadata from other installed browsers (Chromium Preferences
// extensions.settings ID + manifest name, and Firefox extensions.json addons[])
// so the user can review what is already built into Boring Browser and open
// validated Chrome Web Store pages on explicit click.
//
// Invariant: NEVER copies .crx / .xpi binaries, NEVER auto-installs extensions,
// and NEVER makes network requests.
inline constexpr bool kExtensionMigrationReadOnly = true;
inline constexpr bool kExtensionAutoInstallAllowed = false;

inline constexpr size_t kChromeWebStoreIdLength = 32;
inline constexpr size_t kMaxExtensionJsonBytes = 8 * 1024 * 1024;
inline constexpr size_t kMaxExtensionInventoryItems = 200;

enum class ExtensionMigrationDisposition {
  // Capability is already built into Boring Browser (for example uBlock Origin,
  // Privacy Badger, Cookie AutoDelete, or Dark Reader).
  kBuiltIn = 0,
  // Explicit user-click Chrome Web Store detail URL is available and strictly
  // validated against the 32-character [a-p] extension ID format.
  kChromeWebStoreLink = 1,
  // No direct Chrome Web Store ID is known (for example a Firefox-only add-on).
  kManualSearch = 2,
};

struct InstalledExtensionRecord {
  std::string id;
  std::string name;
  std::string browser_name;
  std::string profile_label;
  bool from_firefox = false;
  ExtensionMigrationDisposition disposition =
      ExtensionMigrationDisposition::kManualSearch;
  std::string built_in_note;
  std::string store_url;
};

// Returns a stable lowercase string label for WebUI serialization.
const char* ExtensionDispositionToString(
    ExtensionMigrationDisposition disposition);

// True only when |id| is a valid 32-character lowercase [a-p] Chrome Web Store
// extension identifier.
bool IsValidChromeWebStoreId(std::string_view id);

// Returns a strictly validated Chrome Web Store detail URL for |extension_id|,
// or an empty string when |extension_id| is invalid.
std::string BuildChromeWebStoreUrl(std::string_view extension_id);

// If |extension_id| or |extension_name| matches an extension whose capability
// is already built into Boring Browser, returns a plain-language note.
std::optional<std::string> MatchBuiltInCapability(
    std::string_view extension_id,
    std::string_view extension_name);

// Parses read-only extension metadata from a Chromium-based browser's
// Preferences JSON (extensions.settings). Skips component/default internal
// extensions and Boring Browser's own bundled webstore extension.
std::vector<InstalledExtensionRecord> ParseChromiumPreferencesExtensions(
    std::string_view preferences_json,
    std::string_view browser_name,
    std::string_view profile_label);

// Parses read-only extension metadata from a Firefox profile's extensions.json
// (addons[] array). Skips built-in Mozilla system add-ons and hidden entries.
std::vector<InstalledExtensionRecord> ParseFirefoxExtensionsJson(
    std::string_view extensions_json,
    std::string_view profile_label);

// Deduplicates and deterministically sorts discovered extension records across
// profiles and browsers.
std::vector<InstalledExtensionRecord> DeduplicateExtensionInventory(
    std::vector<InstalledExtensionRecord> records);

#if !defined(BORING_IMPORTER_STANDALONE)
// Performs a strictly read-only metadata scan of extensions across detected
// Chromium-based browsers (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX,
// Chromium) and Windows Firefox profiles (standard + MSIX Store).
// Blocks on disk: call from a ThreadPool MayBlock task.
std::vector<InstalledExtensionRecord> ScanInstalledBrowserExtensions();
#endif

}  // namespace boring

#endif  // COMPONENTS_BORING_IMPORTER_EXTENSION_INVENTORY_H_

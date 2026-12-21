// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_LISTS_LIST_VERSIONS_H_
#define COMPONENTS_BORING_LISTS_LIST_VERSIONS_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// Which of two copies of a blocking list is the newer one. Plain standard
// C++ with no Chromium headers, so tools/tests/test_lists_floor.py can
// build this file alone and check every case. list_paths.cc reads the
// files these decide about.
//
// A list's version is the day it was made, counted from 2026-01-01 (the
// VERSION_EPOCH in tools/get_filterlists.py). A published manifest carries
// one for all its files, and the lists that ship with the browser carry
// their own in boring\sources.json. File times cannot stand in for it: the
// installer and the zip give every file the time of the Chromium commit the
// browser was built from, and an unpacker may give it any other.

namespace boring {

// Today's number, from a time in seconds since the Unix epoch. Negative
// before 2026.
int ListDayNumber(int64_t unix_seconds);

// The other way: when that day began, in seconds since the Unix epoch.
int64_t ListDayStart(int version);

// True for a version that can be a real one: 1 up to a year past `today`.
// A year, because this clock may be wrong. With a clock further behind than
// that no certificate in use today is valid yet, so nothing arrives over
// https and no update is turned away here that could have come.
bool IsRealListVersion(int version, int today);

// Whether to ask for newer lists now. Not while filter lists are less than a
// week old and the scam list is less than a day old, and not again within a
// day of the last check. Each is a time in seconds since the Unix epoch, or
// nothing when there is no such list or no check was made. A time later than
// `now` was written while this clock was ahead, so it says nothing either.
// Taken as "just now" it would stop every check until that day.
bool IsTimeToCheck(std::optional<int64_t> filters_at,
                   std::optional<int64_t> scam_at,
                   std::optional<int64_t> checked_at,
                   int64_t now);

// Whether a downloaded list of version `held` (nothing when unknown) must not
// be replaced by the one in a bundle of version `offered`. An update that was
// cut off leaves lists that are newer than the last whole one.
bool HoldsNewerCopy(std::optional<int> held, int offered, int today);

// When a list that shipped with the browser was made, in seconds since the
// Unix epoch, for saying how old it is: the day its version names. The time
// on its file, `written`, stands in when there is no version, or when that
// day is still to come because this clock is behind.
int64_t ShippedListMadeAt(int64_t written,
                          std::optional<int> version,
                          int today);

// One "key=value" line from the marker file the updater keeps beside the
// downloaded lists, empty when it is absent. Whole lines, not a search
// through the text: searching would let one key's name be found inside
// another's.
std::string MarkerValue(std::string_view text, std::string_view key);

inline constexpr std::string_view kMarkerVersionKey = "version";

// The version of the downloaded list `name` (its name in a manifest), given
// the marker file's text: the list's own line, else the version of the last
// bundle that was applied whole, which is all an older browser wrote down.
// 0 is a list from an update that never finished, so older than anything
// with a version. Nothing at all when there is no marker.
std::optional<int> DownloadedListVersion(std::string_view marker,
                                         std::string_view name);

// One copy of a list on disk.
struct ListCopy {
  bool exists = false;
  // When the file was last written, in any unit both copies share.
  int64_t written = 0;
  // Unknown when nothing on disk says.
  std::optional<int> version;
};

// True when the downloaded copy is the one to use. The newer version wins,
// and the shipped copy wins a tie: a version is a day, so two copies of one
// day cannot be told apart, and the shipped one is never older than itself.
// Only when one of the two has no version does the file written last win.
bool UseDownloadedCopy(const ListCopy& shipped, const ListCopy& downloaded);

}  // namespace boring

#endif  // COMPONENTS_BORING_LISTS_LIST_VERSIONS_H_

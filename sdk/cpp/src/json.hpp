// JSON as SPEC.md section 2 wants it: UTF-8 only, limited depth, whole numbers are whole numbers.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "nlohmann/json.hpp"

namespace wardfix::detail {

using Json = nlohmann::json;

/// The object in this text, or nothing. Never throws because of the text.
std::optional<Json> parse_object(std::string_view text);
/// The field of an object, or nullptr if `object` is not one or does not have it.
const Json* field(const Json& object, const char* name);
bool is_int(const Json* value, std::int64_t low, std::int64_t high);
std::optional<std::int64_t> int_field(const Json& object, const char* name, std::int64_t low, std::int64_t high);
std::optional<std::string> text_field(const Json& object, const char* name);
/// The text field, or "" if it is missing or something else.
std::string text_or_empty(const Json& object, const char* name);
/// Compact text. SDKError if a string inside is not UTF-8.
std::string dump(const Json& value);

// UTF-8
/// Reads one character at `at` and moves on. False if the text is not UTF-8 there.
bool next_char(std::string_view text, std::size_t& at, char32_t& out);
/// At most `count` characters of a text.
std::string first_chars(std::string_view text, std::size_t count);
std::size_t count_chars(std::string_view text);
/// Text to show: without control characters (except tab and line feed) and characters that change the direction.
std::string plain(const Json* value);

}  // namespace wardfix::detail

#include "json.hpp"

#include <limits>

#include "wardfix/wardfix.hpp"

namespace wardfix::detail {

namespace {

constexpr int max_depth = 200;

// The parser itself does not recurse, but copying, comparing and writing its result does. So nothing deep gets that far.
bool too_deep(std::string_view text) {
    int depth = 0;
    bool in_text = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (in_text) {
            if (c == '\\') ++i;
            else if (c == '"') in_text = false;
        } else if (c == '"') {
            in_text = true;
        } else if (c == '[' || c == '{') {
            if (++depth > max_depth) return true;
        } else if (c == ']' || c == '}') {
            --depth;
        }
    }
    return false;
}

}  // namespace

std::optional<Json> parse_object(std::string_view text) {
    if (text.substr(0, 3) == "\xEF\xBB\xBF" || too_deep(text)) return std::nullopt;  // the library would skip the mark at the start
    Json value = Json::parse(text.begin(), text.end(), nullptr, false);
    if (!value.is_object()) return std::nullopt;
    return value;
}

const Json* field(const Json& object, const char* name) {
    if (!object.is_object()) return nullptr;
    const auto found = object.find(name);
    return found == object.end() ? nullptr : &*found;
}

bool is_int(const Json* value, std::int64_t low, std::int64_t high) {
    if (value == nullptr || !value->is_number_integer()) return false;
    if (value->is_number_unsigned() && value->get<std::uint64_t>() > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
        return false;
    const auto number = value->get<std::int64_t>();
    return low <= number && number <= high;
}

std::optional<std::int64_t> int_field(const Json& object, const char* name, std::int64_t low, std::int64_t high) {
    const Json* value = field(object, name);
    if (!is_int(value, low, high)) return std::nullopt;
    return value->get<std::int64_t>();
}

std::optional<std::string> text_field(const Json& object, const char* name) {
    const Json* value = field(object, name);
    if (value == nullptr || !value->is_string()) return std::nullopt;
    return value->get_ref<const std::string&>();
}

std::string text_or_empty(const Json& object, const char* name) { return text_field(object, name).value_or(std::string()); }

std::string dump(const Json& value) {
    try {
        return value.dump();
    } catch (const Json::exception&) {  // its message quotes the text, which can be a password
        throw SDKError("text must be UTF-8");
    }
}

bool next_char(std::string_view text, std::size_t& at, char32_t& out) {
    const auto byte = [&](std::size_t i) { return static_cast<unsigned char>(text[i]); };
    if (at >= text.size()) return false;
    const unsigned first = byte(at);
    const int more = first < 0x80 ? 0 : first >= 0xC2 && first <= 0xDF ? 1 : (first & 0xF0) == 0xE0 ? 2 : first >= 0xF0 && first <= 0xF4 ? 3 : -1;
    if (more < 0 || text.size() - at <= static_cast<std::size_t>(more)) return false;
    char32_t c = more == 0 ? first : first & (0x3Fu >> more);
    for (int i = 1; i <= more; ++i) {
        const unsigned b = byte(at + static_cast<std::size_t>(i));
        if ((b & 0xC0) != 0x80) return false;
        c = (c << 6) | (b & 0x3F);
    }
    if ((more == 2 && c < 0x800) || (more == 3 && c < 0x10000) || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return false;
    at += static_cast<std::size_t>(more) + 1;
    out = c;
    return true;
}

std::string first_chars(std::string_view text, std::size_t count) {
    std::size_t at = 0;
    char32_t c = 0;
    while (count > 0 && at < text.size()) {
        if (!next_char(text, at, c)) throw SDKError("text must be UTF-8");
        --count;
    }
    return std::string(text.substr(0, at));
}

std::size_t count_chars(std::string_view text) {
    std::size_t count = 0;
    for (const char c : text) count += (static_cast<unsigned char>(c) & 0xC0) != 0x80;
    return count;
}

std::string plain(const Json* value) {
    std::string out;
    if (value == nullptr || !value->is_string()) return out;
    const auto& text = value->get_ref<const std::string&>();
    char32_t c = 0;
    for (std::size_t at = 0, start = 0; next_char(text, at, c); start = at) {
        const bool control = (c < 0x20 && c != '\t' && c != '\n') || (c >= 0x7F && c <= 0x9F);
        const bool direction = c == 0x61C || c == 0x200E || c == 0x200F || (c >= 0x2028 && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069);
        if (!control && !direction) out.append(text, start, at - start);
    }
    return out;
}

}  // namespace wardfix::detail

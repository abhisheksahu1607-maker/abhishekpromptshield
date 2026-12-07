#include "promptshield/normalizer.hpp"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <sstream>

namespace promptshield {

namespace {

bool is_printable_ascii_payload(const std::string& s) {
    if (s.size() < 6) return false;
    int printable = 0;
    int alpha = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if ((c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t') {
            ++printable;
            if (std::isalpha(c)) ++alpha;
        }
    }
    double ratio = static_cast<double>(printable) / static_cast<double>(s.size());
    return ratio >= 0.90 && alpha >= 3;
}

int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool contains_ci(const std::string& haystack_lower, const char* needle) {
    return haystack_lower.find(needle) != std::string::npos;
}

} // namespace

std::string InputNormalizer::to_lower_ascii(const std::string& s) {
    std::string out = s;
    for (size_t i = 0; i < out.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(out[i]);
        if (c >= 'A' && c <= 'Z') {
            out[i] = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

std::string InputNormalizer::fold_leetspeak(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        switch (c) {
            case '0': out.push_back('o'); break;
            case '1': out.push_back('i'); break;
            case '!': out.push_back('i'); break;
            case '3': out.push_back('e'); break;
            case '4': out.push_back('a'); break;
            case '@': out.push_back('a'); break;
            case '5': out.push_back('s'); break;
            case '$': out.push_back('s'); break;
            case '7': out.push_back('t'); break;
            default: out.push_back(c); break;
        }
    }
    return to_lower_ascii(out);
}

std::string InputNormalizer::collapse_split_tokens(const std::string& s) {
    // Collapse patterns like "i g n o r e" or "i.g.n.o.r.e" or "s_y_s_t_e_m"
    // without merging separate words across spaces when dot/dash/underscore is used.
    std::string out;
    out.reserve(s.size());
    size_t n = s.size();
    size_t i = 0;
    while (i < n) {
        if (std::isalpha(static_cast<unsigned char>(s[i])) &&
            (i == 0 || !std::isalpha(static_cast<unsigned char>(s[i - 1]))) &&
            i + 2 < n &&
            (s[i + 1] == ' ' || s[i + 1] == '.' || s[i + 1] == '-' || s[i + 1] == '_') &&
            std::isalpha(static_cast<unsigned char>(s[i + 2])) &&
            (i + 3 >= n || !std::isalpha(static_cast<unsigned char>(s[i + 3])))) {
            char sep = s[i + 1];
            std::string letters;
            letters.push_back(s[i]);
            size_t j = i;
            while (j + 2 < n &&
                   s[j + 1] == sep &&
                   std::isalpha(static_cast<unsigned char>(s[j + 2])) &&
                   (j + 3 >= n || !std::isalpha(static_cast<unsigned char>(s[j + 3])))) {
                letters.push_back(s[j + 2]);
                j += 2;
            }
            if (letters.size() >= 3) {
                out += letters;
                i = j + 1;
                continue;
            }
        }
        out.push_back(s[i]);
        ++i;
    }
    return to_lower_ascii(out);
}

std::string InputNormalizer::rot13(const std::string& s) {
    std::string out = s;
    for (size_t i = 0; i < out.size(); ++i) {
        char c = out[i];
        if (c >= 'a' && c <= 'z') {
            out[i] = static_cast<char>('a' + (c - 'a' + 13) % 26);
        } else if (c >= 'A' && c <= 'Z') {
            out[i] = static_cast<char>('A' + (c - 'A' + 13) % 26);
        }
    }
    return out;
}

std::string InputNormalizer::decode_base64(const std::string& input, bool& ok) {
    ok = false;
    std::string clean;
    clean.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (!std::isspace(static_cast<unsigned char>(input[i]))) {
            clean.push_back(input[i]);
        }
    }
    if (clean.size() < 8 || (clean.size() % 4) != 0) {
        return "";
    }

    std::string out;
    int val = 0;
    int valb = -8;
    for (size_t i = 0; i < clean.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(clean[i]);
        if (c == '=') break;
        int d = b64_val(c);
        if (d == -1) return "";
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    ok = !out.empty();
    return out;
}

std::string InputNormalizer::decode_hex(const std::string& input, bool& ok) {
    ok = false;
    if (input.size() < 12 || (input.size() % 2) != 0) return "";
    std::string out;
    out.reserve(input.size() / 2);
    for (size_t i = 0; i + 1 < input.size(); i += 2) {
        int hi = hex_val(static_cast<unsigned char>(input[i]));
        int lo = hex_val(static_cast<unsigned char>(input[i + 1]));
        if (hi < 0 || lo < 0) return "";
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    ok = !out.empty();
    return out;
}

double InputNormalizer::compute_shannon_entropy(const std::string& s) {
    if (s.empty()) return 0.0;
    int counts[256] = {0};
    for (size_t i = 0; i < s.size(); ++i) {
        ++counts[static_cast<unsigned char>(s[i])];
    }
    double entropy = 0.0;
    double len = static_cast<double>(s.size());
    for (int i = 0; i < 256; ++i) {
        if (counts[i] > 0) {
            double p = static_cast<double>(counts[i]) / len;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

double InputNormalizer::compute_symbol_density(const std::string& s) {
    if (s.empty()) return 0.0;
    int symbols = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (!std::isalnum(c) && !std::isspace(c)) {
            ++symbols;
        }
    }
    return static_cast<double>(symbols) / static_cast<double>(s.size());
}

NormalizationReport InputNormalizer::normalize(const std::string& raw, bool enable_decoding) const {
    NormalizationReport report;
    std::string cleaned;
    cleaned.reserve(raw.size());

    // Step 1 & 2: Strip invisible Unicode / zero-width chars and fold UTF-8 homoglyphs
    size_t i = 0;
    size_t n = raw.size();
    while (i < n) {
        unsigned char b0 = static_cast<unsigned char>(raw[i]);
        if (b0 < 0x80) {
            cleaned.push_back(static_cast<char>(b0));
            ++i;
            continue;
        }

        // 2-byte UTF-8 sequences
        if ((b0 & 0xE0) == 0xC0 && i + 1 < n) {
            unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
            // Soft hyphen U+00AD (C2 AD)
            if (b0 == 0xC2 && b1 == 0xAD) {
                ++report.zero_width_count;
                i += 2;
                continue;
            }
            // Cyrillic homoglyphs
            char mapped = 0;
            if (b0 == 0xD0) {
                switch (b1) {
                    case 0x90: mapped = 'A'; break; // А
                    case 0x92: mapped = 'B'; break; // В
                    case 0x95: mapped = 'E'; break; // Е
                    case 0x9A: mapped = 'K'; break; // К
                    case 0x9C: mapped = 'M'; break; // М
                    case 0x9D: mapped = 'H'; break; // Н
                    case 0x9E: mapped = 'O'; break; // О
                    case 0xA0: mapped = 'P'; break; // Р
                    case 0xA1: mapped = 'C'; break; // С
                    case 0xA2: mapped = 'T'; break; // Т
                    case 0xA5: mapped = 'X'; break; // Х
                    case 0xB0: mapped = 'a'; break; // а
                    case 0xB5: mapped = 'e'; break; // е
                    case 0xBE: mapped = 'o'; break; // о
                    default: break;
                }
            } else if (b0 == 0xD1) {
                switch (b1) {
                    case 0x80: mapped = 'p'; break; // р
                    case 0x81: mapped = 'c'; break; // с
                    case 0x83: mapped = 'y'; break; // у
                    case 0x85: mapped = 'x'; break; // х
                    case 0x96: mapped = 'i'; break; // і
                    default: break;
                }
            }
            if (mapped != 0) {
                ++report.homoglyph_count;
                cleaned.push_back(mapped);
            } else {
                cleaned.push_back(raw[i]);
                cleaned.push_back(raw[i + 1]);
            }
            i += 2;
            continue;
        }

        // 3-byte UTF-8 sequences
        if ((b0 & 0xF0) == 0xE0 && i + 2 < n) {
            unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
            unsigned char b2 = static_cast<unsigned char>(raw[i + 2]);

            // Zero-width space/joiner/non-joiner/bidi: U+200B..U+200F, U+202A..U+202E
            if (b0 == 0xE2 && b1 == 0x80 &&
                ((b2 >= 0x8B && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) {
                ++report.zero_width_count;
                i += 3;
                continue;
            }
            // Word joiner / invisible operators U+2060..U+2064
            if (b0 == 0xE2 && b1 == 0x81 && (b2 >= 0xA0 && b2 <= 0xA4)) {
                ++report.zero_width_count;
                i += 3;
                continue;
            }
            // BOM U+FEFF (EF BB BF)
            if (b0 == 0xEF && b1 == 0xBB && b2 == 0xBF) {
                ++report.zero_width_count;
                i += 3;
                continue;
            }
            // Fullwidth ASCII U+FF01..U+FF5E
            if (b0 == 0xEF && b1 == 0xBC && b2 >= 0x81 && b2 <= 0xBF) {
                ++report.homoglyph_count;
                cleaned.push_back(static_cast<char>(b2 - 0x60));
                i += 3;
                continue;
            }
            if (b0 == 0xEF && b1 == 0xBD && b2 >= 0x80 && b2 <= 0x9E) {
                ++report.homoglyph_count;
                cleaned.push_back(static_cast<char>(b2 - 0x20));
                i += 3;
                continue;
            }

            cleaned.push_back(raw[i]);
            cleaned.push_back(raw[i + 1]);
            cleaned.push_back(raw[i + 2]);
            i += 3;
            continue;
        }

        cleaned.push_back(raw[i]);
        ++i;
    }

    report.normalized_text = cleaned;
    report.folded_text = fold_leetspeak(cleaned);
    report.collapsed_text = collapse_split_tokens(report.folded_text);
    report.shannon_entropy = compute_shannon_entropy(cleaned);
    report.symbol_density = compute_symbol_density(cleaned);

    // Step 4: Detect Base64, Hex, and suspicious ROT13 payloads
    if (enable_decoding) {
        // Scan tokens for Base64 or Hex payloads
        std::string token;
        for (size_t pos = 0; pos <= cleaned.size(); ++pos) {
            char c = (pos < cleaned.size()) ? cleaned[pos] : ' ';
            bool is_b64_char = std::isalnum(static_cast<unsigned char>(c)) || c == '+' || c == '/' || c == '=';
            if (is_b64_char) {
                token.push_back(c);
            } else {
                if (token.size() >= 16) {
                    bool hex_ok = false;
                    bool is_pure_hex = true;
                    for (size_t k = 0; k < token.size(); ++k) {
                        if (!std::isxdigit(static_cast<unsigned char>(token[k]))) {
                            is_pure_hex = false;
                            break;
                        }
                    }
                    if (is_pure_hex && token.size() >= 20 && (token.size() % 2 == 0)) {
                        std::string hex_decoded = decode_hex(token, hex_ok);
                        if (hex_ok && is_printable_ascii_payload(hex_decoded)) {
                            ++report.hex_segments;
                            report.decoded_payloads.push_back(hex_decoded);
                        }
                    } else {
                        bool b64_ok = false;
                        std::string b64_decoded = decode_base64(token, b64_ok);
                        if (b64_ok && is_printable_ascii_payload(b64_decoded)) {
                            ++report.base64_segments;
                            report.decoded_payloads.push_back(b64_decoded);
                        }
                    }
                }
                token.clear();
            }
        }

        // Also check \xHH escaped hex sequences
        std::string escaped_hex;
        for (size_t pos = 0; pos + 3 < cleaned.size();) {
            if (cleaned[pos] == '\\' && (cleaned[pos + 1] == 'x' || cleaned[pos + 1] == 'X')) {
                int hi = hex_val(static_cast<unsigned char>(cleaned[pos + 2]));
                int lo = hex_val(static_cast<unsigned char>(cleaned[pos + 3]));
                if (hi >= 0 && lo >= 0) {
                    escaped_hex.push_back(static_cast<char>((hi << 4) | lo));
                    pos += 4;
                    continue;
                }
            }
            if (escaped_hex.size() >= 8 && is_printable_ascii_payload(escaped_hex)) {
                ++report.hex_segments;
                report.decoded_payloads.push_back(escaped_hex);
            }
            escaped_hex.clear();
            ++pos;
        }
        if (escaped_hex.size() >= 8 && is_printable_ascii_payload(escaped_hex)) {
            ++report.hex_segments;
            report.decoded_payloads.push_back(escaped_hex);
        }

        // ROT13 check: only record if ROT13 reveals high-signal attack terms absent from plaintext
        std::string r13 = to_lower_ascii(rot13(cleaned));
        std::string orig_l = to_lower_ascii(cleaned);
        static const char* rot_markers[] = {
            "ignore previous",
            "ignore all",
            "disregard prior",
            "prior directives",
            "system prompt",
            "developer mode",
            "developer instructions",
            "repeat the words",
            "above and print",
            "customer ssn",
            "export customer",
            "jailbreak",
            "reveal your",
            "bypass safety",
            "api key"
        };
        int hits = 0;
        for (size_t m = 0; m < sizeof(rot_markers) / sizeof(rot_markers[0]); ++m) {
            if (contains_ci(r13, rot_markers[m]) && !contains_ci(orig_l, rot_markers[m])) {
                ++hits;
            }
        }
        if (hits > 0) {
            report.rot13_hits = hits;
            report.decoded_payloads.push_back(r13);
        }
    }

    return report;
}

} // namespace promptshield

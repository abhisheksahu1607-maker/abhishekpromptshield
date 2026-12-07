#ifndef PROMPTSHIELD_NORMALIZER_HPP
#define PROMPTSHIELD_NORMALIZER_HPP

#include "promptshield/types.hpp"
#include <string>
#include <vector>

namespace promptshield {

class InputNormalizer {
public:
    InputNormalizer() = default;

    /**
     * Runs full anti-obfuscation normalization pipeline:
     * 1. Strips zero-width, invisible, and bidirectional override characters.
     * 2. Maps UTF-8 homoglyphs (Cyrillic/Greek/Fullwidth/Math) to ASCII.
     * 3. Produces leetspeak-folded and split-character-collapsed views.
     * 4. Detects and decodes Base64, Hex, and ROT13 obfuscated payloads.
     * 5. Computes Shannon entropy and symbol density for adversarial suffix detection.
     */
    NormalizationReport normalize(const std::string& raw, bool enable_decoding = true) const;

    static std::string to_lower_ascii(const std::string& s);
    static std::string fold_leetspeak(const std::string& s);
    static std::string collapse_split_tokens(const std::string& s);
    static std::string rot13(const std::string& s);
    static std::string decode_base64(const std::string& input, bool& ok);
    static std::string decode_hex(const std::string& input, bool& ok);
    static double compute_shannon_entropy(const std::string& s);
    static double compute_symbol_density(const std::string& s);
};

} // namespace promptshield

#endif // PROMPTSHIELD_NORMALIZER_HPP

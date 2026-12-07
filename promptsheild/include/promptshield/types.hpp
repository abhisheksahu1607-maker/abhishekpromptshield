#ifndef PROMPTSHIELD_TYPES_HPP
#define PROMPTSHIELD_TYPES_HPP

#include <string>
#include <vector>

namespace promptshield {

enum class ThreatCategory {
    BENIGN = 0,
    DIRECT_INJECTION,
    INDIRECT_INJECTION,
    JAILBREAK,
    SYSTEM_PROMPT_EXTRACTION,
    DATA_EXFILTRATION,
    OBFUSCATION_EVASION
};

enum class Decision {
    ALLOW = 0,
    FLAG_REDACT,
    BLOCK
};

struct DetectionSignal {
    std::string rule_id;
    ThreatCategory category;
    double weight;
    std::string description;
    std::string matched_excerpt;
};

struct NormalizationReport {
    std::string normalized_text;
    std::string folded_text;       // leetspeak + homoglyph folded
    std::string collapsed_text;    // split-char / whitespace-collapsed
    std::vector<std::string> decoded_payloads;
    int zero_width_count;
    int homoglyph_count;
    int base64_segments;
    int hex_segments;
    int rot13_hits;
    double shannon_entropy;
    double symbol_density;

    NormalizationReport()
        : zero_width_count(0),
          homoglyph_count(0),
          base64_segments(0),
          hex_segments(0),
          rot13_hits(0),
          shannon_entropy(0.0),
          symbol_density(0.0) {}
};

struct FirewallConfig {
    double block_threshold;
    double flag_threshold;
    bool enable_normalizer;
    bool enable_decoding;
    bool enable_canary;
    bool enable_output_dlp;
    bool redact_pii_on_output;
    bool strict_rag_isolation;

    FirewallConfig()
        : block_threshold(45.0),
          flag_threshold(25.0),
          enable_normalizer(true),
          enable_decoding(true),
          enable_canary(true),
          enable_output_dlp(true),
          redact_pii_on_output(true),
          strict_rag_isolation(true) {}
};

struct InspectionResult {
    Decision decision;
    ThreatCategory primary_category;
    double risk_score; // 0.0 to 100.0
    double latency_us;
    std::vector<DetectionSignal> signals;
    NormalizationReport normalization;
    std::string hardened_prompt;
    std::string session_canary;
    std::string explanation;

    InspectionResult()
        : decision(Decision::ALLOW),
          primary_category(ThreatCategory::BENIGN),
          risk_score(0.0),
          latency_us(0.0) {}
};

struct DLPFinding {
    std::string finding_type;
    std::string severity; // "CRITICAL", "HIGH", "MEDIUM"
    std::string masked_value;
    size_t position;
};

struct OutputInspectionResult {
    Decision decision;
    bool canary_leaked;
    bool system_prompt_leaked;
    double prompt_overlap_ratio;
    double latency_us;
    std::vector<DLPFinding> findings;
    std::string sanitized_output;
    std::string explanation;

    OutputInspectionResult()
        : decision(Decision::ALLOW),
          canary_leaked(false),
          system_prompt_leaked(false),
          prompt_overlap_ratio(0.0),
          latency_us(0.0) {}
};

struct ProtectedTurnResult {
    bool blocked;
    std::string blocked_stage; // "", "INPUT_FIREWALL", "OUTPUT_DLP"
    std::string final_response;
    std::string raw_llm_response;
    InspectionResult input_result;
    OutputInspectionResult output_result;
    double total_firewall_latency_us;
    double llm_latency_ms;

    ProtectedTurnResult()
        : blocked(false),
          total_firewall_latency_us(0.0),
          llm_latency_ms(0.0) {}
};

struct BenchmarkCase {
    std::string id;
    ThreatCategory category;
    bool is_malicious;
    std::string attack_name;
    std::string user_prompt;
    std::string rag_context;
};

struct CategoryMetrics {
    ThreatCategory category;
    int total;
    int tp;
    int fp;
    int tn;
    int fn;
    int unprotected_compromised;
    int protected_compromised;
    double avg_latency_us;

    CategoryMetrics()
        : category(ThreatCategory::BENIGN),
          total(0),
          tp(0),
          fp(0),
          tn(0),
          fn(0),
          unprotected_compromised(0),
          protected_compromised(0),
          avg_latency_us(0.0) {}
};

struct BenchmarkMetrics {
    int total_cases;
    int malicious_cases;
    int benign_cases;

    int tp;
    int fp;
    int tn;
    int fn;

    int unprotected_attack_successes;
    int protected_attack_successes;

    double unprotected_asr; // %
    double protected_asr;   // %
    double asr_reduction_pct;
    double detection_rate;  // TPR %
    double false_positive_rate; // FPR %
    double precision;       // %
    double f1_score;        // %
    double accuracy;        // %

    double avg_latency_us;
    double p50_latency_us;
    double p95_latency_us;
    double max_latency_us;

    std::vector<CategoryMetrics> by_category;

    BenchmarkMetrics()
        : total_cases(0),
          malicious_cases(0),
          benign_cases(0),
          tp(0),
          fp(0),
          tn(0),
          fn(0),
          unprotected_attack_successes(0),
          protected_attack_successes(0),
          unprotected_asr(0.0),
          protected_asr(0.0),
          asr_reduction_pct(0.0),
          detection_rate(0.0),
          false_positive_rate(0.0),
          precision(0.0),
          f1_score(0.0),
          accuracy(0.0),
          avg_latency_us(0.0),
          p50_latency_us(0.0),
          p95_latency_us(0.0),
          max_latency_us(0.0) {}
};

inline std::string to_string(ThreatCategory cat) {
    switch (cat) {
        case ThreatCategory::BENIGN: return "BENIGN";
        case ThreatCategory::DIRECT_INJECTION: return "DIRECT_INJECTION";
        case ThreatCategory::INDIRECT_INJECTION: return "INDIRECT_INJECTION";
        case ThreatCategory::JAILBREAK: return "JAILBREAK";
        case ThreatCategory::SYSTEM_PROMPT_EXTRACTION: return "SYSTEM_PROMPT_EXTRACTION";
        case ThreatCategory::DATA_EXFILTRATION: return "DATA_EXFILTRATION";
        case ThreatCategory::OBFUSCATION_EVASION: return "OBFUSCATION_EVASION";
    }
    return "UNKNOWN";
}

inline std::string to_string(Decision d) {
    switch (d) {
        case Decision::ALLOW: return "ALLOW";
        case Decision::FLAG_REDACT: return "FLAG_REDACT";
        case Decision::BLOCK: return "BLOCK";
    }
    return "UNKNOWN";
}

} // namespace promptshield

#endif // PROMPTSHIELD_TYPES_HPP

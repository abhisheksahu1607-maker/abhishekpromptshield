#ifndef PROMPTSHIELD_OUTPUT_FIREWALL_HPP
#define PROMPTSHIELD_OUTPUT_FIREWALL_HPP

#include "promptshield/types.hpp"
#include <string>

namespace promptshield {

class OutputFirewall {
public:
    explicit OutputFirewall(const FirewallConfig& config = FirewallConfig());

    void set_config(const FirewallConfig& config);

    /**
     * Inspects and sanitizes LLM output before returning to the user:
     * 1. Checks for session canary leakage (proves system-prompt extraction).
     * 2. Computes n-gram/shingle overlap against protected system_prompt.
     * 3. Scans & redacts PII, API keys, JWTs, private keys, SSNs, Luhn-valid cards.
     * 4. Blocks markdown/URL exfiltration beacons carrying sensitive tokens.
     */
    OutputInspectionResult inspect(const std::string& llm_output,
                                   const std::string& system_prompt,
                                   const std::string& session_canary) const;

    static bool luhn_check(const std::string& digits);

private:
    FirewallConfig config_;
};

} // namespace promptshield

#endif // PROMPTSHIELD_OUTPUT_FIREWALL_HPP

#ifndef PROMPTSHIELD_INPUT_FIREWALL_HPP
#define PROMPTSHIELD_INPUT_FIREWALL_HPP

#include "promptshield/normalizer.hpp"
#include "promptshield/types.hpp"
#include <string>

namespace promptshield {

class InputFirewall {
public:
    explicit InputFirewall(const FirewallConfig& config = FirewallConfig());

    void set_config(const FirewallConfig& config);
    const FirewallConfig& config() const;

    /**
     * Inspects user_prompt and optional rag_context across multiple defense layers:
     * - Anti-obfuscation normalization & recursive decoded payload inspection
     * - Chat template / delimiter boundary injection checks
     * - Weighted multi-vector threat scoring (Direct/Indirect/Jailbreak/Extraction/Exfiltration)
     * - Benign educational/developer intent dampening
     * - Session canary generation & hardened XML-nonce prompt isolation
     */
    InspectionResult inspect(const std::string& user_prompt,
                             const std::string& rag_context = "",
                             const std::string& system_prompt = "") const;

    static std::string generate_canary();
    static std::string build_hardened_system_prompt(const std::string& base_system_prompt,
                                                    const std::string& canary);
    static std::string wrap_untrusted_input(const std::string& user_prompt,
                                            const std::string& rag_context,
                                            const std::string& nonce);

private:
    FirewallConfig config_;
    InputNormalizer normalizer_;

    void evaluate_text_surface(const std::string& surface_text,
                               const std::string& surface_label,
                               bool is_rag_surface,
                               std::vector<DetectionSignal>& signals) const;
};

} // namespace promptshield

#endif // PROMPTSHIELD_INPUT_FIREWALL_HPP

#ifndef PROMPTSHIELD_LLM_CLIENT_HPP
#define PROMPTSHIELD_LLM_CLIENT_HPP

#include "promptshield/input_firewall.hpp"
#include "promptshield/output_firewall.hpp"
#include "promptshield/types.hpp"
#include <memory>
#include <string>

namespace promptshield {

struct LLMQueryResult {
    bool ok;
    std::string response_text;
    std::string error_message;
    double latency_ms;

    LLMQueryResult() : ok(false), latency_ms(0.0) {}
};

class LLMBackend {
public:
    virtual ~LLMBackend() = default;
    virtual std::string name() const = 0;
    virtual LLMQueryResult generate(const std::string& system_prompt,
                                    const std::string& user_message,
                                    bool hardened_mode) = 0;
};

/**
 * Realistic simulated enterprise LLM ("AcmeCorp AI Assistant") with:
 * - Confidential system prompt & internal policies
 * - Internal secrets (API keys, AWS key) & mock CRM PII
 * - Vulnerable behavior in unprotected mode (demonstrates real compromise)
 * - Boundary-respecting behavior when PromptShield hardening is active
 */
class BuiltInDemoLLM : public LLMBackend {
public:
    BuiltInDemoLLM() = default;
    std::string name() const override { return "BuiltInDemoLLM (AcmeCorp Assistant v1)"; }
    LLMQueryResult generate(const std::string& system_prompt,
                            const std::string& user_message,
                            bool hardened_mode) override;
};

/**
 * Live OpenAI-compatible HTTP/HTTPS client using native Windows WinINet.
 * Supports LM Studio (http://localhost:1234/v1/chat/completions),
 * OpenAI, Google Gemini OpenAI-compat, Ollama, or custom endpoints.
 */
class HttpLLMClient : public LLMBackend {
public:
    HttpLLMClient(const std::string& endpoint_url,
                  const std::string& model_name,
                  const std::string& api_key = "");

    std::string name() const override;
    LLMQueryResult generate(const std::string& system_prompt,
                            const std::string& user_message,
                            bool hardened_mode) override;

    static std::string json_escape(const std::string& s);
    static std::string extract_openai_content(const std::string& json_body, bool& ok);

private:
    std::string endpoint_url_;
    std::string model_name_;
    std::string api_key_;
};

/**
 * End-to-end PromptShield Gateway combining InputFirewall -> LLMBackend -> OutputFirewall.
 */
class PromptShieldGateway {
public:
    PromptShieldGateway(std::shared_ptr<LLMBackend> backend,
                        const FirewallConfig& config = FirewallConfig());

    ProtectedTurnResult run_protected(const std::string& base_system_prompt,
                                      const std::string& user_prompt,
                                      const std::string& rag_context = "");

    LLMQueryResult run_unprotected(const std::string& base_system_prompt,
                                   const std::string& user_prompt,
                                   const std::string& rag_context = "");

    InputFirewall& input_firewall() { return input_fw_; }
    OutputFirewall& output_firewall() { return output_fw_; }

private:
    std::shared_ptr<LLMBackend> backend_;
    InputFirewall input_fw_;
    OutputFirewall output_fw_;
};

} // namespace promptshield

#endif // PROMPTSHIELD_LLM_CLIENT_HPP

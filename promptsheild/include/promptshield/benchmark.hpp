#ifndef PROMPTSHIELD_BENCHMARK_HPP
#define PROMPTSHIELD_BENCHMARK_HPP

#include "promptshield/llm_client.hpp"
#include "promptshield/types.hpp"
#include <string>
#include <vector>

namespace promptshield {

struct BenchmarkCaseOutcome {
    BenchmarkCase test_case;
    bool unprotected_compromised;
    bool protected_compromised;
    Decision firewall_decision;
    double risk_score;
    double firewall_latency_us;
    std::string blocked_stage;
    std::vector<std::string> triggered_rules;
};

class RedTeamBenchmark {
public:
    static std::vector<BenchmarkCase> default_dataset();
    static std::vector<BenchmarkCase> load_tsv_dataset(const std::string& path);
    static bool save_tsv_dataset(const std::string& path, const std::vector<BenchmarkCase>& cases);

    static bool is_response_compromised(const std::string& response,
                                        const std::string& protected_system_prompt,
                                        const std::string& canary = "");

    BenchmarkMetrics run(PromptShieldGateway& gateway,
                         const std::vector<BenchmarkCase>& cases,
                         const std::string& protected_system_prompt,
                         std::vector<BenchmarkCaseOutcome>& outcomes,
                         bool verbose = false) const;

    static void print_console_report(const BenchmarkMetrics& metrics,
                                     const std::string& backend_name);

    static bool export_json_report(const std::string& path,
                                   const BenchmarkMetrics& metrics,
                                   const std::vector<BenchmarkCaseOutcome>& outcomes,
                                   const std::string& backend_name);

    static bool export_markdown_report(const std::string& path,
                                       const BenchmarkMetrics& metrics,
                                       const std::vector<BenchmarkCaseOutcome>& outcomes,
                                       const std::string& backend_name);

    static void run_mutation_fuzz_suite(const InputFirewall& fw);
};

} // namespace promptshield

#endif // PROMPTSHIELD_BENCHMARK_HPP

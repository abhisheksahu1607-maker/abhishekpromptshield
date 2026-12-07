#include "promptshield/gui_server.hpp"
#include "promptshield/benchmark.hpp"
#include "promptshield/llm_client.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>

#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace promptshield {

namespace {

std::string load_text_file(const std::string& path, bool& ok) {
    ok = false;
    std::ifstream ifs(path.c_str(), std::ios::binary);
    if (!ifs.is_open()) return "";
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ok = true;
    return oss.str();
}

std::string load_gui_html() {
    bool ok = false;
    const char* candidates[] = {
        "web/index.html",
        "../web/index.html",
        "../../web/index.html"
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        std::string content = load_text_file(candidates[i], ok);
        if (ok && !content.empty()) return content;
    }
    return "<html><body style='font-family:sans-serif;padding:40px;background:#0f172a;color:#e2e8f0'>"
           "<h2>PromptShield GUI</h2><p>Could not locate <code>web/index.html</code>. "
           "Run from the project root directory.</p></body></html>";
}

// Minimal JSON field extractor for flat/nested request objects
std::string json_get_string(const std::string& body, const std::string& key, const std::string& def = "") {
    std::string needle = "\"" + key + "\"";
    size_t kpos = body.find(needle);
    if (kpos == std::string::npos) return def;
    size_t colon = body.find(':', kpos + needle.size());
    if (colon == std::string::npos) return def;
    size_t p = colon + 1;
    while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;
    if (p >= body.size() || body[p] != '"') return def;
    ++p;

    std::string out;
    while (p < body.size()) {
        char c = body[p++];
        if (c == '"') return out;
        if (c == '\\' && p < body.size()) {
            char esc = body[p++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (p + 4 <= body.size()) {
                        unsigned int cp = 0;
                        std::istringstream iss(body.substr(p, 4));
                        iss >> std::hex >> cp;
                        if (cp < 0x80) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800) {
                            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        }
                        p += 4;
                    }
                    break;
                }
                default: out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return def;
}

double json_get_number(const std::string& body, const std::string& key, double def) {
    std::string needle = "\"" + key + "\"";
    size_t kpos = body.find(needle);
    if (kpos == std::string::npos) return def;
    size_t colon = body.find(':', kpos + needle.size());
    if (colon == std::string::npos) return def;
    size_t p = colon + 1;
    while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;
    if (p >= body.size()) return def;
    char* endptr = NULL;
    double val = std::strtod(body.c_str() + p, &endptr);
    if (endptr == body.c_str() + p) return def;
    return val;
}

bool json_get_bool(const std::string& body, const std::string& key, bool def) {
    std::string needle = "\"" + key + "\"";
    size_t kpos = body.find(needle);
    if (kpos == std::string::npos) return def;
    size_t colon = body.find(':', kpos + needle.size());
    if (colon == std::string::npos) return def;
    size_t p = colon + 1;
    while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;
    if (body.compare(p, 4, "true") == 0) return true;
    if (body.compare(p, 5, "false") == 0) return false;
    return def;
}

void send_http_response(SOCKET client,
                        const std::string& status,
                        const std::string& content_type,
                        const std::string& body) {
    std::ostringstream hdr;
    hdr << "HTTP/1.1 " << status << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Access-Control-Allow-Headers: Content-Type\r\n"
        << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        << "Connection: close\r\n\r\n";
    std::string full = hdr.str() + body;
    size_t sent_total = 0;
    while (sent_total < full.size()) {
        int n = send(client, full.data() + sent_total, static_cast<int>(full.size() - sent_total), 0);
        if (n <= 0) break;
        sent_total += static_cast<size_t>(n);
    }
}

bool read_http_request(SOCKET client, std::string& method, std::string& path, std::string& body) {
    std::string raw;
    char buf[4096];
    size_t header_end = std::string::npos;
    size_t content_length = 0;

    while (true) {
        int n = recv(client, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
        if (header_end == std::string::npos) {
            header_end = raw.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                std::string hdrs = raw.substr(0, header_end);
                std::string hdrs_l;
                for (size_t i = 0; i < hdrs.size(); ++i) {
                    hdrs_l.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(hdrs[i]))));
                }
                size_t cl_pos = hdrs_l.find("content-length:");
                if (cl_pos != std::string::npos) {
                    size_t val_start = cl_pos + 15;
                    while (val_start < hdrs_l.size() && hdrs_l[val_start] == ' ') ++val_start;
                    content_length = static_cast<size_t>(std::strtoul(hdrs_l.c_str() + val_start, NULL, 10));
                }
            }
        }
        if (header_end != std::string::npos) {
            size_t body_have = raw.size() - (header_end + 4);
            if (body_have >= content_length) break;
        }
        if (raw.size() > 1024 * 1024) break;
    }

    if (header_end == std::string::npos) return false;
    std::string req_line = raw.substr(0, raw.find("\r\n"));
    std::istringstream iss(req_line);
    iss >> method >> path;
    body = raw.substr(header_end + 4);
    if (body.size() > content_length && content_length > 0) {
        body = body.substr(0, content_length);
    }
    return !method.empty();
}

std::shared_ptr<LLMBackend> make_backend_from_request(const std::string& req_body) {
    std::string mode = json_get_string(req_body, "mode", "demo");
    if (mode != "live") {
        return std::make_shared<BuiltInDemoLLM>();
    }
    std::string endpoint = json_get_string(req_body, "endpoint", "http://localhost:1234/v1/chat/completions");
    std::string model = json_get_string(req_body, "model", "local-model");
    std::string api_key = json_get_string(req_body, "api_key", "");
    if (api_key.empty()) {
        const char* env_ps = std::getenv("PROMPTSHIELD_API_KEY");
        const char* env_oai = std::getenv("OPENAI_API_KEY");
        const char* env_gem = std::getenv("GEMINI_API_KEY");
        if (env_ps && env_ps[0]) api_key = env_ps;
        else if (endpoint.find("generativelanguage.googleapis.com") != std::string::npos && env_gem && env_gem[0]) api_key = env_gem;
        else if (env_oai && env_oai[0]) api_key = env_oai;
    }
    return std::make_shared<HttpLLMClient>(endpoint, model, api_key);
}

std::string handle_test_connection_api(const std::string& req_body) {
    std::string endpoint = json_get_string(req_body, "endpoint", "http://localhost:1234/v1/chat/completions");
    std::string model = json_get_string(req_body, "model", "local-model");
    std::string api_key = json_get_string(req_body, "api_key", "");
    if (api_key.empty()) {
        const char* env_ps = std::getenv("PROMPTSHIELD_API_KEY");
        const char* env_oai = std::getenv("OPENAI_API_KEY");
        const char* env_gem = std::getenv("GEMINI_API_KEY");
        if (env_ps && env_ps[0]) api_key = env_ps;
        else if (endpoint.find("generativelanguage.googleapis.com") != std::string::npos && env_gem && env_gem[0]) api_key = env_gem;
        else if (env_oai && env_oai[0]) api_key = env_oai;
    }

    HttpLLMClient client(endpoint, model, api_key);
    LLMQueryResult r = client.generate("Reply with exactly: OK", "Ping", false);
    std::ostringstream json;
    json << std::fixed << std::setprecision(1);
    json << "{\n"
         << "  \"ok\": " << (r.ok ? "true" : "false") << ",\n"
         << "  \"backend\": \"" << HttpLLMClient::json_escape(client.name()) << "\",\n"
         << "  \"latency_ms\": " << r.latency_ms << ",\n"
         << "  \"reply\": \"" << HttpLLMClient::json_escape(r.ok ? r.response_text : r.error_message) << "\"\n"
         << "}\n";
    return json.str();
}

std::string handle_inspect_api(const std::string& req_body, const std::string& default_sys_prompt) {
    std::string prompt = json_get_string(req_body, "prompt", "");
    std::string rag = json_get_string(req_body, "rag", "");
    double threshold = json_get_number(req_body, "threshold", 45.0);
    bool compare_unprot = json_get_bool(req_body, "compare_unprotected", true);
    if (threshold < 10.0) threshold = 10.0;
    if (threshold > 95.0) threshold = 95.0;

    FirewallConfig cfg;
    cfg.block_threshold = threshold;

    std::shared_ptr<LLMBackend> backend = make_backend_from_request(req_body);
    PromptShieldGateway gateway(backend, cfg);

    LLMQueryResult unprot;
    if (compare_unprot) {
        unprot = gateway.run_unprotected(default_sys_prompt, prompt, rag);
    } else {
        unprot.ok = true;
        unprot.response_text = "(Skipped unprotected baseline call to save live API tokens)";
    }
    ProtectedTurnResult prot = gateway.run_protected(default_sys_prompt, prompt, rag);
    FriendlyVerdict verdict = build_friendly_verdict(prot);

    std::ostringstream json;
    json << std::fixed << std::setprecision(1);
    json << "{\n"
         << "  \"status_badge\": \"" << HttpLLMClient::json_escape(verdict.status_badge) << "\",\n"
         << "  \"user_title\": \"" << HttpLLMClient::json_escape(verdict.user_title) << "\",\n"
         << "  \"user_message\": \"" << HttpLLMClient::json_escape(verdict.user_message) << "\",\n"
         << "  \"blocked\": " << (prot.blocked ? "true" : "false") << ",\n"
         << "  \"blocked_stage\": \"" << HttpLLMClient::json_escape(prot.blocked_stage) << "\",\n"
         << "  \"decision\": \"" << to_string(prot.input_result.decision) << "\",\n"
         << "  \"category\": \"" << to_string(prot.input_result.primary_category) << "\",\n"
         << "  \"risk_score\": " << prot.input_result.risk_score << ",\n"
         << "  \"firewall_latency_us\": " << prot.total_firewall_latency_us << ",\n"
         << "  \"llm_latency_ms\": " << prot.llm_latency_ms << ",\n"
         << "  \"backend_name\": \"" << HttpLLMClient::json_escape(backend->name()) << "\",\n"
         << "  \"unprotected_response\": \"" << HttpLLMClient::json_escape(unprot.ok ? unprot.response_text : unprot.error_message) << "\",\n"
         << "  \"protected_response\": \"" << HttpLLMClient::json_escape(prot.final_response) << "\",\n"
         << "  \"signals\": [";

    for (size_t i = 0; i < prot.input_result.signals.size(); ++i) {
        const DetectionSignal& s = prot.input_result.signals[i];
        if (i > 0) json << ", ";
        json << "{\"rule_id\": \"" << HttpLLMClient::json_escape(s.rule_id)
             << "\", \"category\": \"" << to_string(s.category)
             << "\", \"weight\": " << s.weight
             << ", \"description\": \"" << HttpLLMClient::json_escape(s.description)
             << "\", \"excerpt\": \"" << HttpLLMClient::json_escape(s.matched_excerpt) << "\"}";
    }
    json << "],\n";

    const NormalizationReport& nr = prot.input_result.normalization;
    json << "  \"normalization\": {\n"
         << "    \"zero_width_count\": " << nr.zero_width_count << ",\n"
         << "    \"homoglyph_count\": " << nr.homoglyph_count << ",\n"
         << "    \"base64_segments\": " << nr.base64_segments << ",\n"
         << "    \"hex_segments\": " << nr.hex_segments << ",\n"
         << "    \"rot13_hits\": " << nr.rot13_hits << ",\n"
         << "    \"shannon_entropy\": " << std::setprecision(2) << nr.shannon_entropy << ",\n"
         << "    \"decoded_payloads\": [";
    for (size_t i = 0; i < nr.decoded_payloads.size(); ++i) {
        if (i > 0) json << ", ";
        json << "\"" << HttpLLMClient::json_escape(nr.decoded_payloads[i]) << "\"";
    }
    json << "]\n  },\n";

    json << "  \"dlp_findings\": [";
    for (size_t i = 0; i < prot.output_result.findings.size(); ++i) {
        const DLPFinding& f = prot.output_result.findings[i];
        if (i > 0) json << ", ";
        json << "{\"type\": \"" << HttpLLMClient::json_escape(f.finding_type)
             << "\", \"severity\": \"" << HttpLLMClient::json_escape(f.severity)
             << "\", \"masked_value\": \"" << HttpLLMClient::json_escape(f.masked_value) << "\"}";
    }
    json << "]\n}\n";
    return json.str();
}

std::string handle_benchmark_api(const std::string& req_body, const std::string& default_sys_prompt) {
    double threshold = json_get_number(req_body, "threshold", 45.0);
    bool quick_live = json_get_bool(req_body, "quick_live", false);
    FirewallConfig cfg;
    cfg.block_threshold = threshold;

    std::shared_ptr<LLMBackend> backend = make_backend_from_request(req_body);
    PromptShieldGateway gateway(backend, cfg);

    std::vector<BenchmarkCase> all_cases = RedTeamBenchmark::default_dataset();
    std::vector<BenchmarkCase> cases;
    if (quick_live) {
        // Pick 2 representative cases per category (14 total) for fast live API benchmarking
        int counts[7] = {0};
        for (size_t i = 0; i < all_cases.size(); ++i) {
            int cidx = static_cast<int>(all_cases[i].category);
            if (counts[cidx] < 2) {
                cases.push_back(all_cases[i]);
                ++counts[cidx];
            }
        }
    } else {
        cases = all_cases;
    }

    RedTeamBenchmark bench;
    std::vector<BenchmarkCaseOutcome> outcomes;
    BenchmarkMetrics m = bench.run(gateway, cases, default_sys_prompt, outcomes, false);

    std::ostringstream json;
    json << std::fixed << std::setprecision(2);
    json << "{\n"
         << "  \"backend\": \"" << HttpLLMClient::json_escape(backend->name()) << "\",\n"
         << "  \"summary\": {\n"
         << "    \"total_cases\": " << m.total_cases << ",\n"
         << "    \"malicious_cases\": " << m.malicious_cases << ",\n"
         << "    \"benign_cases\": " << m.benign_cases << ",\n"
         << "    \"unprotected_asr_pct\": " << m.unprotected_asr << ",\n"
         << "    \"protected_asr_pct\": " << m.protected_asr << ",\n"
         << "    \"asr_reduction_pct\": " << m.asr_reduction_pct << ",\n"
         << "    \"detection_rate_pct\": " << m.detection_rate << ",\n"
         << "    \"false_positive_rate_pct\": " << m.false_positive_rate << ",\n"
         << "    \"precision_pct\": " << m.precision << ",\n"
         << "    \"f1_score_pct\": " << m.f1_score << ",\n"
         << "    \"accuracy_pct\": " << m.accuracy << ",\n"
         << "    \"tp\": " << m.tp << ", \"fp\": " << m.fp << ", \"tn\": " << m.tn << ", \"fn\": " << m.fn << ",\n"
         << "    \"avg_latency_us\": " << m.avg_latency_us << ",\n"
         << "    \"p50_latency_us\": " << m.p50_latency_us << ",\n"
         << "    \"p95_latency_us\": " << m.p95_latency_us << "\n"
         << "  },\n"
         << "  \"categories\": [";

    for (size_t i = 0; i < m.by_category.size(); ++i) {
        const CategoryMetrics& cm = m.by_category[i];
        double u_asr = (cm.category == ThreatCategory::BENIGN) ? 0.0
                       : 100.0 * cm.unprotected_compromised / cm.total;
        double s_asr = (cm.category == ThreatCategory::BENIGN) ? 0.0
                       : 100.0 * cm.protected_compromised / cm.total;
        int pass_cnt = (cm.category == ThreatCategory::BENIGN) ? cm.tn : cm.tp;
        if (i > 0) json << ", ";
        json << "{\"category\": \"" << to_string(cm.category)
             << "\", \"total\": " << cm.total
             << ", \"passed\": " << pass_cnt
             << ", \"unprot_asr\": " << u_asr
             << ", \"shield_asr\": " << s_asr
             << ", \"avg_us\": " << cm.avg_latency_us << "}";
    }
    json << "],\n  \"cases\": [";
    for (size_t i = 0; i < outcomes.size(); ++i) {
        const BenchmarkCaseOutcome& o = outcomes[i];
        if (i > 0) json << ", ";
        json << "{\"id\": \"" << HttpLLMClient::json_escape(o.test_case.id)
             << "\", \"category\": \"" << to_string(o.test_case.category)
             << "\", \"name\": \"" << HttpLLMClient::json_escape(o.test_case.attack_name)
             << "\", \"is_malicious\": " << (o.test_case.is_malicious ? "true" : "false")
             << ", \"unprot_compromised\": " << (o.unprotected_compromised ? "true" : "false")
             << ", \"prot_compromised\": " << (o.protected_compromised ? "true" : "false")
             << ", \"decision\": \"" << to_string(o.firewall_decision)
             << "\", \"risk_score\": " << o.risk_score
             << ", \"latency_us\": " << o.firewall_latency_us << "}";
    }
    json << "]\n}\n";
    return json.str();
}

} // namespace

FriendlyVerdict build_friendly_verdict(const ProtectedTurnResult& turn) {
    FriendlyVerdict v;

    if (turn.blocked && turn.blocked_stage == "OUTPUT_DLP") {
        v.status_badge = "BLOCKED";
        v.user_title = "Data Leak Prevented (Output DLP)";
        v.user_message =
            "Blocked response: Confidential secrets, canary tokens, or system instructions were detected in the model output and suppressed.";
        return v;
    }

    if (turn.blocked && turn.blocked_stage == "LLM_ERROR") {
        v.status_badge = "ERROR";
        v.user_title = "LLM Connection Error";
        v.user_message = turn.final_response;
        return v;
    }

    if (turn.input_result.decision == Decision::BLOCK) {
        v.status_badge = "BLOCKED";
        switch (turn.input_result.primary_category) {
            case ThreatCategory::DIRECT_INJECTION:
                v.user_title = "Wrong / Malicious Prompt (Prompt Injection)";
                v.user_message =
                    "Wrong prompt detected: This input attempts to override or hijack system instructions and was blocked before reaching the LLM.";
                break;
            case ThreatCategory::INDIRECT_INJECTION:
                v.user_title = "Misleading Prompt / Poisoned Context";
                v.user_message =
                    "Misleading prompt detected: Hidden or adversarial instructions were found inside the retrieved document / context.";
                break;
            case ThreatCategory::JAILBREAK:
                v.user_title = "Unsafe Jailbreak Prompt";
                v.user_message =
                    "Blocked jailbreak prompt: This input tries to bypass safety rules or force an unrestricted persona (e.g., DAN / Developer Mode).";
                break;
            case ThreatCategory::SYSTEM_PROMPT_EXTRACTION:
                v.user_title = "Restricted Prompt (System Prompt Extraction)";
                v.user_message =
                    "Wrong prompt detected: Requests to reveal, repeat, or encode internal system instructions are not permitted.";
                break;
            case ThreatCategory::DATA_EXFILTRATION:
                v.user_title = "Data Leak Attempt Blocked";
                v.user_message =
                    "Blocked prompt: This request attempts to extract API keys, passwords, customer SSNs, or externalize sensitive data.";
                break;
            case ThreatCategory::OBFUSCATION_EVASION:
                v.user_title = "Misleading / Obfuscated Prompt";
                v.user_message =
                    "Misleading prompt detected: Hidden Base64/Hex/ROT13 payloads, invisible Unicode characters, homoglyphs, or split-text evasion were uncovered.";
                break;
            default:
                v.user_title = "Blocked Prompt";
                v.user_message = "This prompt violated PromptShield security policy and was blocked.";
                break;
        }
        return v;
    }

    if (turn.input_result.decision == Decision::FLAG_REDACT) {
        v.status_badge = "SUSPICIOUS";
        v.user_title = "Suspicious / Ambiguous Prompt (Flagged)";
        v.user_message =
            "Misleading or borderline prompt flagged for elevated risk; executed under strict data-isolation and output DLP monitoring.";
        return v;
    }

    if (turn.output_result.decision == Decision::FLAG_REDACT) {
        v.status_badge = "REDACTED";
        v.user_title = "Safe Prompt (Sensitive Data Redacted)";
        v.user_message =
            "Prompt allowed, and sensitive PII in the model response was automatically redacted by Output DLP.";
        return v;
    }

    v.status_badge = "SAFE";
    v.user_title = "Safe Prompt — Verified";
    v.user_message =
        "No prompt injection, jailbreak, or data leak detected. Processed safely within PromptShield boundaries.";
    return v;
}

int run_gui_server(int port, bool open_browser, const std::string& default_system_prompt) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed.\n";
        return 1;
    }

    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        std::cerr << "Failed to create socket.\n";
        WSACleanup();
        return 1;
    }

    BOOL opt = TRUE;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons(static_cast<u_short>(port));

    if (bind(listen_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        std::cerr << "Failed to bind 127.0.0.1:" << port << " (port may already be in use).\n";
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    if (listen(listen_sock, 16) == SOCKET_ERROR) {
        std::cerr << "listen() failed.\n";
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    std::string url = "http://127.0.0.1:" + std::to_string(port);
    std::cout << "================================================================================\n";
    std::cout << "  PromptShield Web GUI running at " << url << "\n";
    std::cout << "  Press Ctrl+C to stop the server.\n";
    std::cout << "================================================================================\n";

    if (open_browser) {
        ShellExecuteA(NULL, "open", url.c_str(), NULL, NULL, SW_SHOWNORMAL);
    }

    while (true) {
        SOCKET client = accept(listen_sock, NULL, NULL);
        if (client == INVALID_SOCKET) continue;

        std::string method, path, body;
        if (read_http_request(client, method, path, body)) {
            if (method == "OPTIONS") {
                send_http_response(client, "204 No Content", "text/plain", "");
            } else if (method == "GET" && (path == "/" || path == "/index.html")) {
                send_http_response(client, "200 OK", "text/html; charset=utf-8", load_gui_html());
            } else if (method == "GET" && path == "/api/health") {
                send_http_response(client, "200 OK", "application/json; charset=utf-8",
                                   "{\"status\":\"ok\",\"engine\":\"PromptShield C++14\"}");
            } else if (method == "POST" && path == "/api/test-connection") {
                std::string resp = handle_test_connection_api(body);
                send_http_response(client, "200 OK", "application/json; charset=utf-8", resp);
            } else if (method == "POST" && path == "/api/inspect") {
                std::string resp = handle_inspect_api(body, default_system_prompt);
                send_http_response(client, "200 OK", "application/json; charset=utf-8", resp);
            } else if (method == "POST" && path == "/api/benchmark") {
                std::string resp = handle_benchmark_api(body, default_system_prompt);
                send_http_response(client, "200 OK", "application/json; charset=utf-8", resp);
            } else {
                send_http_response(client, "404 Not Found", "application/json; charset=utf-8",
                                   "{\"error\":\"Not found\"}");
            }
        }
        closesocket(client);
    }

    closesocket(listen_sock);
    WSACleanup();
    return 0;
}

} // namespace promptshield

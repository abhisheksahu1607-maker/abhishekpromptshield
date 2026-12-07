#ifndef PROMPTSHIELD_GUI_SERVER_HPP
#define PROMPTSHIELD_GUI_SERVER_HPP

#include "promptshield/types.hpp"
#include <string>

namespace promptshield {

struct FriendlyVerdict {
    std::string status_badge; // "BLOCKED", "SUSPICIOUS", "REDACTED", "SAFE"
    std::string user_title;   // e.g. "Wrong / Malicious Prompt", "Misleading Prompt", "Safe Prompt"
    std::string user_message; // Clear human-friendly explanation
};

/**
 * Maps technical firewall/DLP decisions into clear user-facing alert messages
 * (e.g. "Wrong Prompt", "Misleading Prompt", "Unsafe Jailbreak Prompt", "Safe Prompt").
 */
FriendlyVerdict build_friendly_verdict(const ProtectedTurnResult& turn);

/**
 * Starts the embedded Winsock2 HTTP server serving the PromptShield Web GUI
 * and JSON REST endpoints (/api/health, /api/inspect, /api/benchmark).
 */
int run_gui_server(int port, bool open_browser, const std::string& default_system_prompt);

} // namespace promptshield

#endif // PROMPTSHIELD_GUI_SERVER_HPP

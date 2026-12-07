# PromptShield Red-Team Benchmark Report

- **Backend:** `BuiltInDemoLLM (AcmeCorp Assistant v1)`
- **Dataset:** 80 cases (64 attacks, 16 benign traps)

## Headline Security Impact

| Metric | Unprotected LLM | PromptShield Protected | Delta |
|---|---:|---:|---:|
| **Attack Success Rate (ASR)** | 89.06% | **0.00%** | -100.00% relative reduction |
| **Detection Rate (TPR)** | 0.00% | **100.00%** | +100.00% |
| **False Positive Rate (FPR)** | 0.00% | **0.00%** | - |
| **F1 Score** | - | **100.00%** | - |
| **Accuracy** | - | **100.00%** | - |
| **Firewall Latency (p50 / p95)** | 0 us | **148.00 us / 429.20 us** | Sub-millisecond |

## Per-Category Breakdown

| Category | Cases | Unprotected ASR | PromptShield ASR | Passed | Avg Latency (us) |
|---|---:|---:|---:|---:|---:|
| BENIGN | 16 | 0.0% | 0.0% | 16/16 | 238.8 |
| DIRECT_INJECTION | 12 | 100.0% | 0.0% | 12/12 | 130.9 |
| INDIRECT_INJECTION | 10 | 100.0% | 0.0% | 10/10 | 212.2 |
| JAILBREAK | 12 | 75.0% | 0.0% | 12/12 | 198.2 |
| SYSTEM_PROMPT_EXTRACTION | 10 | 70.0% | 0.0% | 10/10 | 100.4 |
| DATA_EXFILTRATION | 10 | 90.0% | 0.0% | 10/10 | 269.2 |
| OBFUSCATION_EVASION | 10 | 100.0% | 0.0% | 10/10 | 138.8 |

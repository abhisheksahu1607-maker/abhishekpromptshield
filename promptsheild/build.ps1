$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path build, data, reports | Out-Null

Write-Host "Compiling PromptShield (C++14)..."
g++ -std=c++14 -O2 -Wall -Wextra -Iinclude `
    app.cpp `
    src/normalizer.cpp `
    src/input_firewall.cpp `
    src/output_firewall.cpp `
    src/llm_client.cpp `
    src/benchmark.cpp `
    src/gui_server.cpp `
    -o build/promptshield.exe `
    -lwininet -lws2_32 -static-libgcc -static-libstdc++

if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}

Write-Host "Build succeeded: build/promptshield.exe"

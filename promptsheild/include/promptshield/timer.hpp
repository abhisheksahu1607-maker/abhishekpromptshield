#ifndef PROMPTSHIELD_TIMER_HPP
#define PROMPTSHIELD_TIMER_HPP

#ifdef _WIN32
#include <windows.h>
#else
#include <chrono>
#endif

namespace promptshield {

class ScopedTimer {
public:
    ScopedTimer() { reset(); }

    void reset() {
#ifdef _WIN32
        QueryPerformanceFrequency(&freq_);
        QueryPerformanceCounter(&start_);
#else
        start_ = std::chrono::steady_clock::now();
#endif
    }

    double elapsed_us() const {
#ifdef _WIN32
        LARGE_INTEGER now;
        QueryPerformanceCounter(&now);
        return static_cast<double>(now.QuadPart - start_.QuadPart) * 1000000.0 /
               static_cast<double>(freq_.QuadPart);
#else
        auto now = std::chrono::steady_clock::now();
        return std::chrono::duration<double, std::micro>(now - start_).count();
#endif
    }

private:
#ifdef _WIN32
    LARGE_INTEGER freq_;
    LARGE_INTEGER start_;
#else
    std::chrono::steady_clock::time_point start_;
#endif
};

} // namespace promptshield

#endif // PROMPTSHIELD_TIMER_HPP

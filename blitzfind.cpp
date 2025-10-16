// blitzfind.cpp
// Build (MSVC x64):  cl /O2 /std:c++20 /EHsc /MP blitzfind.cpp
// Build (GCC/Clang): g++ -O3 -std=c++20 -pthread blitzfind.cpp -o blitzfind

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <locale>
#include <mutex>
#include <optional>
#include <queue>
#include <regex>
#include <set>
#include <string>
#include <thread>
#include <vector>
#include <filesystem>
#include <chrono>
#include <cstring>   // memcpy
#include <cstdio>    // fprintf, fflush, snprintf
#include <memory>    // unique_ptr

#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#else
// mmap bits for POSIX
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using Steady = std::chrono::steady_clock;

// ---------------- Version ----------------
static constexpr const char* BLITZFIND_NAME    = "blitzfind";
static constexpr const char* BLITZFIND_VERSION = "v1.2.0";

// ------------ Small utilities ------------
static inline std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c){ return std::tolower(c); });
    return s;
}

static std::regex wildcard_to_regex(const std::string& pat, bool icase) {
    std::string rx; rx.reserve(pat.size()*2);
    rx.push_back('^');
    for (char c : pat) {
        switch (c) {
            case '*': rx += ".*"; break;
            case '?': rx += "."; break;
            case '.': rx += "\\."; break;
            case '\\': rx += "\\\\"; break;
            case '+': case '(': case ')': case '{': case '}':
            case '^': case '$': case '|': case '[': case ']':
                rx.push_back('\\'); rx.push_back(c); break;
            default: rx.push_back(c);
        }
    }
    rx.push_back('$');
    return std::regex(rx, icase ? std::regex::icase : std::regex::ECMAScript);
}

static inline bool has_any_extension(const fs::path& p, const std::set<std::string>& exts) {
    if (exts.empty()) return true;
    auto e = p.extension().string();
    std::string el = to_lower(e);
    return exts.count(el) > 0;
}

// ------------ Work queue ------------
template <class T>
class WorkQueue {
public:
    void push(T v) {
        {
            std::lock_guard<std::mutex> lk(m_);
            q_.push(std::move(v));
        }
        cv_.notify_one();
    }
    bool pop(T& out) {
        std::unique_lock<std::mutex> lk(m_);
        cv_.wait(lk, [&]{ return !q_.empty() || done_; });
        if (q_.empty()) return false;
        out = std::move(q_.front());
        q_.pop();
        return true;
    }
    void set_done() {
        {
            std::lock_guard<std::mutex> lk(m_);
            done_ = true;
        }
        cv_.notify_all();
    }
private:
    std::mutex m_;
    std::condition_variable cv_;
    std::queue<T> q_;
    bool done_{false};
};

// ------------ Thread pool ------------
class ThreadPool {
public:
    explicit ThreadPool(size_t n) : stop_(false) {
        if (n == 0) n = std::max<size_t>(1, std::thread::hardware_concurrency());
        for (size_t i = 0; i < n; ++i) {
            workers_.emplace_back([this]{
                for (;;) {
                    std::function<void()> task;
                    {
                        std::unique_lock<std::mutex> lk(m_);
                        cv_.wait(lk, [&]{ return stop_ || !tasks_.empty(); });
                        if (stop_ && tasks_.empty()) return;
                        task = std::move(tasks_.front());
                        tasks_.pop();
                    }
                    task();
                }
            });
        }
    }
    ~ThreadPool() {
        {
            std::lock_guard<std::mutex> lk(m_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_) t.join();
    }
    template <class F>
    void enqueue(F&& f) {
        {
            std::lock_guard<std::mutex> lk(m_);
            tasks_.push(std::function<void()>(std::forward<F>(f)));
        }
        cv_.notify_one();
    }
private:
    std::vector<std::thread> workers_;
    std::queue<std::function<void()>> tasks_;
    std::mutex m_;
    std::condition_variable cv_;
    bool stop_;
};

// ------------ Content searcher config ------------
struct ContentSearchConfig {
    std::string needle;
    std::string needle_lc;
    bool case_insensitive{false};
    size_t chunk_size{1<<20};                 // default 1 MiB
    size_t max_file_bytes{0};                 // 0 = unlimited
    bool text_only{false};                    // skip likely-binary files
    bool use_mmap{false};                     // mmap small/medium files
    size_t mmap_max_bytes{64ull<<20};         // default 64 MiB
};

// Binary sniff (first 8 KiB)
static bool looks_binary_prefix(const char* data, size_t n) {
    size_t non_printables = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = static_cast<unsigned char>(data[i]);
        if (c == 0) return true; // NUL -> binary
        // allow \t \n \v \f \r
        if (c < 9 || (c > 13 && c < 32)) non_printables++;
    }
    // >5% uncommon control chars => treat as binary
    return non_printables * 20 > n;
}

// ------------ Content searcher ------------
static bool file_contains_needle(const fs::path& file, const ContentSearchConfig& cfg) {
    std::error_code ec;
    uint64_t fsize = fs::file_size(file, ec);
    if (ec) return false;

    if (cfg.max_file_bytes > 0 && fsize > cfg.max_file_bytes) return false;

    const std::string& needle = cfg.case_insensitive ? cfg.needle_lc : cfg.needle;
    if (needle.empty()) return false;

#if __cpp_lib_boyer_moore_searcher
    auto searcher = std::boyer_moore_searcher(needle.begin(), needle.end());
#endif

    auto contains_in_memory = [&](const char* base, size_t len) -> bool {
        if (len < needle.size()) return false;
        if (cfg.case_insensitive) {
            const size_t step = 8ull << 20; // 8 MiB chunk lowercasing
            std::string tmp; tmp.reserve(std::min(step, len));
            size_t off = 0;
            while (off < len) {
                size_t take = std::min(step, len - off);
                tmp.assign(base + off, base + off + take);
                std::transform(tmp.begin(), tmp.end(), tmp.begin(),
                               [](unsigned char c){ return std::tolower(c); });
#if __cpp_lib_boyer_moore_searcher
                if (std::search(tmp.begin(), tmp.end(), searcher) != tmp.end()) return true;
#else
                if (std::search(tmp.begin(), tmp.end(), needle.begin(), needle.end()) != tmp.end()) return true;
#endif
                if (take > needle.size()-1 && off + take < len) {
                    off += take - (needle.size()-1); // overlap
                } else break;
            }
            return false;
        } else {
#if __cpp_lib_boyer_moore_searcher
            return std::search(base, base + len, searcher) != base + len;
#else
            return std::search(base, base + len, needle.begin(), needle.end()) != base + len;
#endif
        }
    };

    // --- Fast path: mmap for medium files ---
    if (cfg.use_mmap && fsize <= cfg.mmap_max_bytes) {
#if defined(_WIN32)
        HANDLE hFile = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;
        HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!hMap) { CloseHandle(hFile); return false; }
        void* view = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
        if (!view) { CloseHandle(hMap); CloseHandle(hFile); return false; }

        const char* base = static_cast<const char*>(view);
        size_t len = static_cast<size_t>(fsize);

        if (cfg.text_only) {
            size_t sniff = std::min<size_t>(len, 8192);
            if (looks_binary_prefix(base, sniff)) { UnmapViewOfFile(view); CloseHandle(hMap); CloseHandle(hFile); return false; }
        }

        bool ok = contains_in_memory(base, len);

        UnmapViewOfFile(view);
        CloseHandle(hMap);
        CloseHandle(hFile);
        return ok;
#else
        int fd = ::open(file.c_str(), O_RDONLY);
        if (fd < 0) return false;
        void* view = ::mmap(nullptr, fsize, PROT_READ, MAP_PRIVATE, fd, 0);
        if (view == MAP_FAILED) { ::close(fd); return false; }
        const char* base = static_cast<const char*>(view);
        size_t len = static_cast<size_t>(fsize);

        if (cfg.text_only) {
            size_t sniff = std::min<size_t>(len, 8192);
            if (looks_binary_prefix(base, sniff)) { ::munmap(view, fsize); ::close(fd); return false; }
        }

        bool ok = contains_in_memory(base, len);
        ::munmap(view, fsize);
        ::close(fd);
        return ok;
#endif
    }

    // --- Streaming fallback (huge files or mmap off) ---
    std::ifstream in(file, std::ios::binary);
    if (!in) return false;

    if (cfg.text_only) {
        char head[8192];
        in.read(head, sizeof(head));
        std::streamsize got = in.gcount();
        if (got > 0 && looks_binary_prefix(head, static_cast<size_t>(got))) return false;
        in.clear();
        in.seekg(0, std::ios::beg);
    }

    const size_t overlap = needle.size() ? (needle.size()-1) : 0;
    std::vector<char> buf(cfg.chunk_size + overlap);
    std::string prev_tail;

    while (in) {
        size_t prefix = prev_tail.size();
        if (prefix > 0) std::memcpy(buf.data(), prev_tail.data(), prefix);

        in.read(buf.data() + prefix, static_cast<std::streamsize>(cfg.chunk_size));
        std::streamsize got = in.gcount();
        if (got <= 0 && prefix == 0) break;
        size_t len = static_cast<size_t>(got) + prefix;

        if (cfg.case_insensitive) {
            std::string haystack(buf.data(), buf.data() + len);
            std::transform(haystack.begin(), haystack.end(), haystack.begin(),
                           [](unsigned char c){ return std::tolower(c); });
#if __cpp_lib_boyer_moore_searcher
            if (std::search(haystack.begin(), haystack.end(), searcher) != haystack.end()) return true;
#else
            if (std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) != haystack.end()) return true;
#endif
        } else {
#if __cpp_lib_boyer_moore_searcher
            if (std::search(buf.data(), buf.data()+len, searcher) != buf.data()+len) return true;
#else
            if (std::search(buf.data(), buf.data()+len, needle.begin(), needle.end()) != buf.data()+len) return true;
#endif
        }

        if (overlap > 0) {
            size_t take = std::min(overlap, len);
            prev_tail.assign(buf.data() + (len - take), take);
        }
    }
    return false;
}

// ------------ CLI parsing ------------
struct Args {
    fs::path root;
    std::optional<std::string> name_pattern; // wildcard by default
    bool name_is_regex{false};
    bool name_icase{true};

    std::optional<std::string> content;      // substring needle
    bool content_icase{false};

    std::set<std::string> exts;              // filter extensions
    size_t threads{std::max(1u, std::thread::hardware_concurrency())};
    size_t max_bytes{0};                      // skip files larger than N bytes
    bool follow_symlinks{false};
    bool no_spinner{false};

    // Performance options
    bool text_only{false};
    size_t chunk_bytes{1<<20};
    bool mmap{false};
    size_t mmap_max_bytes{64ull<<20};

    bool show_help{false};
    bool show_version{false};
};

static void usage(const char* exe) {
    std::cerr <<
BLITZFIND_NAME << " " << BLITZFIND_VERSION << " — fast multi-threaded filename & content finder\n"
"\n"
"Usage:\n"
"  " << exe << " [root] [options]\n"
"\n"
"Core options:\n"
"  -n <pattern>         Filename match using wildcards (*, ?) — case-insensitive by default\n"
"                       Example: -n \"*.cpp\"\n"
"  --nre <regex>        Filename match using ECMAScript regex\n"
"                       Example: --nre \"^report_[0-9]+\\.csv$\"\n"
"  --ncase              Make filename match case-sensitive\n"
"\n"
"  -c <needle>          Content substring to search for inside files\n"
"  --icase              Case-insensitive content match\n"
"\n"
"  --ext .a,.b          Only scan files whose extension is in the list (include the dot)\n"
"                       Example: --ext .cpp,.h,.hpp\n"
"  --max-bytes <N>      Skip files larger than N bytes (0 = no limit)\n"
"  -L                   Follow directory symlinks/junctions\n"
"\n"
"Performance & UX:\n"
"  -t <N>               Number of worker threads (default = HW concurrency; content scans may auto-bump)\n"
"  --text-only          Skip files that look binary (sniff first 8 KiB)\n"
"  --chunk-bytes <N>    Read chunk size for streaming (default 1048576)\n"
"  --mmap               Use memory-mapped I/O for files <= --mmap-max-bytes (default 64 MiB)\n"
"  --mmap-max-bytes <N> Max file size to mmap\n"
"  --no-spinner         Disable the live spinner/status line\n"
"\n"
"Meta:\n"
"  -h, --help           Show this help and exit\n"
"  -V, --version        Show version and exit\n"
"\n"
"Notes:\n"
"  • If [root] is omitted or starts with a dash (options first), current directory is used.\n"
"\n"
"Examples:\n"
"  # Filename-only search (fast, no file IO beyond enumerate)\n"
"  " << exe << " C:/Projects -n \"*.cpp\" --ext .cpp,.h -t 16\n"
"\n"
"  # Content search (case-insensitive), only logs/text up to 10 MiB\n"
"  " << exe << " C:/Logs -c \"FATAL\" --icase --ext .log,.txt --text-only --max-bytes 10485760 -t 24\n"
"\n"
"  # Content search with mmap and larger read chunks for SSDs\n"
"  " << exe << " C:/Repo -n \"*.cpp\" -c \"TODO:\" --icase --ext .cpp,.h --mmap --mmap-max-bytes 134217728 --chunk-bytes 4194304 -t 32\n"
"\n";
}

static Args parse_args(int argc, char** argv) {
    Args a;

    // Pre-scan for meta flags
    for (int i = 1; i < argc; ++i) {
        std::string v = argv[i];
        if (v == "-h" || v == "--help") {
            a.show_help = true;
            return a;
        }
        if (v == "-V" || v == "--version") {
            a.show_version = true;
            return a;
        }
    }

    // Default root = current directory if nothing passed, or if first arg is an option
    if (argc < 2 || (argv[1][0] == '-')) {
        a.root = fs::current_path();
    } else {
        a.root = fs::path(argv[1]);
    }

    // Start parsing options after root (or from argv[1] if root was implicit)
    int i = (argc >= 2 && argv[1][0] != '-') ? 2 : 1;
    for (; i < argc; ++i) {
        std::string v = argv[i];
        auto need = [&](const char* opt)->std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << opt << "\n";
                std::exit(2);
            }
            return argv[++i];
        };

        if (v == "-n") { a.name_pattern = need("-n"); }
        else if (v == "--nre") { a.name_pattern = need("--nre"); a.name_is_regex = true; }
        else if (v == "--ncase") { a.name_icase = false; }
        else if (v == "-c") { a.content = need("-c"); }
        else if (v == "--icase") { a.content_icase = true; }
        else if (v == "--ext") {
            std::string list = need("--ext");
            size_t start = 0;
            while (start < list.size()) {
                auto comma = list.find(',', start);
                std::string e = list.substr(start, (comma == std::string::npos ? list.size() : comma) - start);
                if (!e.empty()) a.exts.insert(to_lower(e));
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        }
        else if (v == "-t") { a.threads = static_cast<size_t>(std::stoul(need("-t"))); }
        else if (v == "--max-bytes") { a.max_bytes = static_cast<size_t>(std::stoull(need("--max-bytes"))); }
        else if (v == "-L") { a.follow_symlinks = true; }
        else if (v == "--no-spinner") { a.no_spinner = true; }
        else if (v == "--text-only") { a.text_only = true; }
        else if (v == "--chunk-bytes") { a.chunk_bytes = static_cast<size_t>(std::stoull(need("--chunk-bytes"))); }
        else if (v == "--mmap") { a.mmap = true; }
        else if (v == "--mmap-max-bytes") { a.mmap_max_bytes = static_cast<size_t>(std::stoull(need("--mmap-max-bytes"))); }
        else {
            std::cerr << "Unknown option: " << v << "\n";
            std::exit(2);
        }
    }
    return a;
}

// ------------ Main ------------
int main(int argc, char** argv) {
#if defined(_WIN32)
    SetConsoleOutputCP(CP_UTF8);

    // Try to enable ANSI escape sequences on stderr (Windows 10+)
    HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
    DWORD mode = 0;
    bool vt_enabled = false;
    if (hErr != INVALID_HANDLE_VALUE && GetConsoleMode(hErr, &mode)) {
        DWORD newMode = mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        if (SetConsoleMode(hErr, newMode)) vt_enabled = true;
    }
#else
    bool vt_enabled = true;
#endif

    Args args = parse_args(argc, argv);

    if (args.show_version) {
        std::cout << BLITZFIND_NAME << " " << BLITZFIND_VERSION << "\n";
        return 0;
    }
    if (args.show_help) {
        usage(argv[0]);
        return 0;
    }

    const auto t0 = Steady::now();

    if (!fs::exists(args.root)) {
        std::cerr << "Root does not exist: " << args.root << "\n";
        return 1;
    }

    std::optional<std::regex> name_rx;
    if (args.name_pattern) {
        if (args.name_is_regex) {
            name_rx = std::regex(*args.name_pattern,
                                 args.name_icase ? std::regex::icase : std::regex::ECMAScript);
        } else {
            name_rx = wildcard_to_regex(*args.name_pattern, !args.name_icase);
        }
    }

    ContentSearchConfig csc;
    if (args.content) {
        csc.case_insensitive = args.content_icase;
        csc.needle = *args.content;
        csc.needle_lc = to_lower(*args.content);
        csc.max_file_bytes = args.max_bytes;
        csc.text_only = args.text_only;
        csc.chunk_size = std::max<size_t>(4096, args.chunk_bytes);
        csc.use_mmap = args.mmap;
        csc.mmap_max_bytes = args.mmap_max_bytes;

        // Heuristic: content scans → if user left default threads, bump roughly 2× cores (cap 64)
        size_t hw = std::max(1u, std::thread::hardware_concurrency());
        if (args.threads == hw) args.threads = std::min<size_t>(hw * 2, 64);
    } else {
        csc.max_file_bytes = args.max_bytes;
    }

    // Output coordination
    std::mutex out_m;            // protects stdout match printing
    std::mutex status_m;         // protects spinner line writes
    std::atomic<size_t> status_len{0};

    auto clear_status_line = [&](){
        std::lock_guard<std::mutex> sl(status_m);
        std::fprintf(stderr, "\r");
        if (vt_enabled) {
            std::fprintf(stderr, "\x1b[K"); // erase to end of line
        } else {
            size_t prev = status_len.load(std::memory_order_relaxed);
            for (size_t i=0; i<prev; ++i) std::fputc(' ', stderr);
            std::fprintf(stderr, "\r");
        }
        std::fflush(stderr);
    };

    // Counters
    std::atomic<uint64_t> files_seen{0}, files_scanned{0}, hits{0};

    // Work queue + producer
    WorkQueue<fs::path> queue;
    std::thread producer([&]{
        fs::directory_options opts = fs::directory_options::skip_permission_denied;
        if (args.follow_symlinks) opts |= fs::directory_options::follow_directory_symlink;

        std::error_code ec;
        for (fs::recursive_directory_iterator it(args.root, opts, ec), end; it != end; it.increment(ec)) {
            if (ec) { ec.clear(); continue; }
            const fs::directory_entry& de = *it;
            if (!de.is_regular_file(ec)) continue;
            files_seen++;

            const fs::path p = de.path();
            if (!has_any_extension(p, args.exts)) continue;

            if (name_rx) {
                auto fname = p.filename().string();
                if (!std::regex_match(fname, *name_rx)) continue;
            }
            queue.push(p);
        }
        queue.set_done();
    });

    // Thread pool (owned via unique_ptr so we can join deterministically via reset())
    auto pool = std::make_unique<ThreadPool>(args.threads);

    auto worker = [&]{
        fs::path p;
        while (queue.pop(p)) {
            bool matched = false;

            // Count all evaluated files as "scanned" for consistent summaries
            files_scanned++;

            // Filename-only mode
            if (args.name_pattern && !args.content) {
                matched = true;
            }

            // Content mode
            if (args.content) {
                if (file_contains_needle(p, csc)) {
                    matched = true;
                }
            }

            if (matched) {
                // Clear spinner line before printing to stdout
                clear_status_line();

                std::lock_guard<std::mutex> lk(out_m);
#if defined(_WIN32)
                std::wstring w = p.native();
                int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
                std::string utf8(len-1, '\0');
                WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, utf8.data(), len, nullptr, nullptr);
                std::cout << utf8 << "\n";
#else
                std::cout << p.string() << "\n";
#endif
                hits++;
            }
        }
    };

    for (size_t i=0; i<args.threads; ++i) pool->enqueue(worker);

    // Spinner
    std::atomic<bool> spin_stop{false};
    std::thread spinner;
    if (!args.no_spinner) {
        spinner = std::thread([&]{
            const char glyphs[] = "|/-\\";
            size_t gi = 0;
            using namespace std::chrono_literals;
            char buf[256];
            while (!spin_stop.load(std::memory_order_relaxed)) {
                uint64_t seen = files_seen.load(std::memory_order_relaxed);
                uint64_t scanned = files_scanned.load(std::memory_order_relaxed);
                uint64_t mhits   = hits.load(std::memory_order_relaxed);
                long long elapsed = std::chrono::duration_cast<std::chrono::seconds>(Steady::now() - t0).count();

                int n = std::snprintf(buf, sizeof(buf),
                                      "%c %s: %llu files | %llu scanned | %llu matches | %llds",
                                      glyphs[gi % 4], BLITZFIND_NAME,
                                      (unsigned long long)seen,
                                      (unsigned long long)scanned,
                                      (unsigned long long)mhits,
                                      elapsed);
                if (n < 0) n = 0;
                size_t len = static_cast<size_t>(std::min(n, (int)sizeof(buf)-1));

                {
                    std::lock_guard<std::mutex> sl(status_m);
                    std::fprintf(stderr, "\r%.*s", (int)len, buf);
                    if (vt_enabled) {
                        std::fprintf(stderr, "\x1b[K");
                    } else {
                        size_t prev = status_len.load(std::memory_order_relaxed);
                        if (prev > len) {
                            for (size_t i=0; i<prev - len; ++i) std::fputc(' ', stderr);
                            std::fprintf(stderr, "\r%.*s", (int)len, buf);
                        }
                    }
                    status_len.store(len, std::memory_order_relaxed);
                    std::fflush(stderr);
                }

                gi++;
                std::this_thread::sleep_for(120ms);
            }
            // Clear line once on exit
            std::lock_guard<std::mutex> sl(status_m);
            std::fprintf(stderr, "\r");
            if (vt_enabled) std::fprintf(stderr, "\x1b[K");
            else {
                size_t prev = status_len.load(std::memory_order_relaxed);
                for (size_t i=0; i<prev; ++i) std::fputc(' ', stderr);
                std::fprintf(stderr, "\r");
            }
            std::fflush(stderr);
        });
    }

    // ---- Shutdown order to guarantee clean summary after last path ----
    producer.join();      // 1) finish directory walk
    pool.reset();         // 2) join ALL workers deterministically

    spin_stop = true;     // 3) stop spinner
    if (spinner.joinable()) spinner.join();
    // Clear spinner line
    {
        std::lock_guard<std::mutex> sl(status_m);
        std::fprintf(stderr, "\r");
        if (vt_enabled) std::fprintf(stderr, "\x1b[K");
        else {
            size_t prev = status_len.load(std::memory_order_relaxed);
            for (size_t i=0; i<prev; ++i) std::fputc(' ', stderr);
            std::fprintf(stderr, "\r");
        }
        std::fflush(stderr);
    }

    std::cout.flush();    // 4) ensure match lines are fully flushed

    const auto t1 = Steady::now();
    auto   ms  = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    double sec = ms / 1000.0;

    // Summary
    std::lock_guard<std::mutex> lk(out_m);
    std::cerr << "\n--- " << BLITZFIND_NAME << " " << BLITZFIND_VERSION << " summary ---\n";
    std::cerr << "Root:              " << args.root.string() << "\n";
    std::cerr << "Files enumerated:  " << files_seen.load() << "\n";
    std::cerr << "Files scanned:     " << files_scanned.load() << "\n";
    std::cerr << "Matches:           " << hits.load() << "\n";
    std::cerr << "Elapsed:           " << ms << " ms (" << std::fixed << std::setprecision(3) << sec << " s)\n";
    return 0;
}

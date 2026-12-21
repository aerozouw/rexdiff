// rexdiff - behavioral trace capture for statically recompiled Xbox 360 code.
//
// Header-only runtime. Each recompiled function owns one constant-initialized
// `rexdiff::Slot`; the first call registers it, every call bumps its counters
// and (optionally) appends an event to a per-thread log.
//
// Output (directory from REXDIFF_OUT, default "rexdiff_out"):
//   counts.tsv  per-function call counts, thread mask, last 4 callers (always)
//   seq.rxs     ordered per-thread call stream from start-up (REXDIFF_SEQ=head)
//   tail.rxs    last N calls of every thread, written on exit/dump (REXDIFF_SEQ=tail)
//   meta.txt    run metadata
//
// Environment:
//   REXDIFF_DISABLE=1          turn everything off at runtime
//   REXDIFF_OUT=<dir>          output directory
//   REXDIFF_SEQ=off|head|tail  sequence capture mode (default off; "1" = head)
//   REXDIFF_SEQ_MAX=<n>        head mode: total event cap (default 5000000)
//   REXDIFF_TAIL=<n>           tail mode: events kept per thread (default 65536)
//   REXDIFF_FLUSH_EVERY=<n>    head mode: per-thread buffer size (default 256)
//   REXDIFF_DUMP_INTERVAL=<ms> periodic counts/tail dump, 0 = only at exit (default 2000)
//   REXDIFF_ABORT_HANDLER=0    don't dump on SIGABRT (on by default: abort() only ends a
//                              process, and ReXGlue's crash path ends in abort)
//   REXDIFF_FAULT_HANDLER=1    opt-in: also dump on SIGSEGV/SIGBUS/SIGILL/SIGFPE, then hand
//                              the fault back to the previous handler.
//
// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#include <signal.h>
#endif

#if defined(__cpp_constinit) && __cpp_constinit >= 201907L
#define REXDIFF_CONSTINIT constinit
#else
#define REXDIFF_CONSTINIT
#endif

#define REXDIFF_VERSION 2

namespace rexdiff {

/** One recorded call. 32 bytes, little-endian on every supported host. */
struct Event {
  uint32_t slot;  /**< Slot id, resolved to a name through counts.tsv. */
  uint32_t lr;    /**< Guest return address at entry (the call site). */
  uint64_t r3;    /**< First three guest arguments. */
  uint64_t r4;
  uint64_t r5;
};
static_assert(sizeof(Event) == 32, "rexdiff::Event must stay 32 bytes");

class Slot;

namespace detail {

enum class SeqMode { kOff, kHead, kTail };

struct ThreadLog {
  uint32_t tidx = 0;
  // Head mode: pending events not yet written. Tail mode: ring buffer.
  std::vector<Event> buf;
  size_t pos = 0;       // head: pending count; tail: next write index
  uint64_t total = 0;   // tail: events ever recorded on this thread
  uint64_t dropped = 0; // head: events past REXDIFF_SEQ_MAX
};

struct State {
  std::mutex mu;
  bool initialized = false;
  bool enabled = true;
  SeqMode seq = SeqMode::kOff;
  uint64_t seq_max = 5000000;
  size_t tail_len = 65536;
  size_t flush_every = 256;
  unsigned dump_interval_ms = 2000;
  bool fault_handler = false;
  bool abort_handler = true;
  std::string out_dir = "rexdiff_out";
  std::vector<Slot*> slots;
  std::vector<ThreadLog*> logs;
  FILE* seq_file = nullptr;
  std::atomic<uint64_t> seq_count{0};
  std::atomic<bool> seq_full{false};
  std::atomic<uint32_t> next_thread{0};
  std::atomic<bool> crashed{false};
  int crash_signal = 0;
};

// Leaked on purpose: guest threads may still run while static destructors do.
inline State& state() {
  static State* s = new State;
  return *s;
}

inline uint32_t ThreadIndex() {
  thread_local uint32_t idx = UINT32_MAX;
  if (idx == UINT32_MAX)
    idx = state().next_thread.fetch_add(1, std::memory_order_relaxed);
  return idx;
}

inline uint64_t EnvU64(const char* name, uint64_t fallback) {
  const char* v = std::getenv(name);
  if (!v || !*v)
    return fallback;
  char* end = nullptr;
  unsigned long long parsed = std::strtoull(v, &end, 10);
  return (end && *end == '\0') ? parsed : fallback;
}

inline std::string OutPath(const char* file) {
  return state().out_dir + "/" + file;
}

/** Strips "__imp__" and parses "sub_XXXXXXXX" into a guest address, else 0. */
inline uint32_t ParseAddress(const char* name) {
  if (std::strncmp(name, "__imp__", 7) == 0)
    name += 7;
  if (std::strncmp(name, "sub_", 4) != 0)
    return 0;
  uint32_t value = 0;
  int digits = 0;
  for (const char* p = name + 4; *p; ++p, ++digits) {
    char c = *p;
    uint32_t d;
    if (c >= '0' && c <= '9') d = uint32_t(c - '0');
    else if (c >= 'A' && c <= 'F') d = uint32_t(c - 'A' + 10);
    else if (c >= 'a' && c <= 'f') d = uint32_t(c - 'a' + 10);
    else return 0;
    value = (value << 4) | d;
  }
  return digits == 8 ? value : 0;
}

inline const char* DisplayName(const char* name) {
  return std::strncmp(name, "__imp__", 7) == 0 ? name + 7 : name;
}

inline void WriteBlock(FILE* f, uint32_t tidx, const Event* ev, size_t n) {
  if (!f || n == 0)
    return;
  uint32_t header[2] = {tidx, uint32_t(n)};
  std::fwrite(header, sizeof(header), 1, f);
  std::fwrite(ev, sizeof(Event), n, f);
}

inline void WriteSeqHeader(FILE* f, uint32_t mode) {
  // magic "RXDS", version, mode (1 head, 2 tail), reserved
  const uint32_t header[4] = {0x53445852u, REXDIFF_VERSION, mode, 0};
  std::fwrite(header, sizeof(header), 1, f);
}

// Head mode: append the pending events of one thread. Caller holds mu.
// The event cap is enforced per block, so the hot path needs no shared atomic.
inline void FlushHeadLocked(ThreadLog& log) {
  State& st = state();
  if (log.pos == 0)
    return;
  size_t n = log.pos;
  const uint64_t written = st.seq_count.load(std::memory_order_relaxed);
  if (written + n >= st.seq_max) {
    n = written >= st.seq_max ? 0 : size_t(st.seq_max - written);
    st.seq_full.store(true, std::memory_order_relaxed);
  }
  WriteBlock(st.seq_file, log.tidx, log.buf.data(), n);
  st.seq_count.store(written + n, std::memory_order_relaxed);
  log.dropped += log.pos - n;
  log.pos = 0;
}

void DumpLocked();  // defined below Slot

inline void ThreadExit(ThreadLog* log) {
  State& st = state();
  std::lock_guard<std::mutex> lock(st.mu);
  if (st.seq == SeqMode::kHead) {
    FlushHeadLocked(*log);
    if (st.seq_file)
      std::fflush(st.seq_file);
  }
  // Tail logs stay registered so the final dump still includes exited threads.
}

struct LogOwner {
  ThreadLog* log = nullptr;
  ~LogOwner() {
    if (log)
      ThreadExit(log);
  }
};

inline ThreadLog*& TlsLog() {
  thread_local ThreadLog* log = nullptr;
  return log;
}

inline ThreadLog* CurrentLog() {
  ThreadLog*& log = TlsLog();
  if (log)
    return log;
  State& st = state();
  auto* created = new ThreadLog;
  created->tidx = ThreadIndex();
  created->buf.resize(st.seq == SeqMode::kTail ? st.tail_len : st.flush_every);
  {
    std::lock_guard<std::mutex> lock(st.mu);
    st.logs.push_back(created);
  }
  thread_local LogOwner owner;
  owner.log = created;
  log = created;
  return log;
}

inline void Record(uint32_t slot, uint32_t lr, uint64_t r3, uint64_t r4, uint64_t r5) {
  State& st = state();
  ThreadLog* log = CurrentLog();
  if (st.seq == SeqMode::kHead) {
    if (st.seq_full.load(std::memory_order_relaxed)) {
      ++log->dropped;
      return;
    }
    log->buf[log->pos++] = Event{slot, lr, r3, r4, r5};
    if (log->pos == log->buf.size()) {
      std::lock_guard<std::mutex> lock(st.mu);
      FlushHeadLocked(*log);
    }
  } else {
    log->buf[log->pos] = Event{slot, lr, r3, r4, r5};
    log->pos = (log->pos + 1 == log->buf.size()) ? 0 : log->pos + 1;
    ++log->total;
  }
}

void Init();  // defined below Slot
void OnRegisteredLocked(const Slot* slot);  // defined below Slot

}  // namespace detail

/**
 * Per-function trace slot. Constant-initialized so a function-local
 * `static constinit Slot` costs no guard check; registration is lazy.
 */
class Slot {
 public:
  constexpr explicit Slot(const char* name) : name_(name) {}

  inline void Hit(uint32_t lr, uint64_t r3, uint64_t r4, uint64_t r5) {
    if (!registered_.load(std::memory_order_acquire))
      Register();
    if (disabled_)
      return;
    const uint64_t n = calls_.fetch_add(1, std::memory_order_relaxed);
    callers_[n & 3].store(lr, std::memory_order_relaxed);
    const uint64_t bit = uint64_t(1) << (detail::ThreadIndex() & 63);
    if ((thread_mask_.load(std::memory_order_relaxed) & bit) == 0)
      thread_mask_.fetch_or(bit, std::memory_order_relaxed);
    if (detail::state().seq != detail::SeqMode::kOff)
      detail::Record(id_, lr, r3, r4, r5);
  }

  const char* name() const { return name_; }
  uint32_t id() const { return id_; }
  uint32_t address() const { return address_; }
  uint64_t calls() const { return calls_.load(std::memory_order_relaxed); }
  uint64_t thread_mask() const { return thread_mask_.load(std::memory_order_relaxed); }
  uint32_t caller(int i) const { return callers_[i & 3].load(std::memory_order_relaxed); }

 private:
  void Register() {
    detail::State& st = detail::state();
    std::lock_guard<std::mutex> lock(st.mu);
    if (registered_.load(std::memory_order_relaxed))
      return;
    if (!st.initialized) {
      // Init takes the lock itself only for the parts that need it.
      st.mu.unlock();
      detail::Init();
      st.mu.lock();
      if (registered_.load(std::memory_order_relaxed))
        return;
    }
    disabled_ = !st.enabled;
    id_ = uint32_t(st.slots.size());
    address_ = detail::ParseAddress(name_);
    st.slots.push_back(this);
    detail::OnRegisteredLocked(this);
    registered_.store(true, std::memory_order_release);
  }

  const char* name_;
  std::atomic<bool> registered_{false};
  bool disabled_ = false;
  uint32_t id_ = 0;
  uint32_t address_ = 0;
  std::atomic<uint64_t> calls_{0};
  std::atomic<uint64_t> thread_mask_{0};
  std::atomic<uint32_t> callers_[4] = {};
};

namespace detail {

constexpr uint32_t kNameBlock = 0xFFFFFFFFu;

// A name record makes a sequence file readable on its own, even when the run
// died before counts.tsv was written: {u32 slot, u32 address, name, NUL, pad to 4}.
inline void WriteNameBlock(FILE* f, const Slot* slot) {
  if (!f)
    return;
  const char* name = DisplayName(slot->name());
  const size_t len = std::strlen(name) + 1;
  const size_t payload = 8 + ((len + 3) & ~size_t(3));
  const uint32_t header[4] = {kNameBlock, uint32_t(payload), slot->id(), slot->address()};
  std::fwrite(header, sizeof(header), 1, f);
  std::fwrite(name, 1, len, f);
  static const char zeros[4] = {};
  std::fwrite(zeros, 1, payload - 8 - len, f);
}

inline void OnRegisteredLocked(const Slot* slot) {
  State& st = state();
  if (st.seq == SeqMode::kHead && st.seq_file)
    WriteNameBlock(st.seq_file, slot);
}

inline void WriteCountsLocked() {
  State& st = state();
  const std::string tmp = OutPath("counts.tsv.tmp");
  FILE* f = std::fopen(tmp.c_str(), "wb");
  if (!f)
    return;
  std::fprintf(f, "# rexdiff counts v%d\n", REXDIFF_VERSION);
  std::fprintf(f, "# id\taddress\tname\tcalls\tthread_mask\tcallers\n");
  for (const Slot* s : st.slots) {
    std::fprintf(f, "%u\t%08X\t%s\t%llu\t%llX\t%08X,%08X,%08X,%08X\n", s->id(), s->address(),
                 DisplayName(s->name()), static_cast<unsigned long long>(s->calls()),
                 static_cast<unsigned long long>(s->thread_mask()), s->caller(0), s->caller(1),
                 s->caller(2), s->caller(3));
  }
  std::fclose(f);
  std::error_code ec;
  std::filesystem::rename(tmp, OutPath("counts.tsv"), ec);
}

inline void WriteTailLocked() {
  State& st = state();
  const std::string tmp = OutPath("tail.rxs.tmp");
  FILE* f = std::fopen(tmp.c_str(), "wb");
  if (!f)
    return;
  WriteSeqHeader(f, 2);
  for (const Slot* slot : st.slots)
    WriteNameBlock(f, slot);
  for (ThreadLog* log : st.logs) {
    const size_t cap = log->buf.size();
    if (log->total < cap) {
      WriteBlock(f, log->tidx, log->buf.data(), log->pos);
    } else {
      // Oldest first: [pos, cap) then [0, pos).
      WriteBlock(f, log->tidx, log->buf.data() + log->pos, cap - log->pos);
      WriteBlock(f, log->tidx, log->buf.data(), log->pos);
    }
  }
  std::fclose(f);
  std::error_code ec;
  std::filesystem::rename(tmp, OutPath("tail.rxs"), ec);
}

inline void WriteMetaLocked() {
  State& st = state();
  FILE* f = std::fopen(OutPath("meta.txt").c_str(), "wb");
  if (!f)
    return;
  const char* mode = st.seq == SeqMode::kHead ? "head" : st.seq == SeqMode::kTail ? "tail" : "off";
  uint64_t events = st.seq_count.load(), dropped = 0;
  if (st.seq == SeqMode::kTail) {
    events = 0;
    for (const ThreadLog* log : st.logs)
      events += log->total;
  }
  for (const ThreadLog* log : st.logs)
    dropped += log->dropped;
  std::fprintf(f, "version=%d\nseq=%s\nfunctions=%zu\nthreads=%u\nevents=%llu\ndropped=%llu\n",
               REXDIFF_VERSION, mode, st.slots.size(), st.next_thread.load(),
               static_cast<unsigned long long>(events), static_cast<unsigned long long>(dropped));
  if (st.crashed.load())
    std::fprintf(f, "crash_signal=%d\n", st.crash_signal);
  std::fclose(f);
}

inline void DumpLocked() {
  State& st = state();
  if (!st.enabled)
    return;
  WriteCountsLocked();
  if (st.seq == SeqMode::kTail)
    WriteTailLocked();
  if (st.seq == SeqMode::kHead && st.seq_file)
    std::fflush(st.seq_file);
  WriteMetaLocked();
}

#if !defined(_WIN32)
inline struct sigaction g_prev_actions[32];
inline void FaultHandler(int sig, siginfo_t*, void*) {
  State& st = state();
  if (!st.crashed.exchange(true)) {
    st.crash_signal = sig;
    // Best effort: the guest thread may hold mu, so never block on it here.
    bool locked = st.mu.try_lock();
    if (st.seq == SeqMode::kHead) {
      for (ThreadLog* log : st.logs)
        FlushHeadLocked(*log);
    }
    DumpLocked();
    if (locked)
      st.mu.unlock();
  }
  // Give the fault back: restore the previous disposition and return, so the
  // faulting instruction re-runs under whoever owned the signal before us.
  sigaction(sig, &g_prev_actions[sig], nullptr);
  if (sig == SIGABRT)
    raise(sig);
}

inline void InstallFaultHandlers(bool faults, bool abort_signal) {
  const int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT};
  for (int sig : sigs) {
    if (sig == SIGABRT ? !abort_signal : !faults)
      continue;
    struct sigaction sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = FaultHandler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(sig, &sa, &g_prev_actions[sig]);
  }
}
#else
inline void (*g_prev_abort)(int) = nullptr;
inline void AbortHandler(int sig) {
  State& st = state();
  if (!st.crashed.exchange(true)) {
    st.crash_signal = sig;
    bool locked = st.mu.try_lock();
    if (st.seq == SeqMode::kHead) {
      for (ThreadLog* log : st.logs)
        FlushHeadLocked(*log);
    }
    DumpLocked();
    if (locked)
      st.mu.unlock();
  }
  std::signal(sig, g_prev_abort ? g_prev_abort : SIG_DFL);
  std::raise(sig);
}
inline void InstallFaultHandlers(bool, bool abort_signal) {
  if (abort_signal)
    g_prev_abort = std::signal(SIGABRT, AbortHandler);
}
#endif

inline void AtExit() {
  State& st = state();
  std::lock_guard<std::mutex> lock(st.mu);
  if (st.seq == SeqMode::kHead) {
    for (ThreadLog* log : st.logs)
      FlushHeadLocked(*log);
  }
  DumpLocked();
}

inline void Init() {
  State& st = state();
  std::lock_guard<std::mutex> lock(st.mu);
  if (st.initialized)
    return;
  st.initialized = true;
  if (EnvU64("REXDIFF_DISABLE", 0) != 0) {
    st.enabled = false;
    return;
  }
  if (const char* out = std::getenv("REXDIFF_OUT"); out && *out)
    st.out_dir = out;
  if (const char* mode = std::getenv("REXDIFF_SEQ"); mode && *mode) {
    if (!std::strcmp(mode, "head") || !std::strcmp(mode, "1"))
      st.seq = SeqMode::kHead;
    else if (!std::strcmp(mode, "tail"))
      st.seq = SeqMode::kTail;
  }
  st.seq_max = EnvU64("REXDIFF_SEQ_MAX", st.seq_max);
  st.tail_len = std::max<size_t>(16, size_t(EnvU64("REXDIFF_TAIL", st.tail_len)));
  st.flush_every = std::max<size_t>(1, size_t(EnvU64("REXDIFF_FLUSH_EVERY", st.flush_every)));
  st.dump_interval_ms = unsigned(EnvU64("REXDIFF_DUMP_INTERVAL", st.dump_interval_ms));
  st.fault_handler = EnvU64("REXDIFF_FAULT_HANDLER", 0) != 0;
  // abort() only ever ends a process, so catching it is safe by default.
  st.abort_handler = EnvU64("REXDIFF_ABORT_HANDLER", 1) != 0;

  std::error_code ec;
  std::filesystem::create_directories(st.out_dir, ec);
  if (st.seq == SeqMode::kHead) {
    st.seq_file = std::fopen(OutPath("seq.rxs").c_str(), "wb");
    if (st.seq_file)
      WriteSeqHeader(st.seq_file, 1);
    else
      st.seq = SeqMode::kOff;
  } else {
    std::filesystem::remove(OutPath("seq.rxs"), ec);
  }
  if (st.seq != SeqMode::kTail)
    std::filesystem::remove(OutPath("tail.rxs"), ec);

  std::atexit(AtExit);
  if (st.fault_handler || st.abort_handler)
    InstallFaultHandlers(st.fault_handler, st.abort_handler);
  if (st.dump_interval_ms != 0) {
    // A title often leaves through a path that skips atexit, so dump on a timer too.
    std::thread([] {
      State& s = state();
      for (;;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(s.dump_interval_ms));
        std::lock_guard<std::mutex> guard(s.mu);
        DumpLocked();
      }
    }).detach();
  }
}

}  // namespace detail

/** Writes counts (and the tail rings) now. Safe to call from any host thread. */
inline void Dump() {
  detail::State& st = detail::state();
  std::lock_guard<std::mutex> lock(st.mu);
  if (st.seq == detail::SeqMode::kHead) {
    // Only buffers of exited threads and this thread are safe to drain here;
    // other threads' pending events land at their next flush.
    if (detail::ThreadLog* log = detail::TlsLog())
      detail::FlushHeadLocked(*log);
  }
  detail::DumpLocked();
}

}  // namespace rexdiff

/**
 * Records one call. `ctx` is the guest register file of the calling thread.
 * Override REXDIFF_CTX_LR / REXDIFF_CTX_ARG if your context type differs.
 */
#ifndef REXDIFF_CTX_LR
#define REXDIFF_CTX_LR(ctx) static_cast<uint32_t>((ctx).lr)
#endif
#ifndef REXDIFF_CTX_ARG
#define REXDIFF_CTX_ARG(ctx, reg) static_cast<uint64_t>((ctx).reg.u64)
#endif

#define REXDIFF_HIT(ctx)                                                                     \
  do {                                                                                       \
    static REXDIFF_CONSTINIT ::rexdiff::Slot rexdiff_slot_(__func__);                        \
    rexdiff_slot_.Hit(REXDIFF_CTX_LR(ctx), REXDIFF_CTX_ARG(ctx, r3), REXDIFF_CTX_ARG(ctx, r4), \
                      REXDIFF_CTX_ARG(ctx, r5));                                             \
  } while (0)

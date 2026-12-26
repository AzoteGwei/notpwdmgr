// SPDX-License-Identifier: BSD-3-Clause
#include "pipe.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <ctime>
#include <fcntl.h>
#include <optional>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace npw {
namespace {

using Clock = std::chrono::steady_clock;

constexpr int kFirstExtra = 3;                // after stdin, stdout and stderr
constexpr int kAboveChildFds = 64;            // the pipe ends wait up here until they are put in place
constexpr int kPipeBytes = 1 << 20;           // the most an ordinary user may ask for
constexpr std::size_t kReadBytes = 256u << 10;
constexpr std::chrono::milliseconds kLook{50};     // how soon a cancel is noticed
constexpr std::chrono::milliseconds kLookForExit{2};

[[noreturn]] void fail(int error, const char *what) { throw std::system_error(error, std::generic_category(), what); }

class Fd {
public:
    explicit Fd(int fd = -1) noexcept : fd_(fd) {}
    ~Fd() { reset(); }
    Fd(Fd &&o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    Fd &operator=(Fd &&o) noexcept { if (this != &o) { reset(); fd_ = std::exchange(o.fd_, -1); } return *this; }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    int get() const noexcept { return fd_; }
    bool open() const noexcept { return fd_ >= 0; }
    void reset() noexcept { if (fd_ >= 0) close(std::exchange(fd_, -1)); }

private:
    int fd_;
};

struct Pipe {
    Fd ours, theirs;
};

Pipe make_pipe(bool we_write) {
    int ends[2];
    if (pipe2(ends, O_CLOEXEC) != 0) fail(errno, "pipe2");
    Fd reads(ends[0]);
    Fd writes(ends[1]);
    fcntl(ends[0], F_SETPIPE_SZ, kPipeBytes);     // only for speed; may be refused
    Pipe p{std::move(we_write ? writes : reads), Fd()};
    const Fd &other = we_write ? reads : writes;
    // Out of the range of the child's numbers, so that putting one end in place
    // cannot overwrite another.
    p.theirs = Fd(fcntl(other.get(), F_DUPFD_CLOEXEC, kAboveChildFds));
    if (!p.theirs.open()) fail(errno, "F_DUPFD_CLOEXEC");
    if (fcntl(p.ours.get(), F_SETFL, O_NONBLOCK) != 0) fail(errno, "O_NONBLOCK");
    return p;
}

// Writing to a program that has stopped reading must give an error, not end
// this process. The disposition of SIGPIPE belongs to the whole process, so
// only this thread's mask is changed.
class NoSigpipe {
public:
    NoSigpipe() noexcept {
        sigset_t pending;
        sigpending(&pending);
        was_pending_ = sigismember(&pending, SIGPIPE) == 1;
        sigemptyset(&pipe_);
        sigaddset(&pipe_, SIGPIPE);
        pthread_sigmask(SIG_BLOCK, &pipe_, &before_);
    }
    ~NoSigpipe() {
        const timespec now{};
        if (!was_pending_) while (sigtimedwait(&pipe_, nullptr, &now) < 0 && errno == EINTR) {}
        pthread_sigmask(SIG_SETMASK, &before_, nullptr);
    }
    NoSigpipe(const NoSigpipe &) = delete;
    NoSigpipe &operator=(const NoSigpipe &) = delete;
    NoSigpipe(NoSigpipe &&) = delete;
    NoSigpipe &operator=(NoSigpipe &&) = delete;

private:
    sigset_t pipe_{}, before_{};
    bool was_pending_ = false;
};

class SpawnActions {
public:
    SpawnActions() { check(posix_spawn_file_actions_init(&a_)); }
    ~SpawnActions() { posix_spawn_file_actions_destroy(&a_); }
    SpawnActions(const SpawnActions &) = delete;
    SpawnActions &operator=(const SpawnActions &) = delete;
    SpawnActions(SpawnActions &&) = delete;
    SpawnActions &operator=(SpawnActions &&) = delete;
    void place(const Fd &from, int to) { check(posix_spawn_file_actions_adddup2(&a_, from.get(), to)); }
    void close_from(int fd) { check(posix_spawn_file_actions_addclosefrom_np(&a_, fd)); }
    void go_to(const char *dir) { check(posix_spawn_file_actions_addchdir_np(&a_, dir)); }
    const posix_spawn_file_actions_t *get() const noexcept { return &a_; }

private:
    static void check(int error) { if (error) fail(error, "posix_spawn_file_actions"); }
    posix_spawn_file_actions_t a_{};
};

class SpawnAttributes {
public:
    SpawnAttributes() {
        check(posix_spawnattr_init(&a_));
        sigset_t none, all;
        sigemptyset(&none);
        sigfillset(&all);
        check(posix_spawnattr_setsigmask(&a_, &none));
        check(posix_spawnattr_setsigdefault(&a_, &all));
        // A session of its own has no terminal, so nothing can wait for a
        // passphrase that nobody is there to type.
        check(posix_spawnattr_setflags(&a_, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSID));
    }
    ~SpawnAttributes() { posix_spawnattr_destroy(&a_); }
    SpawnAttributes(const SpawnAttributes &) = delete;
    SpawnAttributes &operator=(const SpawnAttributes &) = delete;
    SpawnAttributes(SpawnAttributes &&) = delete;
    SpawnAttributes &operator=(SpawnAttributes &&) = delete;
    const posix_spawnattr_t *get() const noexcept { return &a_; }

private:
    static void check(int error) { if (error) fail(error, "posix_spawnattr"); }
    posix_spawnattr_t a_{};
};

// Never leaves the program running, nor a zombie, also when memory runs out.
class Child {
public:
    explicit Child(pid_t pid) noexcept : pid_(pid) {}
    ~Child() { if (pid_ > 0) kill_and_wait(); }
    Child(const Child &) = delete;
    Child &operator=(const Child &) = delete;
    Child(Child &&) = delete;
    Child &operator=(Child &&) = delete;

    std::optional<int> ended() {
        int status = 0;
        const pid_t got = waitpid(pid_, &status, WNOHANG);
        if (got == 0 || (got < 0 && errno == EINTR)) return std::nullopt;
        pid_ = -1;
        if (got < 0) fail(errno, "waitpid");     // someone else collected it: its result is unknown
        return status;
    }
    void kill_and_wait() noexcept {
        kill(pid_, SIGKILL);
        while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
        pid_ = -1;
    }

private:
    pid_t pid_;
};

pid_t start(const std::string &program, const std::vector<std::string> &args, const std::vector<Pipe> &in, const Pipe &out,
            const Pipe &err) {
    SpawnActions files;
    for (std::size_t i = 0; i < in.size(); ++i) files.place(in[i].theirs, i == 0 ? STDIN_FILENO : kFirstExtra + static_cast<int>(i) - 1);
    files.place(out.theirs, STDOUT_FILENO);
    files.place(err.theirs, STDERR_FILENO);
    files.close_from(kFirstExtra + static_cast<int>(in.size()) - 1);
    files.go_to("/");
    const SpawnAttributes attributes;

    std::vector<std::string> words{program};
    words.insert(words.end(), args.begin(), args.end());
    std::vector<char *> argv;
    argv.reserve(words.size() + 1);
    for (std::string &w : words) argv.push_back(w.data());
    argv.push_back(nullptr);
    char *no_environment[] = {nullptr};
    pid_t pid = -1;
    // Unlike fork, this does not copy the page tables of a process that may
    // hold a gigabyte of secrets.
    if (const int e = posix_spawn(&pid, program.c_str(), files.get(), attributes.get(), argv.data(), no_environment)) fail(e, "posix_spawn");
    return pid;
}

bool try_again(int error) { return error == EAGAIN || error == EINTR; }

struct Source {
    Fd fd;
    std::string_view left;

    void write_some() {
        const ssize_t n = ::write(fd.get(), left.data(), left.size());
        if (n > 0) left.remove_prefix(static_cast<std::size_t>(n));
        // EPIPE: the program has read all it wants, or has ended. Its status
        // tells which.
        else if (n < 0 && !try_again(errno)) left = {};
        if (left.empty()) fd.reset();
    }
};

} // namespace

std::string input_path(std::size_t i) { return "/dev/fd/" + std::to_string(i == 0 ? STDIN_FILENO : kFirstExtra + static_cast<int>(i) - 1); }

RunResult run(const std::string &program, const std::vector<std::string> &args, const std::vector<std::string_view> &inputs,
              const RunLimits &limits, const std::stop_token &stop) {
    if (!program.starts_with('/')) fail(EINVAL, "the program needs an absolute path");
    const auto deadline = Clock::now() + limits.time;
    const NoSigpipe quiet;

    std::vector<Pipe> in;
    for (std::size_t i = 0; i < std::max<std::size_t>(1, inputs.size()); ++i) in.push_back(make_pipe(true));
    if (in.size() > static_cast<std::size_t>(kAboveChildFds - kFirstExtra)) fail(E2BIG, "too many inputs");
    Pipe out = make_pipe(false);
    Pipe err = make_pipe(false);
    Child child(start(program, args, in, out, err));
    // Our copies of the program's ends would keep the pipes from ever closing.
    out.theirs.reset();
    err.theirs.reset();
    std::vector<Source> sources;
    for (std::size_t i = 0; i < in.size(); ++i) {
        in[i].theirs.reset();
        if (i < inputs.size() && !inputs[i].empty()) sources.push_back({std::move(in[i].ours), inputs[i]});
        else in[i].ours.reset();
    }

    RunResult r;
    Secret buffer(kReadBytes);
    const auto stopped = [&](RunEnd why) { child.kill_and_wait(); r.end = why; return std::move(r); };
    const auto read_some = [&](Fd &fd) -> std::string_view {
        const ssize_t n = ::read(fd.get(), buffer.data(), buffer.size());
        if (n > 0) return buffer.view().substr(0, static_cast<std::size_t>(n));
        if (n == 0 || !try_again(errno)) fd.reset();
        return {};
    };

    std::vector<pollfd> wait;
    while (out.ours.open() || err.ours.open()) {
        if (stop.stop_requested()) return stopped(RunEnd::Cancelled);
        if (limits.time.count() > 0 && Clock::now() >= deadline) return stopped(RunEnd::TimedOut);
        wait.assign({{out.ours.get(), POLLIN, 0}, {err.ours.get(), POLLIN, 0}});     // poll skips a negative number
        for (const Source &s : sources) wait.push_back({s.fd.get(), POLLOUT, 0});
        if (poll(wait.data(), wait.size(), static_cast<int>(kLook.count())) < 0) {
            if (errno == EINTR) continue;
            fail(errno, "poll");
        }
        if (wait[0].revents) {
            const std::string_view got = read_some(out.ours);
            if (got.size() > limits.out - r.out.size()) return stopped(RunEnd::TooMuchOutput);
            // Not before there is output: wiping would touch all of it even when
            // the program refuses at once.
            if (r.out.empty() && !got.empty()) r.out.reserve(std::min(limits.expected_out, limits.out));
            r.out.append(got);
        }
        if (wait[1].revents) {
            const std::string_view got = read_some(err.ours);
            r.err.append(got.substr(0, limits.err - r.err.size()));
        }
        for (std::size_t i = 0; i < sources.size(); ++i) if (wait[i + 2].revents) sources[i].write_some();
    }
    sources.clear();

    for (;;) {
        if (const std::optional<int> status = child.ended()) {
            r.end = WIFSIGNALED(*status) ? RunEnd::Signalled : RunEnd::Exited;
            r.status = WIFSIGNALED(*status) ? WTERMSIG(*status) : WEXITSTATUS(*status);
            return r;
        }
        if (stop.stop_requested()) return stopped(RunEnd::Cancelled);
        if (limits.time.count() > 0 && Clock::now() >= deadline) return stopped(RunEnd::TimedOut);
        poll(nullptr, 0, static_cast<int>(kLookForExit.count()));
    }
}

} // namespace npw

// SPDX-License-Identifier: BSD-3-Clause
// Work that would freeze the window, such as running sq, in a thread of its own.
#pragma once
#include "wiped_memory.hpp"

#include <exception>
#include <functional>
#include <memory>
#include <stop_token>
#include <thread>
#include <type_traits>
#include <utility>
#include <wx/app.h>

namespace npw {

// Belongs to the window that wants the result, as its last member: when that
// window goes, the work is stopped first, and no result can arrive any more. To
// be used from the thread of the windows only; one job at a time.
class Background {
public:
    // Runs something in the window's thread, later, unless the job was stopped
    // by then. What it carries must be copyable: a Secret needs a shared_ptr.
    using Post = std::function<void(std::function<void()>)>;

    Background() = default;
    ~Background() { stop(); }
    Background(const Background &) = delete;
    Background &operator=(const Background &) = delete;
    Background(Background &&) = delete;
    Background &operator=(Background &&) = delete;

    // The job must catch its own exceptions; run() does that.
    template <class Job> void start(Job job) {
        stop();
        wanted_ = std::make_shared<bool>(true);
        thread_ = std::jthread([wanted = wanted_, job = std::move(job)](const std::stop_token &stop) mutable {
            const TraceWipe after;           // the C library keeps the stack for the next thread
            job(stop, Post([wanted](std::function<void()> f) {
                // `wanted` is only read and written in the window's thread.
                wxAppConsole::GetInstance()->CallAfter([wanted, f = std::move(f)] { if (*wanted) f(); });
            }));
        });
    }

    // work(stop_token) gives the value that done() takes, or throws what
    // failed() gets. Both of them run in the window's thread.
    template <class Work, class Done> void run(Work work, Done done, std::function<void(const std::exception &)> failed) {
        start([work = std::move(work), done = std::move(done), failed = std::move(failed)](const std::stop_token &stop, const Post &post) mutable {
            using Result = std::invoke_result_t<Work &, const std::stop_token &>;
            try {
                auto result = std::make_shared<Result>(work(stop));
                post([result, done] { done(std::move(*result)); });
            } catch (const std::exception &) {
                post([failed, e = std::current_exception()] {
                    try { std::rethrow_exception(e); }
                    catch (const std::exception &known) { failed(known); }
                });
            }
        });
    }

    // Asks the job to stop, and does not wait: what it still says arrives, so
    // that the window can tell whether something was done before the end.
    void cancel() { thread_.request_stop(); }

    // Waits until the thread has ended: the programs it runs are killed at once.
    void stop() {
        if (wanted_) *wanted_ = false;
        wanted_.reset();
        thread_ = {};                        // asks it to stop, and joins
    }

private:
    std::shared_ptr<bool> wanted_;
    std::jthread thread_;
};

} // namespace npw

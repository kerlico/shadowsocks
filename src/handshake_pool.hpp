#pragma once

#include "kerlico/core/socket_tune.hpp"

#include <condition_variable>
#include <cstddef>
#include <functional>
#include <mutex>
#include <utility>
#include <vector>

namespace kerlico::ss_detail {

// A warm worker takes the most recently queued task. Overflow threads can
// outlive dispatch(), so shutdown waits for both pools and any starts in flight.
struct HandshakeWorkerPool {
    static constexpr size_t kMaxWarmWorkers = 24;

    void (*before_spawn_for_test)(){nullptr};

    HandshakeWorkerPool() { threads.reserve(kMaxWarmWorkers); }
    ~HandshakeWorkerPool() { shutdown(); }

    HandshakeWorkerPool(const HandshakeWorkerPool&) = delete;
    HandshakeWorkerPool& operator=(const HandshakeWorkerPool&) = delete;

    // Acceptance transfers descriptor ownership to the task. If dispatch()
    // returns false or throws, the caller still owns the descriptor.
    bool dispatch(std::function<void()> fn) {
        bool spawn_warm = false;
        {
            std::lock_guard<std::mutex> lock(mu);
            if (stopping) return false;
            if (idle_workers > queue.size()) {
                queue.push_back(std::move(fn));
                cv.notify_all();
                return true;
            }
            if (live_workers < kMaxWarmWorkers) {
                if (threads.size() + spawning_workers >= threads.capacity()) {
                    threads.reserve(threads.size() + spawning_workers + 1);
                }
                ++live_workers;
                ++spawning_workers;
                spawn_warm = true;
            } else {
                ++detached_workers;
            }
        }

        return spawn_warm ? start_warm(std::move(fn)) : start_overflow(std::move(fn));
    }

    void shutdown() {
        std::vector<CompactThread> to_join;
        {
            std::unique_lock<std::mutex> lock(mu);
            if (stopping) {
                cv.wait(lock, [&] { return joined; });
                return;
            }
            // The first caller owns all joins. Other callers wait until
            // overflow tasks have released their captures as well.
            stopping = true;
            cv.notify_all();
            cv.wait(lock, [&] { return spawning_workers == 0; });
            to_join.swap(threads);
        }
        for (auto& thread : to_join) {
            if (thread.joinable()) thread.join();
        }
        std::unique_lock<std::mutex> lock(mu);
        cv.wait(lock, [&] { return detached_workers == 0; });
        joined = true;
        cv.notify_all();
    }

private:
    std::mutex mu;
    std::condition_variable cv;
    bool stopping{false};
    size_t idle_workers{0};
    size_t live_workers{0};
    size_t spawning_workers{0};
    size_t detached_workers{0};
    bool joined{false};
    std::vector<std::function<void()>> queue;
    std::vector<CompactThread> threads;

    bool start_warm(std::function<void()> fn) {
        CompactThread thread;
        try {
            if (before_spawn_for_test) before_spawn_for_test();
            thread = CompactThread([this] { loop(); });
        } catch (...) {
            std::lock_guard<std::mutex> lock(mu);
            --spawning_workers;
            --live_workers;
            cv.notify_all();
            // Concurrent reservations can all fail. Only a published worker
            // guarantees that an accepted fallback task will run.
            if (stopping || threads.empty()) throw;
            queue.push_back(std::move(fn));
            return true;
        }

        std::lock_guard<std::mutex> lock(mu);
        --spawning_workers;
        threads.push_back(std::move(thread));
        cv.notify_all();
        if (stopping) return false;
        queue.push_back(std::move(fn));
        return true;
    }

    void finish_overflow() {
        std::lock_guard<std::mutex> lock(mu);
        if (--detached_workers == 0 && stopping) cv.notify_all();
    }

    bool start_overflow(std::function<void()> fn) {
        try {
            if (before_spawn_for_test) before_spawn_for_test();
            spawn_detached_worker([this, fn = std::move(fn)]() mutable {
                run_task(fn);
                fn = nullptr;
                finish_overflow();
            });
            return true;
        } catch (...) {
            finish_overflow();
            throw;
        }
    }

    static void run_task(std::function<void()>& task) noexcept {
        try {
            if (task) task();
        } catch (...) {
            // Task-local guards release registrations on failure.
        }
    }

    void loop() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(mu);
                ++idle_workers;
                cv.wait(lock, [&] { return stopping || !queue.empty(); });
                --idle_workers;
                if (queue.empty()) {
                    --live_workers;
                    cv.notify_all();
                    return;
                }
                task = std::move(queue.back());
                queue.pop_back();
            }
            run_task(task);
        }
    }
};

}  // namespace kerlico::ss_detail

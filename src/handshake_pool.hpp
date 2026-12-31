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

    std::mutex mu;
    std::condition_variable cv;
    bool stopping{false};
    size_t idle_workers{0};
    size_t live_workers{0};
    size_t spawning_workers{0};
    size_t detached_workers{0};
    size_t joining_calls{0};
    std::vector<std::function<void()>> queue;
    std::vector<CompactThread> threads;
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

        if (spawn_warm) {
            CompactThread t;
            try {
                if (before_spawn_for_test) before_spawn_for_test();
                t = CompactThread([this] { loop(); });
            } catch (...) {
                std::lock_guard<std::mutex> lock(mu);
                --spawning_workers;
                --live_workers;
                if (!stopping && live_workers > 0) {
                    queue.push_back(std::move(fn));
                    cv.notify_all();
                    return true;
                }
                cv.notify_all();
                throw;
            }

            std::lock_guard<std::mutex> lock(mu);
            --spawning_workers;
            threads.push_back(std::move(t));
            if (stopping) {
                cv.notify_all();
                return false;
            }
            queue.push_back(std::move(fn));
            cv.notify_all();
            return true;
        }

        try {
            if (before_spawn_for_test) before_spawn_for_test();
            auto detached_fn = [this, fn = std::move(fn)]() mutable {
                struct DetachedGuard {
                    HandshakeWorkerPool* pool;
                    ~DetachedGuard() {
                        std::lock_guard<std::mutex> lock(pool->mu);
                        --pool->detached_workers;
                        if (pool->stopping && pool->detached_workers == 0) {
                            pool->cv.notify_all();
                        }
                    }
                } guard{this};
                try {
                    if (fn) fn();
                } catch (...) {
                }
            };
            spawn_detached_worker(std::move(detached_fn));
            return true;
        } catch (...) {
            std::lock_guard<std::mutex> lock(mu);
            --detached_workers;
            if (stopping && detached_workers == 0) cv.notify_all();
            throw;
        }
    }

    void shutdown() {
        for (;;) {
            std::vector<CompactThread> to_join;
            {
                std::unique_lock<std::mutex> lock(mu);
                stopping = true;
                cv.notify_all();
                cv.wait(lock, [&] { return spawning_workers == 0; });
                if (threads.empty()) {
                    cv.wait(lock, [&] {
                        return spawning_workers == 0 && joining_calls == 0 &&
                               detached_workers == 0 && live_workers == 0 && threads.empty();
                    });
                    return;
                }
                to_join.swap(threads);
                ++joining_calls;
                cv.notify_all();
            }
            for (auto& t : to_join) {
                if (t.joinable()) t.join();
            }
            std::lock_guard<std::mutex> lock(mu);
            --joining_calls;
            cv.notify_all();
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
            if (task) {
                try {
                    task();
                } catch (...) {
                }
            }
        }
    }
};

}  // namespace kerlico::ss_detail
